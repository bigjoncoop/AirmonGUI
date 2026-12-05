import base64
import json
from pathlib import Path
import re
import subprocess
import threading

from fastapi import APIRouter, HTTPException, Depends
from ..config import AUTH_ENABLED
from pydantic import BaseModel, Field, field_validator

from ..portal import service as s
from ..portal.helper import adapters, validate
from ..state import JOBS
from ..utils import parse_airodump_csv

def authenticated_module():
    if not AUTH_ENABLED:
        raise HTTPException(403, 'Enable API authentication to use Captive Portal')


router = APIRouter(prefix='/portal', tags=['captive portal'], dependencies=[Depends(authenticated_module)])
START_LOCK = threading.Lock()


@router.get('/adapters')
def get_adapters():
    try:
        return {'adapters': adapters()}
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        raise HTTPException(503, str(exc)) from exc


@router.get('/networks')
def networks():
    found = {}
    for job in list(JOBS.values()):
        if job.get('csv_path'):
            for n in parse_airodump_csv(job['csv_path']).get('networks', []):
                found[n.get('bssid', n.get('BSSID', ''))] = n
    return {'networks': list(found.values())}


@router.get('/captures')
def get_captures(bssid: str | None = None, ssid: str | None = None):
    return {'captures': s.captures(bssid, ssid)}


class Capture(BaseModel):
    filename: str = Field(max_length=255)


@router.post('/captures/validate')
def inspect(request: Capture):
    return s.inspect_capture(request.filename)


class Candidate(Capture):
    bssid: str = Field(pattern=r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$')
    candidate: str = Field(min_length=8, max_length=63, repr=False)
    authorized: bool

    @field_validator('candidate')
    @classmethod
    def one_line(cls, value):
        if not value.isascii() or any(ord(c) < 32 or ord(c) > 126 for c in value):
            raise ValueError('Supply one ASCII WPA passphrase without control characters')
        return value


@router.post('/verify')
def verify(request: Candidate):
    if not request.authorized:
        raise HTTPException(400, 'Confirm authorization for this test capture')
    return s.verify_candidate(request.filename, request.bssid, request.candidate)


@router.get('/templates')
def templates():
    ids = set(s.DEFAULTS) | {p.stem for p in s.template_dir().glob('*.json')}
    return {'templates': [{'id': i, **s.get_template(i)} for i in sorted(ids)]}


@router.post('/templates/{identifier}')
def save(identifier: str, template: s.Template):
    try:
        return s.save_template(identifier, template)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.delete('/templates/{identifier}')
def reset(identifier: str):
    try:
        s.template_path(identifier).unlink(missing_ok=True)
        return {'ok': True}
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


class Image(BaseModel):
    data: str = Field(max_length=400000)


@router.post('/image')
def image(request: Image):
    match = re.fullmatch(r'data:image/(png|jpeg|gif|webp);base64,([A-Za-z0-9+/=]+)', request.data)
    if not match:
        raise HTTPException(400, 'Upload a PNG, JPEG, GIF or WebP image, up to 280 KB')
    try:
        raw = base64.b64decode(match[2], validate=True)
    except ValueError as exc:
        raise HTTPException(400, 'Invalid image encoding') from exc
    signatures = {'png': b'\x89PNG\r\n\x1a\n', 'jpeg': b'\xff\xd8\xff', 'gif': b'GIF8', 'webp': b'RIFF'}
    if len(raw) > 280000 or not raw.startswith(signatures[match[1]]):
        raise HTTPException(400, 'Invalid image or image too large')
    return {'url': request.data} # Embedded in the saved template, no public upload directory.


@router.post('/configuration')
def configuration(c: s.Configuration):
    try:
        validate({**c.model_dump(), 'page': s.render_template(s.get_template(c.template_id))})
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    s.STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    (s.STATE / 'configuration.json').write_text(c.model_dump_json())
    return c


@router.get('/configuration')
def load_configuration():
    path = s.STATE / 'configuration.json'
    return json.loads(path.read_text()) if path.exists() else {}


@router.post('/start')
def start(c: s.Configuration):
    if not c.authorized:
        raise HTTPException(400, 'Confirm that this is an authorized isolated lab')
    if not START_LOCK.acquire(blocking=False):
        raise HTTPException(409, 'Session launch already in progress')
    try:
        for job in list(JOBS.values()):
            p = job.get('process')
            if job.get('interface') == c.interface and p and p.poll() is None:
                raise HTTPException(409, 'AP adapter is in use by an existing wireless job')
        configuration(c)
        return s.manager.call('start', {**c.model_dump(), 'page': s.render_template(s.get_template(c.template_id))})
    finally:
        START_LOCK.release()


@router.post('/stop')
def stop():
    return s.manager.call('stop')


@router.get('/status')
def status():
    return s.manager.call('status')


@router.get('/clients')
def clients():
    return {'clients': status()['clients']}


@router.get('/logs')
def logs():
    return {'logs': status()['logs']}


@router.get('/diagnostics')
def diagnostics():
    return s.diagnostics()


class ScanAdapter(BaseModel):
    interface: str = Field(pattern=r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$')


@router.post('/scan/start')
def scan_start(request: ScanAdapter):
    for job in list(JOBS.values()):
        process = job.get('process')
        if job.get('interface') == request.interface and process and process.poll() is None:
            raise HTTPException(409, 'Monitoring adapter is in use by an existing wireless job')
    return s.manager.call('scan_start', request.model_dump())


@router.post('/scan/stop')
def scan_stop():
    return s.manager.call('scan_stop')


@router.get('/scan/results')
def scan_results():
    import tempfile
    result = s.manager.call('scan_results')
    with tempfile.NamedTemporaryFile(mode='w+', suffix='.csv') as handle:
        handle.write(result['csv'])
        handle.flush()
        return {**parse_airodump_csv(handle.name), 'running': result['running']}
