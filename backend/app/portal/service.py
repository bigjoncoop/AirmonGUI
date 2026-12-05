"""Unprivileged orchestration, private templates, and capture inspection."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import threading
import time

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator

from ..config import CAPTURE_DIR
from ..utils import safe_capture_path
from .helper import adapters, validate

STATE = Path(os.environ.get('AIRMON_GUI_STATE_DIR', str(Path.home() / '.local/state/airmongui')))
HELPER = '/usr/local/libexec/airmongui-portal-helper'


class Template(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    html: str = Field(max_length=500000)
    css: str = Field(default='', max_length=100000)
    javascript: str = Field(default='', max_length=30000)


class Configuration(BaseModel):
    interface: str
    monitor_interface: str
    ssid: str
    target_ssid: str
    target_bssid: str = Field(pattern=r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$')
    channel: int = Field(default=6, ge=1, le=11)
    subnet: str = '192.168.77.0/24'
    template_id: str = 'welcome'
    authorized: bool = False

    @field_validator('template_id')
    @classmethod
    def identifier(cls, value):
        if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', value):
            raise ValueError('Invalid template identifier')
        return value


DEFAULTS = {
    'welcome': ('Welcome Page', '<h1>Welcome to the lab</h1><p>This isolated network has no Internet access.</p>'),
    'policy': ('Acceptable Use Policy', '<h1>Acceptable use</h1><p>Use this network only for approved testing. No personal or confidential information.</p>'),
    'guest': ('Guest Wi-Fi Information', '<h1>Guest Wi-Fi</h1><p>You are connected to an isolated demonstration access point. Ask your host for assistance.</p>'),
    'awareness': ('Security Awareness Training', '<h1>Check before you connect</h1><p>A familiar network name does not prove a network is trustworthy. Never enter credentials into unexpected Wi-Fi pages.</p>'),
    'demo': ('Simulated Login Demonstration', '<h1>Training demonstration</h1><p>No credentials are collected. Never use a real password here.</p><label>Example username <input disabled placeholder="demo-user"></label><button disabled>Demonstration only</button>'),
}
DEFAULT_CSS = 'body{font:18px system-ui;background:#102030;color:#eef5ff;max-width:640px;margin:10vh auto;padding:24px}h1{color:#65def1}input,button{display:block;margin:12px 0;padding:12px}'


def template_dir():
    directory = STATE / 'templates'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    return directory


def template_path(identifier):
    Configuration.identifier(identifier)
    return template_dir() / (identifier + '.json')


def get_template(identifier):
    path = template_path(identifier)
    if path.exists():
        return Template.model_validate_json(path.read_text()).model_dump()
    if identifier in DEFAULTS:
        name, html = DEFAULTS[identifier]
        return Template(name=name, html=html, css=DEFAULT_CSS).model_dump()
    raise HTTPException(404, 'Template not found')


def save_template(identifier, template):
    path = template_path(identifier)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as handle:
            handle.write(template.model_dump_json())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return {'id': identifier, **template.model_dump()}


def render_template(template):
    # Public portal deliberately executes no scripts and accepts no form submissions.
    # The admin preview can opt into scripts in a unique-origin sandbox.
    return '<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><style>' + template['css'] + '</style></head><body>' + template['html'] + '</body></html>'


class HelperClient:
    def __init__(self):
        self.scan_interface = None
        self.process = None
        self.lock = threading.RLock()
        self.last = {'state': 'stopped', 'services': {}, 'clients': [], 'logs': []}

    def call(self, action, configuration=None):
        with self.lock:
            if self.process is None or self.process.poll() is not None:
                if action == 'status' and not Path(HELPER).exists():
                    return self.last
                if not Path(HELPER).exists():
                    raise HTTPException(503, 'Privileged helper is not installed. Run ./airmongui.sh')
                self.process = subprocess.Popen(['sudo', '-n', HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1, start_new_session=True)
            if action == 'start':
                self.last = {**self.last, 'state': 'starting', 'configuration': {k: v for k, v in configuration.items() if k != 'page'}}
            try:
                self.process.stdin.write(json.dumps({'action': action, 'configuration': configuration}, ensure_ascii=False) + '\n')
                self.process.stdin.flush()
                if not select.select([self.process.stdout], [], [], 55)[0]:
                    # Closing stdin triggers rollback even when the API request times out.
                    self.process.stdin.close()
                    raise RuntimeError('Helper timed out; automatic cleanup requested')
                line = self.process.stdout.readline()
                if not line:
                    raise RuntimeError('Helper unavailable: check sudo authorization and helper logs')
                response = json.loads(line)
                if not response['ok']:
                    if action == 'start':
                        self.call('status')
                    raise HTTPException(409, response['error'])
                if action == 'scan_start':
                    self.scan_interface = configuration['interface']
                elif action in ('scan_stop', 'start', 'stop'):
                    self.scan_interface = None
                if action in ('start', 'stop', 'status'):
                    self.last = response['result']
                    self.persist_logs()
                return response['result']
            except (OSError, ValueError, RuntimeError) as exc:
                raise HTTPException(503, str(exc)) from exc

    def persist_logs(self):
        STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
        # A snapshot is atomic and contains no candidate passwords or template content.
        path = STATE / 'session-log.json'
        tmp = STATE / 'session-log.tmp'
        try:
            previous = json.loads(path.read_text())
        except (OSError, ValueError):
            previous = []
        merged = {(entry['time'], entry['message']): entry for entry in previous + self.last.get('logs', [])}
        history = sorted(merged.values(), key=lambda entry: entry['time'])[-5000:]
        tmp.write_text(json.dumps(history))
        tmp.replace(path)
        self.last['logs'] = history

    def close(self):
        with self.lock:
            if self.process and self.process.poll() is None:
                try:
                    self.call('scan_stop')
                    self.call('stop')
                finally:
                    self.process.stdin.close()
                    try:
                        self.process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        # Do not SIGKILL a helper which may still be restoring networking.
                        pass


manager = HelperClient()
VERIFY_LOCK = threading.Lock()


def inspect_capture(filename):
    path = Path(safe_capture_path(filename))
    if path.suffix.lower() not in ('.cap', '.pcap', '.pcapng') or not path.is_file():
        raise HTTPException(400, 'Select an existing .cap, .pcap or .pcapng capture')
    item = {'filename': path.name, 'timestamp': path.stat().st_mtime, 'networks': [], 'valid': False, 'status': 'unknown'}
    if not shutil.which('aircrack-ng'):
        return {**item, 'status': 'aircrack-ng missing'}
    try:
        p = subprocess.run(['aircrack-ng', str(path)], input='', capture_output=True, text=True, timeout=15, env={**os.environ, 'LC_ALL': 'C'})
        text = p.stdout + p.stderr
        for m in re.finditer(r'\d+\s+([0-9a-fA-F:]{17})\s+(.*?)\s+WPA.*?\((\d+)\s+handshake', text):
            item['networks'].append({'bssid': m[1].upper(), 'ssid': m[2].strip(), 'handshakes': int(m[3])})
        item['valid'] = any(n['handshakes'] > 0 for n in item['networks'])
        item['status'] = 'usable' if item['valid'] else 'No usable WPA handshake reported; incomplete, unsupported, or malformed capture'
    except (OSError, subprocess.TimeoutExpired) as exc:
        item['status'] = 'Inspection failed: ' + str(exc)
    return item


def captures(bssid=None, ssid=None):
    result = []
    for path in sorted(Path(CAPTURE_DIR).iterdir()):
        if path.is_symlink() or path.suffix.lower() not in ('.cap', '.pcap', '.pcapng') or not path.is_file():
            continue
        try:
            item = inspect_capture(path.name)
            item['matches'] = any((not bssid or n['bssid'].lower() == bssid.lower()) and (not ssid or n['ssid'] == ssid) for n in item['networks'])
            result.append(item)
        except HTTPException:
            continue
    return result


def verify_candidate(filename, bssid, candidate):
    if not VERIFY_LOCK.acquire(blocking=False):
        raise HTTPException(429, 'A single candidate verification is already running')
    try:
        info = inspect_capture(filename)
        if not any(n['bssid'].lower() == bssid.lower() and n['handshakes'] for n in info['networks']):
            raise HTTPException(400, 'No usable handshake for this BSSID')
        with tempfile.TemporaryDirectory(prefix='airmongui-verify-') as directory:
            word = Path(directory) / 'candidate'
            word.write_text(candidate + '\n')
            word.chmod(0o600)
            output = Path(directory) / 'result'
            try:
                p = subprocess.run(['aircrack-ng', '-a', '2', '-b', bssid, '-w', str(word), '-l', str(output), safe_capture_path(filename)], capture_output=True, text=True, timeout=30, env={**os.environ, 'LC_ALL': 'C'})
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise HTTPException(503, 'Verification failed or timed out') from exc
            if output.exists():
                return {'matched': output.read_text().rstrip('\r\n') == candidate}
            if 'passphrase not in dictionary' in (p.stdout + p.stderr).lower() or 'key not found' in (p.stdout + p.stderr).lower():
                return {'matched': False}
            raise HTTPException(422, 'Capture could not be verified by installed aircrack-ng')
    finally:
        VERIFY_LOCK.release()


def diagnostics():
    packages = {'hostapd': 'hostapd', 'dnsmasq': 'dnsmasq', 'iw': 'iw', 'ip': 'iproute2', 'nft': 'nftables', 'aircrack-ng': 'aircrack-ng', 'nmcli': 'network-manager'}
    tools = {tool: {'installed': bool(shutil.which(tool)), 'install': 'sudo apt install ' + package} for tool, package in packages.items()}
    try:
        radios = adapters()
        error = None
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        radios, error = [], str(exc)
    helper = subprocess.run(['sudo', '-n', '-l', HELPER], capture_output=True, timeout=5).returncode == 0 if Path(HELPER).exists() else False
    ports = []
    try:
        p = subprocess.run(['ss', '-H', '-lntu'], capture_output=True, text=True, timeout=5)
        ports = [line for line in p.stdout.splitlines() if re.search(r':(?:53|67|80)\s', line)]
    except OSError:
        pass
    return {'tools': tools, 'adapters': radios, 'adapter_error': error, 'helper_installed': Path(HELPER).exists(), 'permissions': helper, 'port_listeners': ports, 'backend': True, 'note': 'Wildcard DNS/DHCP/HTTP listeners may conflict. Existing restrictive firewall rules may block AP traffic.'}
