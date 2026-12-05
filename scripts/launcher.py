#!/usr/bin/env python3
"""Local two-server supervisor. No application server runs as root."""
import argparse
import errno
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parent.parent
STATE = Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state')) / 'airmongui'
CONFIG = Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')) / 'airmongui'
HELPER = Path('/usr/local/libexec/airmongui-portal-helper')
BACKEND_PORT = int(os.environ.get('AIRMON_GUI_BACKEND_PORT', '8000'))
FRONTEND_PORT = int(os.environ.get('AIRMON_GUI_FRONTEND_PORT', '5173'))


def stamp(paths):
    h = hashlib.sha256()
    for p in paths:
        h.update(Path(p).read_bytes())
    return h.hexdigest()


def identity(pid):
    try:
        # comm may contain spaces, so parse after its closing parenthesis.
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
    except OSError:
        return None


def live(record):
    return bool(record and identity(record['pid']) == record['identity'])


def records():
    try:
        return json.loads((STATE / 'processes.json').read_text())
    except (OSError, ValueError):
        return {}


def free_port(port):
    if not 1 <= port <= 65535:
        raise RuntimeError('Server ports must be between 1 and 65535')
    for family, address in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
        try:
            with socket.socket(family) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((address, port))
        except OSError as exc:
            if family == socket.AF_INET6 and exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                continue
            raise RuntimeError(f'Port {port} is occupied. Stop its owner or use ./airmongui.sh status.') from exc


def health(port, path):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
    try:
        conn.request('GET', path, headers={'Host': f'localhost:{port}'})
        response = conn.getresponse()
        response.read()
        return response.status == 200
    except OSError:
        return False
    finally:
        conn.close()


def wait_ready(process, port, path, log):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f'Server exited. See {log}:\n' + log.read_text(errors='replace')[-2000:])
        if health(port, path):
            return
        time.sleep(.25)
    raise RuntimeError(f'Server did not become healthy on port {port}. See {log}')


def run(args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def packages():
    release = Path('/etc/os-release').read_text()
    if not any(x in release.lower() for x in ('debian', 'ubuntu', 'kali')):
        raise RuntimeError('This launcher supports Debian, Ubuntu and Kali Linux.')
    commands = {'python3': 'python3', 'pip3': 'python3-pip', 'node': 'nodejs', 'npm': 'npm', 'hostapd': 'hostapd', 'dnsmasq': 'dnsmasq', 'iw': 'iw', 'ip': 'iproute2', 'nft': 'nftables', 'aircrack-ng': 'aircrack-ng', 'nmcli': 'network-manager', 'sudo': 'sudo', 'visudo': 'sudo'}
    missing = {package for cmd, package in commands.items() if not shutil.which(cmd)}
    probe = subprocess.run([sys.executable, '-c', 'import venv, ensurepip'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if probe.returncode:
        missing.add('python3-venv')
    if missing:
        text = ' '.join(sorted(missing))
        if input(f'Missing packages: {text}. Install using sudo apt-get? [y/N] ').lower() != 'y':
            raise RuntimeError('Dependencies not installed. Start again when ready.')
        run(['sudo', 'apt-get', 'update'])
        run(['sudo', 'apt-get', 'install', '-y', *sorted(missing)])
    version = subprocess.check_output(['node', '-p', 'process.versions.node'], text=True).strip()
    if int(version.split('.')[0]) < 18:
        raise RuntimeError('Node.js 18 or newer is required. Upgrade Node.js and launch again.')


def dependencies():
    packages()
    venv = REPO / 'backend/.venv'
    if not (venv / 'bin/python').exists():
        run([sys.executable, '-m', 'venv', str(venv)])
    print('[OK] Python environment ready', flush=True)
    signature = stamp([REPO / 'backend/requirements.txt'])
    marker = venv / '.requirements.sha256'
    if not marker.exists() or marker.read_text() != signature:
        run([str(venv / 'bin/python'), '-m', 'pip', 'install', '-r', str(REPO / 'backend/requirements.txt')])
        marker.write_text(signature)
    print('[OK] Backend dependencies ready', flush=True)
    marker = REPO / 'frontend/node_modules/.airmongui.sha256'
    signature = stamp([REPO / 'frontend/package.json', REPO / 'frontend/package-lock.json'])
    if not marker.exists() or marker.read_text() != signature:
        run(['npm', 'ci', '--no-audit', '--no-fund'], cwd=REPO / 'frontend')
        marker.write_text(signature)
    print('[OK] Frontend dependencies ready', flush=True)
    source = REPO / 'backend/app/portal/helper.py'
    sudoers = Path('/etc/sudoers.d') / f'airmongui-portal-{os.getuid()}'
    if not HELPER.exists() or source.read_bytes() != HELPER.read_bytes() or not sudoers.exists():
        print('Installing the root-owned captive portal helper (sudo authentication may be required).', flush=True)
        run(['sudo', 'install', '-d', '-o', 'root', '-g', 'root', '-m', '0755', str(HELPER.parent)])
        run(['sudo', 'install', '-o', 'root', '-g', 'root', '-m', '0755', str(source), str(HELPER)])
        fd, name = tempfile.mkstemp(prefix='airmongui-sudoers-')
        try:
            with os.fdopen(fd, 'w') as f:
                f.write(f'#{os.getuid()} ALL=(root) NOPASSWD: {HELPER} ""\n')
            run(['sudo', 'visudo', '-cf', name])
            run(['sudo', 'install', '-o', 'root', '-g', 'root', '-m', '0440', name, str(sudoers)])
        finally:
            os.unlink(name)


def environment():
    CONFIG.mkdir(parents=True, exist_ok=True, mode=0o700)
    CONFIG.chmod(0o700)
    token_path = CONFIG / 'api-token'
    if token_path.is_symlink():
        raise RuntimeError('Refusing a symlink for the API token')
    if not token_path.exists():
        fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(secrets.token_urlsafe(48))
    token_path.chmod(0o600)
    token = token_path.read_text().strip()
    if len(token) < 32:
        raise RuntimeError('API token file is invalid; move it aside to generate a replacement')
    capture = STATE / 'captures'
    capture.mkdir(mode=0o700, exist_ok=True)
    env = {**os.environ, 'AIRMON_GUI_AUTH_ENABLED': 'true', 'AIRMON_GUI_AUTH_TOKEN': token, 'AIRMON_GUI_CAPTURE_DIR': str(capture), 'AIRMON_GUI_STATE_DIR': str(STATE), 'API_HOST': '127.0.0.1', 'API_PORT': str(BACKEND_PORT), 'CORS_ORIGINS': f'http://localhost:{FRONTEND_PORT},http://127.0.0.1:{FRONTEND_PORT}', 'ALLOWED_WS_ORIGINS': f'http://localhost:{FRONTEND_PORT},http://127.0.0.1:{FRONTEND_PORT}'}
    print('[OK] API authentication configured', flush=True)
    return env


def stop_records(data):
    # Backend SIGTERM runs FastAPI cleanup; its pipe EOF also restores the AP.
    for name in ('frontend', 'backend', 'launcher'):
        record = data.get(name)
        if not live(record) or record['pid'] == os.getpid():
            continue
        try:
            if name == 'launcher':
                os.kill(record['pid'], signal.SIGTERM)
            else:
                os.killpg(record['pid'], signal.SIGTERM)
        except ProcessLookupError:
            continue
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline and any(live(data.get(k)) for k in ('frontend', 'backend')):
        time.sleep(.2)
    if any(live(data.get(k)) for k in ('frontend', 'backend')):
        raise RuntimeError('Some processes are still shutting down. Review logs; no unrelated process was killed.')


def recover_portal():
    if not HELPER.exists():
        return
    try:
        result = subprocess.run(['sudo', '-n', str(HELPER)], input='{"action":"stop"}\n', capture_output=True, text=True, timeout=55)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError('Portal recovery is still pending; inspect the runtime journal and logs.') from exc
    if result.returncode:
        raise RuntimeError('Portal helper cleanup could not be confirmed: ' + result.stderr.strip()[:500])
    responses = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    if not responses or not responses[-1].get('ok') or responses[-1]['result'].get('state') != 'stopped':
        raise RuntimeError('Portal cleanup requires attention: ' + result.stdout[:1000])


def launch():
    if os.geteuid() == 0:
        raise RuntimeError('Run ./airmongui.sh as your normal user; sudo is requested only for setup and the fixed helper.')
    lock = open(STATE / 'launcher.lock', 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise RuntimeError('AirmonGUI is already starting or running. Use ./airmongui.sh status.') from exc
    if any(live(r) for r in records().values()):
        raise RuntimeError('Tracked services are already running. Use ./airmongui.sh stop first.')
    free_port(BACKEND_PORT)
    free_port(FRONTEND_PORT)
    print('AirmonGUI Startup\n────────────────────────────', flush=True)
    dependencies()
    env = environment()
    data = {'launcher': {'pid': os.getpid(), 'identity': identity(os.getpid())}}
    processes = []
    def interrupted(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        for name, args, cwd, port, path in [
            ('backend', [str(REPO / 'backend/.venv/bin/python'), '-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', str(BACKEND_PORT)], REPO / 'backend', BACKEND_PORT, '/api/health'),
            ('frontend', ['npm', 'run', 'dev'], REPO / 'frontend', FRONTEND_PORT, '/')]:
            log = STATE / 'logs' / f'{name}.log'
            with log.open('ab') as handle:
                process = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=handle, stderr=handle, start_new_session=True)
            processes.append(process)
            data[name] = {'pid': process.pid, 'identity': identity(process.pid)}
            (STATE / 'processes.json').write_text(json.dumps(data))
            wait_ready(process, port, path, log)
            print(f'[OK] {name.capitalize()} running on port {port}', flush=True)
        print(f'\nAirmonGUI is ready!\n\nOpen: http://localhost:{FRONTEND_PORT}/\n\nPress Ctrl+C to stop.', flush=True)
        while all(p.poll() is None for p in processes):
            time.sleep(.5)
        raise RuntimeError('A server exited unexpectedly. See ./airmongui.sh logs')
    except KeyboardInterrupt:
        print('\nStopping AirmonGUI and restoring networking…', flush=True)
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        for p in reversed(processes):
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGTERM)
        for p in reversed(processes):
            try:
                p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                print(f'Process {p.pid} still shutting down; inspect logs.', file=sys.stderr)
        if all(p.poll() is not None for p in processes):
            (STATE / 'processes.json').unlink(missing_ok=True)


def main():
    os.umask(0o077)
    STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    STATE.chmod(0o700)
    (STATE / 'logs').mkdir(mode=0o700, exist_ok=True)
    parser = argparse.ArgumentParser()
    parser.add_argument('action', nargs='?', choices=['start', 'stop', 'restart', 'status', 'logs'], default='start')
    action = parser.parse_args().action
    if action in ('stop', 'restart'):
        stop_records(records())
        recover_portal()
        if action == 'stop':
            print('AirmonGUI stopped. Backend shutdown requests captive portal cleanup.')
            return
    if action == 'status':
        data = records()
        for name in ('launcher', 'backend', 'frontend'):
            print(f'{name}: {"running" if live(data.get(name)) else "stopped"}')
        return
    if action == 'logs':
        for log in sorted((STATE / 'logs').glob('*.log')):
            print(f'--- {log} ---\n' + log.read_text(errors='replace')[-16000:])
        return
    launch()


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        print(f'AirmonGUI: {exc}', file=sys.stderr)
        sys.exit(1)
