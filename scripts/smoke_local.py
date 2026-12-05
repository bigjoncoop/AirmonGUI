#!/usr/bin/env python3
"""Run real local servers with private temporary state; skip privileged installation.
Requires the backend venv and frontend node_modules. Does not modify networking.
"""
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

repo = Path(__file__).resolve().parent.parent
def available_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

backend_port, frontend_port = available_port(), available_port()
while frontend_port == backend_port:
    frontend_port = available_port()
with tempfile.TemporaryDirectory(prefix='airmongui-smoke-') as directory:
    env = {**os.environ, 'AIRMON_GUI_BACKEND_PORT':str(backend_port), 'AIRMON_GUI_FRONTEND_PORT':str(frontend_port), 'XDG_STATE_HOME': directory + '/state', 'XDG_CONFIG_HOME': directory + '/config'}
    # Exercise the real supervisor and servers, skipping host package/helper installation.
    code = "import importlib.util; s=importlib.util.spec_from_file_location('launcher','scripts/launcher.py'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.dependencies=lambda: print('[TEST] dependencies preinstalled; helper installation skipped',flush=True); m.main()"
    p = subprocess.Popen([sys.executable, '-c', code], cwd=repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    def request(port, path, headers=None):
        req = urllib.request.Request(f'http://127.0.0.1:{port}{path}', headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=2) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if p.poll() is not None:
                raise RuntimeError(p.stdout.read())
            try:
                if request(frontend_port, '/api/health')[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(.25)
        else:
            raise RuntimeError('servers timed out')
        assert request(backend_port, '/api/auth/verify')[0] == 401
        assert request(frontend_port, '/api/auth/verify')[0] == 200
        assert request(frontend_port, '/api/auth/verify', {'Origin':'https://evil.example'})[0] == 403
        assert request(frontend_port, '/api/auth/verify', {'Host':'evil.example:15173'})[0] == 403
        assert request(frontend_port, '/api/auth/verify', {'Sec-Fetch-Site':'cross-site'})[0] == 403
        assert request(frontend_port, '/api/portal/templates')[0] == 200
        token = (Path(directory) / 'config/airmongui/api-token').read_text()
        assert token.encode() not in request(frontend_port, '/src/App.vue')[1]
        repeat = subprocess.run([sys.executable, '-c', code], cwd=repo, env=env, capture_output=True, text=True)
        assert repeat.returncode != 0 and 'already' in repeat.stderr
        p.send_signal(signal.SIGINT)
        p.wait(timeout=40)
        assert p.returncode == 0
        print(p.stdout.read())
        print('PASS: real backend/frontend, local proxy auth, direct API auth, hostile origin/Host/Fetch Metadata rejection, private token, duplicate launch, graceful shutdown')
    finally:
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=40)
