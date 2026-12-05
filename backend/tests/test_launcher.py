import importlib.util
from pathlib import Path
import socket
from types import SimpleNamespace

import pytest

spec = importlib.util.spec_from_file_location('launcher', Path(__file__).resolve().parents[2] / 'scripts/launcher.py')
l = importlib.util.module_from_spec(spec)
spec.loader.exec_module(l)


def test_port_conflict():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        with pytest.raises(RuntimeError, match='occupied'):
            l.free_port(sock.getsockname()[1])


def test_pid_reuse_does_not_match(monkeypatch):
    monkeypatch.setattr(l, 'identity', lambda _: 'new')
    assert not l.live({'pid': 10, 'identity': 'old'})


def test_private_persistent_auth(monkeypatch, tmp_path):
    monkeypatch.setattr(l, 'CONFIG', tmp_path / 'config')
    monkeypatch.setattr(l, 'STATE', tmp_path)
    first = l.environment()
    second = l.environment()
    assert first['AIRMON_GUI_AUTH_TOKEN'] == second['AIRMON_GUI_AUTH_TOKEN']
    assert len(first['AIRMON_GUI_AUTH_TOKEN']) >= 48
    assert (tmp_path / 'config/api-token').stat().st_mode & 0o777 == 0o600
    assert first['API_HOST'] == '127.0.0.1'


def test_dependency_install_cached(monkeypatch, tmp_path):
    repo = tmp_path
    (repo / 'backend/.venv/bin').mkdir(parents=True)
    (repo / 'backend/.venv/bin/python').touch()
    (repo / 'backend/requirements.txt').write_text('fastapi\n')
    (repo / 'frontend/node_modules').mkdir(parents=True)
    for filename in ('package.json', 'package-lock.json'):
        (repo / 'frontend' / filename).write_text('{}')
    helper = tmp_path / 'helper'
    helper.write_text('root helper')
    (repo / 'backend/app/portal').mkdir(parents=True)
    (repo / 'backend/app/portal/helper.py').write_text('root helper')
    monkeypatch.setattr(l, 'REPO', repo)
    monkeypatch.setattr(l, 'HELPER', helper)
    monkeypatch.setattr(l, 'packages', lambda: None)
    calls=[]
    monkeypatch.setattr(l, 'run', lambda args, **kw: calls.append(args))
    l.dependencies()
    calls.clear()
    l.dependencies()
    assert not any('pip' in c or 'ci' in c for c in calls)


def test_dependency_refusal(monkeypatch):
    monkeypatch.setattr(l.shutil, 'which', lambda _: None)
    monkeypatch.setattr('builtins.input', lambda _: 'n')
    with pytest.raises(RuntimeError, match='Dependencies not installed'):
        l.packages()


def test_startup_failure_surfaces_log(tmp_path):
    path=tmp_path / 'backend.log'
    path.write_text('port already in use')
    process=SimpleNamespace(poll=lambda: 1)
    with pytest.raises(RuntimeError, match='port already in use'):
        l.wait_ready(process, 8000, '/api/health', path)


def test_stop_confirms_stale_portal_recovery(monkeypatch, tmp_path):
    helper=tmp_path / 'helper'
    helper.touch()
    monkeypatch.setattr(l, 'HELPER', helper)
    monkeypatch.setattr(l.subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=0, stdout='{"ok":true,"result":{"state":"stopped"}}\n',stderr=''))
    l.recover_portal()
    monkeypatch.setattr(l.subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=0, stdout='{"ok":true,"result":{"state":"recovery_required"}}\n',stderr=''))
    with pytest.raises(RuntimeError, match='requires attention'):
        l.recover_portal()


@pytest.mark.parametrize('failure', [RuntimeError('frontend startup failed'), KeyboardInterrupt()])
def test_interrupted_startup_cleans_only_owned_processes(monkeypatch, tmp_path, failure):
    monkeypatch.setattr(l, 'STATE', tmp_path)
    (tmp_path / 'logs').mkdir()
    monkeypatch.setattr(l.os, 'geteuid', lambda: 1000)
    monkeypatch.setattr(l, 'identity', lambda _: 'start-time')
    monkeypatch.setattr(l, 'free_port', lambda _: None)
    monkeypatch.setattr(l, 'dependencies', lambda: None)
    monkeypatch.setattr(l, 'environment', lambda: {})
    monkeypatch.setattr(l.signal, 'signal', lambda *args: None)
    killed=[]
    children=[]
    class Process:
        def __init__(self):
            self.pid=10000+len(children)
            self.stopped=False
        def poll(self): return 0 if self.stopped else None
        def wait(self, **kwargs): self.stopped=True; return 0
    def spawn(*args, **kwargs):
        process=Process()
        children.append(process)
        return process
    monkeypatch.setattr(l.subprocess, 'Popen', spawn)
    monkeypatch.setattr(l.os, 'killpg', lambda pid, sig:killed.append(pid))
    def ready(process, port, path, log):
        if port==l.FRONTEND_PORT:
            raise failure
    monkeypatch.setattr(l, 'wait_ready', ready)
    if isinstance(failure, KeyboardInterrupt):
        l.launch()
    else:
        with pytest.raises(RuntimeError, match='frontend startup failed'):
            l.launch()
    assert len(children)==2 and all(p.stopped for p in children)
    assert set(killed)=={p.pid for p in children}
    assert not (tmp_path / 'processes.json').exists()
