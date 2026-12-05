"""Privileged actions are mocked; no real radio or firewall is modified."""
import json
from pathlib import Path
from types import SimpleNamespace
import subprocess

import pytest
from fastapi import HTTPException

from app.portal import helper as h, service as s


@pytest.fixture
def config():
    return {'interface': 'wlxap', 'monitor_interface': 'wlxmon', 'ssid': 'Lab-Test', 'target_ssid': 'Reference', 'target_bssid': 'AA:BB:CC:DD:EE:FF', 'channel': 6, 'subnet': '192.168.77.0/24', 'page': '<h1>Lab</h1>'}


@pytest.mark.parametrize('changes', [{'interface': 'x;id'}, {'ssid': 'Reference'}, {'subnet': '8.8.8.0/24'}, {'subnet': '192.168.0.0/16'}, {'interface': 'wlxmon'}, {'channel': 42}, {'ssid': 'x\ninterface=lo'}])
def test_validation_rejects_unsafe_configuration(config, changes):
    with pytest.raises(ValueError):
        h.validate({**config, **changes})


def test_validation_accepts_private_subnet(config):
    assert str(h.validate(config)) == '192.168.77.0/24'


def test_adapter_discovery(monkeypatch):
    outputs = {'dev': 'phy#3\n\tInterface wlx123\n', 'info': '\ttype managed\n'}
    def run(args, check=True):
        if args == ['iw', 'dev']:
            return outputs['dev']
        if args[:2] == ['iw', 'phy']:
            return 'Supported interface modes:\n\t * managed\n\t * AP\n\t * monitor\n'
        if args[0] == 'nmcli':
            return 'yes\n'
        return outputs['info']
    monkeypatch.setattr(h, 'run', run)
    monkeypatch.setattr(h.shutil, 'which', lambda _: '/usr/bin/tool')
    radio = h.adapters()[0]
    assert radio['interface'] == 'wlx123' and radio['phy'] == 'phy3'
    assert radio['ap'] and radio['monitor'] and radio['network_manager'] == 'yes'


def test_capture_validation_and_matching(monkeypatch, tmp_path):
    (tmp_path / 'saved.pcapng').write_bytes(b'capture')
    monkeypatch.setattr(s, 'CAPTURE_DIR', str(tmp_path))
    monkeypatch.setattr(s, 'safe_capture_path', lambda name: str(tmp_path / name))
    monkeypatch.setattr(s.shutil, 'which', lambda _: '/usr/bin/aircrack-ng')
    monkeypatch.setattr(s.subprocess, 'run', lambda *a, **k: SimpleNamespace(stdout=' 1 AA:BB:CC:DD:EE:FF Reference WPA (1 handshake)', stderr='', returncode=0))
    item = s.captures('aa:bb:cc:dd:ee:ff', 'Reference')[0]
    assert item['valid'] and item['matches'] and item['networks'][0]['ssid'] == 'Reference'
    assert not s.captures('00:00:00:00:00:00', 'Reference')[0]['matches']
    monkeypatch.setattr(s.subprocess, 'run', lambda *a, **k: SimpleNamespace(stdout='Invalid capture', stderr='', returncode=1))
    assert not s.inspect_capture('saved.pcapng')['valid']


def test_capture_missing_tool(monkeypatch, tmp_path):
    (tmp_path / 'a.cap').touch()
    monkeypatch.setattr(s, 'safe_capture_path', lambda name: str(tmp_path / name))
    monkeypatch.setattr(s.shutil, 'which', lambda _: None)
    assert s.inspect_capture('a.cap')['status'] == 'aircrack-ng missing'


def test_single_candidate_is_private_and_deleted(monkeypatch):
    monkeypatch.setattr(s, 'inspect_capture', lambda _: {'networks': [{'bssid': 'AA:BB:CC:DD:EE:FF', 'handshakes': 1}]})
    monkeypatch.setattr(s, 'safe_capture_path', lambda _: '/capture.cap')
    paths = []
    def run(args, **kwargs):
        word = Path(args[args.index('-w') + 1])
        paths.append(word)
        assert word.read_text() == 'testpass123\n'
        assert word.stat().st_mode & 0o777 == 0o600
        Path(args[args.index('-l') + 1]).write_text('testpass123')
        return SimpleNamespace(stdout='', stderr='', returncode=0)
    monkeypatch.setattr(s.subprocess, 'run', run)
    assert s.verify_candidate('a.cap', 'AA:BB:CC:DD:EE:FF', 'testpass123') == {'matched': True}
    assert not paths[0].exists()


def test_templates_round_trip_and_reset(client, monkeypatch, tmp_path):
    monkeypatch.setattr(s, 'STATE', tmp_path)
    payload = {'name': 'Custom', 'html': '<h1>Training</h1>', 'css': 'h1{color:red}', 'javascript': 'alert(1)'}
    assert client.post('/api/portal/templates/custom', json=payload).status_code == 200
    assert any(t['html'] == payload['html'] for t in client.get('/api/portal/templates').json()['templates'])
    assert client.delete('/api/portal/templates/custom').status_code == 200
    assert not (tmp_path / 'templates/custom.json').exists()
    assert client.post('/api/portal/templates/bad.id', json=payload).status_code == 400
    assert 'script' not in s.render_template(payload)


@pytest.mark.parametrize('method,path,body', [('GET','/adapters',None), ('GET','/status',None), ('GET','/templates',None), ('GET','/captures',None), ('POST','/verify',{}), ('POST','/start',{}), ('POST','/stop',{})])
def test_all_portal_admin_routes_require_auth(anon_client, method, path, body):
    assert anon_client.request(method, '/api/portal' + path, json=body).status_code == 401


def test_verify_api_authorization_and_single_candidate(client, monkeypatch):
    calls = []
    monkeypatch.setattr(s, 'verify_candidate', lambda *args: calls.append(args) or {'matched': False})
    payload = {'filename': 'a.cap', 'bssid': 'AA:BB:CC:DD:EE:FF', 'candidate': 'testpass123', 'authorized': False}
    assert client.post('/api/portal/verify', json=payload).status_code == 400
    payload['authorized'] = True
    assert client.post('/api/portal/verify', json=payload).json() == {'matched': False}
    payload['candidate'] = 'firstpass\nsecondpass'
    assert client.post('/api/portal/verify', json=payload).status_code == 422
    assert len(calls) == 1


@pytest.fixture
def mock_network(monkeypatch, tmp_path, config):
    monkeypatch.setattr(h, 'ROOT', tmp_path)
    monkeypatch.setattr(h.shutil, 'which', lambda _: '/usr/bin/tool')
    monkeypatch.setattr(h, 'adapters', lambda: [{'interface': 'wlxap', 'phy': 'phy1', 'ap': True, 'mode': 'managed', 'network_manager': 'yes'}, {'interface': 'wlxmon', 'phy': 'phy2', 'monitor': True}])
    commands = []
    def run(args, check=True):
        commands.append(args)
        if args[:4] == ['ip', '-j', 'address', 'show']:
            return json.dumps([{'flags': ['UP'], 'addr_info': []}])
        if args[:4] == ['ip', '-j', '-4', 'route']:
            return '[]'
        if args[:3] == ['nft', 'list', 'tables']:
            return 'table inet ' + session.table if session.table else ''
        return ''
    monkeypatch.setattr(h, 'run', run)
    session = h.Session()
    return session, commands


def test_partial_start_rolls_back_owned_firewall_and_interface(mock_network, monkeypatch, config, tmp_path):
    session, commands = mock_network
    monkeypatch.setattr(session, 'spawn', lambda *_: (_ for _ in ()).throw(RuntimeError('dnsmasq failed')))
    with pytest.raises(RuntimeError, match='dnsmasq failed'):
        session.start(config)
    assert session.state == 'stopped'
    assert ['nmcli', 'device', 'set', 'wlxap', 'managed', 'yes'] in commands
    assert ['iw', 'dev', 'wlxap', 'set', 'type', 'managed'] in commands
    deleted = [c for c in commands if c[:3] == ['nft', 'delete', 'table']]
    assert len(deleted) == 1 and deleted[0][-1].startswith('agp_')
    assert not any('flush' in c for c in commands)
    assert not (tmp_path / 'journal.json').exists()


def test_cleanup_failure_keeps_recovery_journal(mock_network, monkeypatch, config, tmp_path):
    session, _ = mock_network
    session.snapshot = {'interface': 'wlxap', 'mode': 'managed', 'nm': 'yes', 'up': True, 'gateway': '192.168.77.1/24'}
    session.config = config
    session.save()
    monkeypatch.setattr(h, 'run', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('adapter unplugged')))
    result = session.stop()
    assert result['state'] == 'recovery_required' and result['cleanup_errors']
    assert (tmp_path / 'journal.json').exists()


def test_client_monitor_uses_station_leases_and_visits(monkeypatch, tmp_path):
    session = h.Session()
    session.state = 'running'
    session.config = {'interface': 'ap'}
    session.directory = tmp_path
    (tmp_path / 'leases').write_text('9999999999 aa:bb:cc:dd:ee:ff 192.168.77.2 client *\n')
    session.visits['aa:bb:cc:dd:ee:ff'] = {'count': 3, 'last': 100}
    monkeypatch.setattr(h, 'run', lambda *_: 'Station aa:bb:cc:dd:ee:ff (on ap)\n inactive time: 1000 ms\n connected time: 25 seconds\n')
    row = session.clients()[0]
    assert row['ip'] == '192.168.77.2' and row['page_visits'] == 3 and row['state'] == 'connected'
    monkeypatch.setattr(h, 'run', lambda *_: '')
    assert session.clients()[0]['state'] == 'disconnected'


def test_dead_process_triggers_cleanup(monkeypatch):
    session = h.Session()
    session.state = 'running'
    monkeypatch.setattr(session, 'check_children', lambda: (_ for _ in ()).throw(RuntimeError('hostapd died')))
    called = []
    monkeypatch.setattr(session, 'stop', lambda: called.append(True))
    session.health()
    assert called and session.error == 'hostapd died'


def test_pid_recovery_does_not_signal_reused_pid(monkeypatch):
    monkeypatch.setattr(h, 'process_identity', lambda _: 'new')
    monkeypatch.setattr(h.os, 'kill', lambda *_: pytest.fail('PID identity mismatch must not be signalled'))
    h.recover_children([{'pid': 123, 'identity': 'old'}])


def test_start_requires_authorization(client, config):
    config.pop('page')
    assert client.post('/api/portal/start', json=config).status_code == 400


def test_successful_session_start_and_stop(mock_network, monkeypatch, config):
    session, commands = mock_network
    original_run = h.run
    monkeypatch.setattr(h, 'run', lambda args, check=True: 'type AP' if args == ['iw','dev','wlxap','info'] else original_run(args, check))
    class Server:
        def __init__(self, *args): pass
        def serve_forever(self): pass
        def shutdown(self): pass
        def server_close(self): pass
    monkeypatch.setattr(h.http.server, 'ThreadingHTTPServer', Server)
    monkeypatch.setattr(session, 'health', lambda: None)
    class Process:
        stopped = False
        def poll(self): return 0 if self.stopped else None
        def terminate(self): self.stopped = True
        def wait(self, **kw): return 0
    children = []
    def spawn(name, args):
        process = Process()
        session.children[name] = process
        children.append(process)
    monkeypatch.setattr(session, 'spawn', spawn)
    result = session.start(config)
    assert result['state'] == 'running'
    assert result['services'] == {'dnsmasq': True, 'hostapd': True}
    assert result['http']
    result = session.stop()
    assert result['state'] == 'stopped' and not result['cleanup_errors']
    assert all(p.stopped for p in children)


def test_adapter_reservation_blocks_existing_operations(client, monkeypatch):
    monkeypatch.setattr(s.manager, 'last', {'state':'running', 'configuration':{'interface':'reserved'}})
    assert client.post('/api/monitor', json={'interface':'reserved','action':'start'}).status_code == 409
    assert client.post('/api/checkkill').status_code == 409


def test_log_history_preserved(monkeypatch, tmp_path):
    monkeypatch.setattr(s, 'STATE', tmp_path)
    manager = s.HelperClient()
    manager.last['logs'] = [{'time':1, 'message':'Prior session'}]
    manager.persist_logs()
    manager.last['logs'] = [{'time':2, 'message':'New session'}]
    manager.persist_logs()
    assert len(json.loads((tmp_path / 'session-log.json').read_text())) == 2


def test_portal_visits_follow_lease_mac_not_reused_ip(tmp_path):
    session = h.Session()
    session.directory = tmp_path
    lease = tmp_path / 'leases'
    lease.write_text('9999999999 aa:bb:cc:dd:ee:ff 192.168.77.2 c *\n')
    session.record_visit('192.168.77.2')
    lease.write_text('9999999999 00:11:22:33:44:55 192.168.77.2 c *\n')
    session.record_visit('192.168.77.2')
    assert session.visits['aa:bb:cc:dd:ee:ff']['count'] == 1
    assert session.visits['00:11:22:33:44:55']['count'] == 1


def test_failed_scanner_requests_interface_restoration(monkeypatch):
    session=h.Session()
    session.scan={'snapshot':{'interface':'missing'}, 'process':SimpleNamespace(poll=lambda: 1)}
    calls=[]
    monkeypatch.setattr(session,'scan_stop',lambda:calls.append(True))
    session.health()
    assert calls and 'Monitoring process exited' in session.error
