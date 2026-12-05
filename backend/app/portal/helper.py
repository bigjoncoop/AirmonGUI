#!/usr/bin/python3 -I
"""Root-owned, fixed-operation helper. JSON lines on stdin/stdout; EOF restores state.

Installed as a standalone file: never imports code from the writable checkout.
No caller-controlled commands, file paths, firewall expressions or process IDs.
"""
import ctypes
import fcntl
import http.client
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid

ROOT = Path('/run/airmongui-portal')
MAC = re.compile(r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$')
IFACE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$')


def process_identity(pid):
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
    except OSError:
        return None


def child_setup():
    # Linux kills only this direct child when its helper parent dies, even on SIGKILL.
    ctypes.CDLL(None).prctl(1, signal.SIGTERM)
    if os.getppid() == 1:
        os._exit(1)


def child_command(args):
    # Start a fresh interpreter before setting parent-death handling. Avoid
    # preexec_fn in a process which also runs HTTP threads.
    return [sys.executable, '-I', str(Path(__file__).resolve()), '--child', *args]


def recover_children(records):
    for record in records:
        if process_identity(record['pid']) == record['identity']:
            try:
                os.kill(record['pid'], signal.SIGTERM)
            except ProcessLookupError:
                pass


def run(args, check=True):
    p = subprocess.run(args, capture_output=True, text=True, timeout=12, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    if check and p.returncode:
        raise RuntimeError(f'{args[0]}: {p.stderr.strip()[:500]}')
    return p.stdout


def validate(c):
    for key in ('interface', 'monitor_interface'):
        if not IFACE.fullmatch(c.get(key, '')):
            raise ValueError('Select two valid wireless interfaces')
    if c['interface'] == c['monitor_interface']:
        raise ValueError('Two independent adapters are required')
    ssid = c.get('ssid', '')
    if not 1 <= len(ssid.encode()) <= 32 or any(ord(x) < 32 for x in ssid):
        raise ValueError('Test SSID must contain 1–32 bytes without control characters')
    if not c.get('target_ssid') or ssid.casefold() == c['target_ssid'].casefold():
        raise ValueError('Use a separate test SSID, distinct from the selected network')
    if not isinstance(c.get('channel'), int) or not 1 <= c['channel'] <= 11:
        raise ValueError('Lab channel must be between 1 and 11 (2.4 GHz)')
    net = ipaddress.ip_network(c.get('subnet', ''), strict=True)
    if net.version != 4 or not 24 <= net.prefixlen <= 28 or not any(net.subnet_of(ipaddress.ip_network(n)) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('Choose an RFC1918 IPv4 subnet with /24 through /28 prefix')
    page = c.get('page', '')
    if not isinstance(page, str) or len(page.encode()) > 700000:
        raise ValueError('Landing page exceeds 700 KB')
    return net


def adapters():
    raw = run(['iw', 'dev'])
    result = []
    phy = None
    for line in raw.splitlines():
        m = re.match(r'phy#(\d+)', line.strip())
        if m:
            phy = 'phy' + m[1]
        if line.strip().startswith('Interface '):
            name = line.strip().split()[1]
            if not IFACE.fullmatch(name):
                continue
            info = run(['iw', 'dev', name, 'info'])
            caps = run(['iw', 'phy', phy, 'info']) if phy else ''
            driver = Path('/sys/class/net', name, 'device/driver')
            nm = run(['nmcli', '-g', 'GENERAL.NM-MANAGED', 'device', 'show', name], False).strip() if shutil.which('nmcli') else 'unknown'
            result.append({'interface': name, 'phy': phy, 'driver': driver.resolve().name if driver.exists() else 'unknown', 'ap': bool(re.search(r'^\s*\* AP\s*$', caps, re.M)), 'monitor': bool(re.search(r'^\s*\* monitor\s*$', caps, re.M)), 'mode': (re.search(r'\btype (\S+)', info) or ['', 'unknown'])[1], 'network_manager': nm or 'unknown'})
    return result


class Session:
    def __init__(self):
        self.children = {}
        self.logs = []
        self.clients_seen = {}
        self.visits = {}
        self.http = None
        self.snapshot = None
        self.config = None
        self.table = None
        self.directory = None
        self.error = None
        self.cleanup_errors = []
        self.scan = None
        self.scan_csv = ''
        self.state = 'stopped'
        self.mutex = threading.RLock()

    def log(self, message):
        self.logs.append({'time': time.time(), 'message': message})
        self.logs = self.logs[-300:]

    def save(self):
        data = {'snapshot': self.snapshot, 'config': {k: v for k, v in (self.config or {}).items() if k != 'page'}, 'children': [{'pid': p.pid, 'identity': process_identity(p.pid)} for p in self.children.values()], 'table': self.table, 'directory': str(self.directory) if self.directory else None}
        tmp = ROOT / 'journal.tmp'
        tmp.write_text(json.dumps(data))
        tmp.replace(ROOT / 'journal.json')

    def spawn(self, name, args):
        log = open(self.directory / f'{name}.log', 'ab')
        try:
            self.children[name] = subprocess.Popen(child_command(args), stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
            self.save()
        finally:
            log.close()

    def start(self, c):
        if self.state != 'stopped' or self.snapshot:
            raise ValueError('Stop or recover the existing session first')
        if self.scan:
            self.scan_stop()
        net = validate(c)
        for binary in ('hostapd', 'dnsmasq', 'iw', 'ip', 'nft'):
            if not shutil.which(binary):
                raise ValueError(f'Missing dependency: {binary}')
        available = {a['interface']: a for a in adapters()}
        ap, mon = available.get(c['interface']), available.get(c['monitor_interface'])
        if not ap or not mon or not ap['ap'] or not mon['monitor'] or ap['phy'] == mon['phy']:
            raise ValueError('Select two physical radios: an AP-capable adapter and a monitor-capable adapter')
        iface = c['interface']
        if ap['mode'] != 'managed':
            raise ValueError('AP adapter must initially be in managed mode')
        links = json.loads(run(['ip', '-j', 'address', 'show', 'dev', iface]))
        link = links[0]
        # Refuse to disrupt an existing connection; NM ownership is restored separately.
        if link.get('master') or any(a['family'] == 'inet' or a.get('scope') == 'global' for a in link.get('addr_info', [])):
            raise ValueError('AP adapter has an address or bridge master; disconnect it before starting')
        routes = json.loads(run(['ip', '-j', '-4', 'route', 'show', 'table', 'all']))
        for route in routes:
            dst = route.get('dst', 'default')
            if dst != 'default':
                try:
                    if net.overlaps(ipaddress.ip_network(dst, strict=False)):
                        raise ValueError(f'Subnet overlaps existing route {dst}')
                except ipaddress.AddressValueError:
                    pass
        self.state = 'starting'
        self.error = None
        self.cleanup_errors = []
        self.config = c
        self.gateway = str(net.network_address + 1)
        self.directory = ROOT / uuid.uuid4().hex
        self.directory.mkdir(mode=0o700)
        self.table = 'agp_' + uuid.uuid4().hex[:12]
        self.snapshot = {'interface': iface, 'up': 'UP' in link['flags'], 'mode': ap['mode'], 'nm': ap['network_manager'], 'gateway': f'{self.gateway}/{net.prefixlen}'}
        self.save()  # write-ahead journal before the first mutation
        try:
            if ap['network_manager'] == 'yes':
                run(['nmcli', 'device', 'set', iface, 'managed', 'no'])
            run(['ip', 'link', 'set', 'dev', iface, 'down'])
            run(['ip', 'address', 'add', self.snapshot['gateway'], 'dev', iface])
            run(['ip', 'link', 'set', 'dev', iface, 'up'])
            # One owned inet table. Input from AP can reach only DHCP/DNS/HTTP.
            # Drop forwarding both ways, including IPv6; never alter global forwarding.
            rules = f'''table inet {self.table} {{
 chain input {{ type filter hook input priority -10; policy accept;
 iifname "{iface}" udp dport {{ 53, 67 }} accept
 iifname "{iface}" tcp dport {{ 53, 80 }} accept
 iifname "{iface}" drop
 }}
 chain forward {{ type filter hook forward priority -10; policy accept;
 iifname "{iface}" drop
 oifname "{iface}" drop
 }}
 chain prerouting {{ type nat hook prerouting priority dstnat; policy accept;
 iifname "{iface}" tcp dport 80 dnat ip to {self.gateway}:80
 }}
}}\n'''
            rules_path = self.directory / 'firewall.nft'
            rules_path.write_text(rules)
            run(['nft', '-f', str(rules_path)])
            dns = self.directory / 'dnsmasq.conf'
            dns.write_text(f'interface={iface}\nbind-interfaces\nlisten-address={self.gateway}\nexcept-interface=lo\nno-resolv\nno-hosts\naddress=/#/{self.gateway}\ndhcp-range={net.network_address + 2},{net.broadcast_address - 1},255.255.255.{256 - net.num_addresses},1h\ndhcp-option=3,{self.gateway}\ndhcp-option=6,{self.gateway}\ndhcp-leasefile={self.directory}/leases\nlog-dhcp\nuser=root\n')
            # ssid2 is hexadecimal, so arbitrary SSID text cannot inject directives.
            host = self.directory / 'hostapd.conf'
            host.write_text(f'interface={iface}\ndriver=nl80211\nssid2={c["ssid"].encode().hex()}\nhw_mode=g\nchannel={c["channel"]}\nauth_algs=1\nwpa=0\nap_isolate=1\nctrl_interface={self.directory}/hostapd\n')
            self.spawn('dnsmasq', ['dnsmasq', '--keep-in-foreground', '--conf-file=' + str(dns)])
            session = self
            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    if len(self.path) > 2048:
                        self.send_error(414)
                        return
                    if self.path != '/_health':
                        session.record_visit(self.client_address[0])
                    page = b'ok' if self.path == '/_health' else c['page'].encode()
                    self.send_response(200) # detection URLs return page, not Internet-success markers
                    self.send_header('Content-Type', 'text/html; charset=utf-8')
                    self.send_header('Content-Length', str(len(page)))
                    self.send_header('Cache-Control', 'no-store')
                    self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
                    self.send_header('X-Content-Type-Options', 'nosniff')
                    self.end_headers()
                    self.wfile.write(page)
                def do_POST(self):
                    self.send_error(405, 'This training portal does not collect credentials')
                def log_message(self, *args):
                    pass
            class Server(http.server.ThreadingHTTPServer):
                daemon_threads = True
                slots = threading.BoundedSemaphore(32)
                def process_request(self, request, address):
                    if not self.slots.acquire(blocking=False):
                        request.close()
                        return
                    super().process_request(request, address)
                def process_request_thread(self, request, address):
                    try:
                        super().process_request_thread(request, address)
                    finally:
                        self.slots.release()
                def get_request(self):
                    sock, address = super().get_request()
                    sock.settimeout(4)
                    return sock, address
            self.http = Server((self.gateway, 80), Handler)
            threading.Thread(target=self.http.serve_forever, daemon=True).start()
            self.spawn('hostapd', ['hostapd', str(host)])
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                self.check_children()
                out = run(['iw', 'dev', iface, 'info'])
                if re.search(r'\btype AP\b', out):
                    break
                time.sleep(.25)
            else:
                raise RuntimeError('hostapd did not enter AP mode within 12 seconds')
            self.state = 'running'
            self.health()
            if self.state != 'running':
                raise RuntimeError(self.error or 'Service health failed')
            self.log('Isolated lab AP started')
            return self.status()
        except Exception as exc:
            self.error = str(exc)
            self.log('Startup failed: ' + str(exc))
            self.stop()
            raise

    def scan_start(self, name):
        if self.scan:
            raise ValueError('A portal scan is already running')
        if not IFACE.fullmatch(name):
            raise ValueError('Invalid interface')
        if self.state != 'stopped':
            raise ValueError('Stop the lab AP before starting a scan')
        radio = next((a for a in adapters() if a['interface'] == name), None)
        if not radio or not radio['monitor'] or radio['mode'] not in ('managed', 'monitor'):
            raise ValueError('Select a monitor-capable wireless adapter')
        link = json.loads(run(['ip', '-j', 'address', 'show', 'dev', name]))[0]
        if any(a['family'] == 'inet' or a.get('scope') == 'global' for a in link.get('addr_info', [])) or link.get('master'):
            raise ValueError('Disconnect the monitoring adapter before scanning')
        directory = ROOT / 'scan'
        directory.mkdir(mode=0o700, exist_ok=True)
        snapshot = {'interface': name, 'mode': radio['mode'], 'nm': radio['network_manager'], 'up': 'UP' in link['flags']}
        self.scan = {'snapshot': snapshot, 'process': None}
        (ROOT / 'scan.json').write_text(json.dumps(snapshot))
        try:
            if radio['network_manager'] == 'yes':
                run(['nmcli', 'device', 'set', name, 'managed', 'no'])
            run(['ip', 'link', 'set', 'dev', name, 'down'])
            run(['iw', 'dev', name, 'set', 'type', 'monitor'])
            run(['ip', 'link', 'set', 'dev', name, 'up'])
            with (directory / 'scan.log').open('wb') as log:
                p = subprocess.Popen(child_command(['airodump-ng', '--output-format', 'csv', '--write-interval', '1', '--write', str(directory / 'networks'), name]), stdin=subprocess.DEVNULL, stdout=log, stderr=log)
            self.scan['process'] = p
            snapshot['child'] = {'pid': p.pid, 'identity': process_identity(p.pid)}
            (ROOT / 'scan.json').write_text(json.dumps(snapshot))
            time.sleep(.3)
            if p.poll() is not None:
                raise RuntimeError('airodump-ng exited: ' + (directory / 'scan.log').read_text(errors='replace')[-800:])
            return self.scan_results()
        except Exception:
            self.scan_stop()
            raise

    def scan_results(self):
        files = sorted((ROOT / 'scan').glob('networks-*.csv'), key=lambda p: p.stat().st_mtime)
        text = files[-1].read_text(errors='replace')[:500000] if files else self.scan_csv
        p = self.scan.get('process') if self.scan else None
        return {'csv': text, 'running': bool(p and p.poll() is None)}

    def scan_stop(self):
        if not self.scan:
            return {'running': False}
        s = self.scan['snapshot']
        p = self.scan.get('process')
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)
        errors = []
        commands = [['ip', 'link', 'set', 'dev', s['interface'], 'down'], ['iw', 'dev', s['interface'], 'set', 'type', s['mode']], ['ip', 'link', 'set', 'dev', s['interface'], 'up' if s['up'] else 'down']]
        if s['nm'] == 'yes':
            commands.append(['nmcli', 'device', 'set', s['interface'], 'managed', 'yes'])
        for cmd in commands:
            try:
                run(cmd)
            except Exception as exc:
                errors.append(str(exc))
        if errors:
            raise RuntimeError('Scan restoration incomplete: ' + '; '.join(errors))
        self.scan_csv = self.scan_results()['csv']
        self.scan = None
        shutil.rmtree(ROOT / 'scan', ignore_errors=True)
        (ROOT / 'scan.json').unlink(missing_ok=True)
        return {'running': False}

    def check_children(self):
        for name, process in self.children.items():
            if process.poll() is not None:
                tail = (self.directory / f'{name}.log').read_text(errors='replace')[-1200:]
                raise RuntimeError(f'{name} exited ({process.returncode}): {tail}')

    def health(self):
        if self.scan:
            process = self.scan.get('process')
            if (process and process.poll() is not None) or not Path('/sys/class/net', self.scan['snapshot']['interface']).exists():
                self.error = 'Monitoring process exited or adapter disconnected'
                self.log(self.error)
                try:
                    self.scan_stop()
                except Exception as exc:
                    self.state = 'recovery_required'
                    self.cleanup_errors = [str(exc)]
                    self.log(str(exc))
        if self.state == 'running':
            try:
                self.check_children()
                connection = http.client.HTTPConnection(self.gateway, 80, timeout=2)
                try:
                    connection.request('GET', '/_health')
                    response = connection.getresponse()
                    if response.status != 200 or response.read() != b'ok':
                        raise RuntimeError('Portal HTTP health check failed')
                finally:
                    connection.close()
                if not Path('/sys/class/net', self.config['interface']).exists():
                    raise RuntimeError('AP adapter disconnected')
            except Exception as exc:
                self.error = str(exc)
                self.log(self.error)
                self.stop()

    def stop(self):
        self.state = 'stopping'
        errors = []
        try:
            self.scan_stop()
        except Exception as exc:
            errors.append(str(exc))
        for name in ('hostapd', 'dnsmasq'):
            p = self.children.get(name)
            if p and p.poll() is None:
                try:
                    p.terminate()
                    try:
                        p.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    errors.append(f'{name}: {exc}')
        self.children = {name: p for name, p in self.children.items() if p.poll() is None}
        if self.http:
            try:
                self.http.shutdown()
                self.http.server_close()
                self.http = None
            except Exception as exc:
                errors.append(f'HTTP: {exc}')
        if self.table:
            try:
                tables = run(['nft', 'list', 'tables'])
                if f'table inet {self.table}' in tables:
                    run(['nft', 'delete', 'table', 'inet', self.table])
            except Exception as exc:
                errors.append(str(exc))
        if self.snapshot:
            s = self.snapshot
            commands = [ ['ip', 'link', 'set', 'dev', s['interface'], 'down'], ['ip', 'address', 'del', s['gateway'], 'dev', s['interface']], ['iw', 'dev', s['interface'], 'set', 'type', s['mode']], ['ip', 'link', 'set', 'dev', s['interface'], 'up' if s['up'] else 'down'] ]
            if s['nm'] == 'yes':
                commands.append(['nmcli', 'device', 'set', s['interface'], 'managed', 'yes'])
            for cmd in commands:
                try:
                    # Address may not have been added before startup failed.
                    if cmd[1:3] == ['address', 'del']:
                        current = run(['ip', '-j', 'address', 'show', 'dev', s['interface']])
                        if s['gateway'].split('/')[0] not in current:
                            continue
                    run(cmd)
                except Exception as exc:
                    errors.append(str(exc))
        self.cleanup_errors = errors
        self.state = 'recovery_required' if errors else 'stopped'
        if not errors:
            self.snapshot = None
            self.table = None
            (ROOT / 'journal.json').unlink(missing_ok=True)
            if self.directory:
                shutil.rmtree(self.directory, ignore_errors=True)
            self.directory = None
            self.clients_seen.clear()
            self.visits.clear()
        self.log('Cleanup incomplete: ' + '; '.join(errors) if errors else 'Stopped; interface and firewall restored')
        return self.status()

    def record_visit(self, ip):
        # Attribute at request time so a reused DHCP address does not transfer visits.
        try:
            for line in (self.directory / 'leases').read_text().splitlines():
                expiry, mac, address, *_ = line.split()
                if address == ip and int(expiry) > time.time() and MAC.fullmatch(mac):
                    with self.mutex:
                        entry = self.visits.setdefault(mac.lower(), {'count': 0, 'last': None})
                        entry['count'] += 1
                        entry['last'] = time.time()
                    return
        except (OSError, ValueError):
            pass

    def clients(self):
        if self.state != 'running':
            return []
        now = time.time()
        leases = {}
        try:
            for line in (self.directory / 'leases').read_text().splitlines():
                expiry, mac, ip, *_ = line.split()
                leases[mac.lower()] = {'ip': ip, 'lease_expires': int(expiry), 'lease_status': 'active' if int(expiry) > now else 'expired'}
        except (OSError, ValueError):
            pass
        dump = run(['iw', 'dev', self.config['interface'], 'station', 'dump'])
        connected = set()
        for block in re.split(r'(?=Station )', dump):
            m = re.match(r'Station ([0-9a-fA-F:]{17})', block)
            if not m:
                continue
            mac = m[1].lower()
            connected.add(mac)
            elapsed = re.search(r'connected time:\s*(\d+) seconds', block)
            inactive = re.search(r'inactive time:\s*(\d+) ms', block)
            row = self.clients_seen.setdefault(mac, {'mac': mac, 'connected_at': now - int(elapsed[1]) if elapsed else None})
            row.update(leases.get(mac, {'ip': None, 'lease_status': 'unknown'}))
            row.update({'state': 'connected', 'last_activity': now - int(inactive[1]) / 1000 if inactive else None})
        for mac, row in self.clients_seen.items():
            if mac not in connected:
                row['state'] = 'disconnected'
            visit = self.visits.get(mac, {})
            row['page_visits'] = visit.get('count', 0)
            row['last_portal_visit'] = visit.get('last')
        return list(self.clients_seen.values())

    def status(self):
        return {'state': self.state, 'error': self.error, 'cleanup_errors': self.cleanup_errors, 'services': {name: p.poll() is None for name, p in self.children.items()}, 'http': bool(self.http), 'clients': self.clients() if self.state == 'running' else [], 'logs': self.logs, 'configuration': {k: v for k, v in (self.config or {}).items() if k != 'page'}}


def main():
    if os.geteuid() != 0:
        raise SystemExit('Helper requires root')
    os.umask(0o077)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    lock = open(ROOT / 'lock', 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('Another captive portal helper is active')
    session = Session()
    journal = ROOT / 'journal.json'
    if journal.exists():
        data = json.loads(journal.read_text())
        session.snapshot = data['snapshot']
        session.config = data['config']
        session.table = data['table']
        session.directory = Path(data['directory']) if data['directory'] else None
        recover_children(data.get('children', []))
        session.stop()
    scan_journal = ROOT / 'scan.json'
    if scan_journal.exists():
        scan_data = json.loads(scan_journal.read_text())
        recover_children([scan_data['child']] if scan_data.get('child') else [])
        session.scan = {'snapshot': scan_data, 'process': None}
        session.scan_stop()
    def terminate(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    selector = selectors.DefaultSelector()
    selector.register(sys.stdin, selectors.EVENT_READ)
    try:
        while True:
            session.health()
            if not selector.select(1):
                continue
            line = sys.stdin.buffer.readline(1000000)
            if not line:
                break
            try:
                request = json.loads(line)
                action = request.get('action')
                if action == 'scan_start':
                    result = session.scan_start(request['configuration']['interface'])
                elif action == 'scan_stop':
                    result = session.scan_stop()
                elif action == 'scan_results':
                    result = session.scan_results()
                elif action == 'start':
                    result = session.start(request['configuration'])
                elif action == 'stop':
                    result = session.stop()
                elif action == 'status':
                    result = session.status()
                else:
                    raise ValueError('Unsupported helper action')
                response = {'ok': True, 'result': result}
            except Exception as exc:
                response = {'ok': False, 'error': str(exc)}
            print(json.dumps(response), flush=True)
    finally:
        try:
            session.scan_stop()
        finally:
            session.stop()


if __name__ == '__main__':
    if len(sys.argv) > 2 and sys.argv[1] == '--child':
        if os.geteuid() != 0:
            raise SystemExit('Child wrapper requires root')
        child_setup()
        os.execvpe(sys.argv[2], sys.argv[2:], {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    elif len(sys.argv) != 1:
        raise SystemExit('No arguments accepted')
    else:
        main()
