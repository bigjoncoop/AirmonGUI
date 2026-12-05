# Captive Portal lab

## Architecture

The existing FastAPI API, Vue/Tailwind shell, navigation, token authentication,
airodump CSV parser and capture directory are reused. One **Captive Portal** view
contains network selection, saved capture inspection, a single-candidate check,
adapter selection, template editing, AP startup, clients, diagnostics and cleanup.
The original Handshake Capture view remains unchanged; no verification tab is added.

`backend/app/routes/portal.py` exposes authenticated `/api/portal/*` endpoints.
`backend/app/portal/service.py` handles templates, captures and the helper protocol
without root. `backend/app/portal/helper.py` is installed as a standalone root-owned
file in `/usr/local/libexec/airmongui-portal-helper`. A user-specific sudoers rule
allows only that executable **without command-line arguments**. The executable uses
isolated Python mode and imports only the standard library. Its fixed JSON protocol
accepts AP start/stop/status and bounded scan operations, never shell commands,
caller-supplied paths, firewall expressions or process IDs.

The helper owns hostapd, dnsmasq, a gateway-bound HTTP listener, and one randomly
named `inet agp_*` nftables table. No global firewall flush, forwarding sysctl,
NAT masquerading, HTTPS interception or deauthentication is used in this workflow.
Input from the AP is restricted to DHCP/DNS/HTTP; forwarding in either direction
is dropped for IPv4 and IPv6. `ap_isolate=1` requests station isolation from the
driver. Preexisting firewall drop rules may still block services: this module
never relaxes another administrator's rules.

## Kali setup and startup

From a normal user account in a fresh clone:

```bash
./airmongui.sh
```

Open <http://localhost:5173/>. The launcher supports Kali, Debian and Ubuntu,
checks Python/pip/venv, Node >=18 and npm, and offers apt installation of missing
packages. System packages include `hostapd dnsmasq iw iproute2 nftables aircrack-ng
network-manager sudo`. Setup and helper updates may request a sudo password; the
backend and frontend run as your normal user. No manual API token entry is needed
for this local launcher. A working package repository and network connection are
needed on first run. Node versions older than 18 must be upgraded first if a
distribution's package repository still supplies an older version.

The launcher caches requirements and lockfile hashes, creates `backend/.venv`,
installs backend requirements and `npm ci`, installs/updates the root-owned helper,
then health-checks Uvicorn and Vite. It refuses occupied ports and duplicate launches.
Logs, private captures, configuration, templates and session history are stored in
`~/.local/state/airmongui` (or `$XDG_STATE_HOME/airmongui`). The token lives in
`~/.config/airmongui/api-token` (or `$XDG_CONFIG_HOME/airmongui/api-token`), mode 0600.
A customized state directory must remain private to its owner.

```bash
./airmongui.sh status
./airmongui.sh logs
./airmongui.sh stop
./airmongui.sh restart
```

Start and restart stay in the foreground. Ctrl+C stops both servers. Stop/restart
can also be issued from another shell. PID records include kernel start times;
process groups are signalled only when their recorded identity still matches.
Shutdown waits for FastAPI and its helper to restore networking.

The launcher does not grant broad passwordless sudo to the preexisting attack,
handshake capture or monitor endpoints. Their original privilege requirements
continue to apply. The new portal scan, AP lifecycle, discovery, templates and
single-candidate verification do not require the whole backend to run as root.
The terminal continues to run with the backend user's privileges.

## Local authentication boundary

The cryptographically generated persistent administrator token is passed to the
backend and the Vite server process, never embedded in frontend source or returned
by an unauthenticated API. The Vite server binds only to loopback, validates the
peer, exact Host, Origin and Fetch Metadata, and injects the token into upstream
API/WebSocket requests. The browser confirms access using `/api/auth/verify`.
Foreign origins, cross-site requests and DNS-rebinding Host values are rejected.

This trusts local OS processes with access to the loopback service, as a local
session bootstrap necessarily does. Do not expose or tunnel this Vite listener,
reverse-proxy it to a remote network, or override its binding. Direct remote
backend access still needs an explicit token, permitted origins and appropriate
TLS/access control. Production frontend build artifacts alone do not provide the
local proxy; they require an explicitly authenticated deployment. The public AP
HTTP server has no administrative endpoints and cannot reach the management API
through the module's AP input rules.

## Two physical adapters

Choose independent physical radios, not two virtual interfaces on one PHY:

* Monitoring adapter: monitor-mode capable, used temporarily by the wizard's
  airodump scan. The scan uses the existing airodump CSV format/parser. It records
  and restores mode, link state and NetworkManager ownership.
* AP adapter: AP-mode capable, initially managed, disconnected, with no IPv4
  addresses or bridge master. The helper refuses an active connection rather
  than deleting addresses/routes that it cannot safely reconstruct.

Names are discovered through `iw dev`, capabilities through `iw phy`, drivers
through sysfs, and NetworkManager ownership through nmcli. Never assume wlan0/1.
The wizard stops its scan and restores the monitor radio before starting the AP.
Existing jobs on the AP adapter are rejected, and existing wireless endpoints
cannot modify a radio reserved by this module. Do not operate external wireless
management tools concurrently with a portal session.

## Workflow

1. Select the monitoring adapter and start a scan. Select a visible SSID/BSSID.
2. Discover captures and review their metadata. Select a matching capture or any
   saved file manually. Captures without a handshake do not block the lab AP.
3. Select the dedicated AP radio, a **different test SSID**, channel 1–11, and an
   unused RFC1918 `/24` through `/28` subnet. The subnet must not overlap an
   existing non-default IPv4 route. Regulatory/driver restrictions still apply.
4. Select/edit/save a landing page. Templates persist independently of sessions.
5. Confirm authorization and start. The backend reports running only after
   dnsmasq and hostapd remain alive, AP mode is observed, and HTTP health succeeds.
6. Connect test clients and inspect station MAC, assigned IP, connection time,
   last radio activity, lease state, portal visits and station state. Unknown data
   is shown as unknown; lease-only observations are not labelled as connections.
7. Stop and review cleanup results before reusing either adapter.

DNS resolves lab names to the AP gateway without upstream DNS. DHCP provides
addresses, gateway and DNS. HTTP requests on port 80 redirect internally to the
landing page. Android `/generate_204`, Apple `/hotspot-detect.html`, and Windows
`/connecttest.txt`/`/ncsi.txt` (and other HTTP paths) receive the landing page rather
than their Internet-success response. OS settings, cached state and HTTPS-first
behavior can prevent a popup. Manually browse the gateway over HTTP if needed.
HTTPS connections are blocked by isolation, never intercepted or downgraded.
There is intentionally no Internet forwarding.

## Saved handshakes and candidate verification

Discovery searches `CAPTURE_DIR`, the same directory as existing captures. The
launcher defaults it to the current user's private state directory, while direct
backend startup retains its original `/var/lib/airmongui/captures` default.
If migrating existing root-owned captures, copy only your authorized capture
files to the launcher's capture directory and make them readable by your user;
this is deliberately not done automatically.

`.cap`, `.pcap`, and `.pcapng` files are passed to installed aircrack-ng without a
wordlist, with closed stdin and a timeout. Per-network SSID/BSSID/handshake counts
are parsed, matched together, and displayed with file modification time. Malformed,
incomplete, missing or unsupported captures report unavailable/invalid status.
PCAPNG support depends on the installed aircrack-ng version. WPA3 and enterprise
password verification are outside this WPA/WPA2-PSK workflow.

The administrator can confirm authorization and submit **one** printable ASCII
8–63-character passphrase. Control characters/multiline input and concurrent
checks are rejected. A private temporary candidate file is used for that single
check and removed afterward, including on timeout. No candidate or recovered key
is logged or returned; the result is match/no match or an actionable inspection
error. There is no guessing loop, wordlist upload, or public verification route.

## Templates and images

Defaults: Welcome, Acceptable Use Policy, Guest Wi-Fi Information, Security
Awareness Training, and Simulated Login Demonstration. The login demonstration
uses disabled fields/buttons and collects no credentials.

Edit HTML and CSS, save a default override or save a new template, import/export
JSON, upload a PNG/JPEG/GIF/WebP logo, or reset a default. Images are embedded as
data URLs in saved HTML. Uploads are bounded and checked for a matching file
signature. SVG is not accepted. The desktop/mobile iframe has an opaque-origin
sandbox; optional JavaScript is enabled only in that preview. Preview CSP blocks
network connections, external resources and form submission.

The public portal executes no JavaScript and disallows external resources, forms,
framing and base URL changes through response CSP. Administrative templates never
render directly in the admin document. Imported pages may therefore need external
fonts/images/scripts replaced with CSS and embedded images. Changes affect the
next session: stop and restart the AP to publish an edited template.

## Failure handling and recovery

The root helper serializes operations and holds an exclusive runtime lock. A
write-ahead journal under `/run/airmongui-portal` records interface and firewall
ownership before mutations. Startup errors roll back; child exit or radio loss
triggers cleanup. EOF from a crashed backend also requests cleanup. Linux parent
death signals terminate helper children if the helper itself is killed. On the
next helper launch, stale journals are restored; recorded process start times
prevent signalling a reused PID. The runtime directory is root-only. A reboot
clears `/run` and kernel runtime rules/processes.

Cleanup stops hostapd, dnsmasq and HTTP, deletes only the owned nftables table,
removes only the assigned gateway address, restores interface mode/link state and
NetworkManager ownership, then removes runtime files. Saved templates and
session history remain. If restoration fails (for example an unplugged radio),
the journal is retained and status reports `recovery_required`; reconnect the
radio and retry Stop. Never delete a journal until its state is resolved.

Useful read-only diagnostics:

```bash
./airmongui.sh status
./airmongui.sh logs
iw dev
ip -br address
sudo nft list tables
sudo cat /run/airmongui-portal/journal.json
```

After stopping AirmonGUI, a crashed helper's recovery can be requested with the
installed fixed helper (stdin EOF also requests cleanup):

```bash
printf '%s\n' '{"action":"stop"}' | sudo /usr/local/libexec/airmongui-portal-helper
```

For manual recovery, read the journal first. Substitute **only the exact owned**
interface, gateway/prefix and `agp_*` table name recorded there:

```bash
sudo nft delete table inet agp_EXACT_RECORDED_ID
sudo ip address del GATEWAY/PREFIX dev AP_INTERFACE
sudo ip link set dev AP_INTERFACE down
sudo iw dev AP_INTERFACE set type managed
sudo ip link set dev AP_INTERFACE up
sudo nmcli device set AP_INTERFACE managed yes
```

Restore link state and NetworkManager ownership to the recorded values, which
may differ from the example. Do not flush firewall tables or kill unrelated
hostapd/dnsmasq processes. An existing wildcard listener on UDP 53/67 or TCP 80,
rfkill, a disabled regulatory channel, a non-AP driver, or an existing firewall
policy can prevent startup. Diagnostics show installed tools, suggested apt
commands, adapters, helper authorization and common port listeners; service logs
are included in startup errors. External DHCP servers on the chosen radio and
untrusted template navigation are outside the managed isolated setup.

## Tests and hardware validation

```bash
backend/.venv/bin/pip install -r backend/requirements-dev.txt
(cd backend && .venv/bin/python -m pytest)
(cd frontend && npm test && npm run build)
```

Tests mock privileged operations and cover capability parsing, configuration,
capture metadata/errors, single-candidate checking, API authorization, template
persistence, client parsing, successful lifecycle, rollback, scoped firewall
cleanup, restoration failures, process identity, launcher dependency caching,
port conflicts, token persistence, local proxy security, navigation and wizard
interaction. They do not establish driver or radio compatibility.

Hardware checklist (must be performed on the target Kali host):

- [ ] Fresh-clone apt/venv/npm setup with actual package installation and sudoers.
- [ ] Two USB/PCI physical radios discovered with correct PHY, mode and driver.
- [ ] Scan and AP operations succeed on the chosen chipset/regulatory domain.
- [ ] DHCP lease and DNS responses arrive on multiple real clients.
- [ ] Android, iOS and Windows HTTP detection/manual gateway browsing work.
- [ ] AP cannot reach management addresses, Internet or other clients (IPv4/IPv6).
- [ ] Real authorized CAP/PCAP/PCAPNG files report correct metadata and candidates.
- [ ] Startup conflict, hostapd/dnsmasq exit, radio unplug and backend/helper crash
      restore state or report a retained recovery journal.
- [ ] Ctrl+C, stop, restart and restart with a stale session restore both adapters.
- [ ] Existing monitor/scan/handshake/deauth/crack workflows still work under the
      host's original privilege policy and reject reserved portal radios.

No physical hardware validation is implied by automated tests or builds.

A repeatable local server smoke test is also available:

```bash
python3 scripts/smoke_local.py
```

It uses available ephemeral ports and temporary state, starts the real servers, and verifies
local automatic authentication, direct-API rejection without a token, hostile
Origin/Host/Fetch Metadata rejection, token privacy, duplicate launch detection
and graceful shutdown. It skips privileged installation and wireless operations.
For an intentional alternate-port launch, set `AIRMON_GUI_BACKEND_PORT` and
`AIRMON_GUI_FRONTEND_PORT`; defaults remain 8000 and 5173.
