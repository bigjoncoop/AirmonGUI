# Captive Portal implementation and verification

Implemented directly in the existing repository. No separate Handshake Verification
view was added. Existing tool routes remain present and now reject radio conflicts
with the portal module.

## Implemented

- One seven-step Vue workflow, sidebar entry, existing scan-result integration,
  helper-backed airodump scan, real status polling and actionable errors.
- Saved CAP/PCAP/PCAPNG inspection, SSID/BSSID matching, malformed/missing capture
  handling and authenticated single-candidate WPA/WPA2-PSK verification.
- Two-physical-radio checks, AP/monitor capabilities, driver and NM discovery.
- Root-owned fixed-operation helper with private JSON protocol, hostapd, dnsmasq,
  bounded gateway HTTP server, scoped nftables isolation, DHCP/DNS and HTTP
  detection responses. No forwarding or HTTPS interception.
- Startup health checks, owned-process supervision, timeouts, partial-start
  rollback, parent-death handling, crash journals, adapter restoration and cleanup
  failure reporting. Stale recovery occurs on backend startup and launcher stop.
- Station/lease/activity/visit monitoring based on real tool and HTTP observations.
- Five editable defaults, private template persistence, JSON import/export,
  embedded image upload, desktop/mobile sandbox preview and optional preview JS.
- Authenticated configuration, clients, activity, diagnostics and lifecycle APIs.
- Executable one-command launcher with apt offers, venv/npm dependency caching,
  private persistent token, loopback authentication proxy, both servers, PID identity
  tracking, port checks, logs, status, stop, restart and Ctrl+C handling.

## Verification performed

- Backend: **106 passed**, including the existing suite and new mocked privileged
  networking, capture, auth, template, client and launcher tests.
- Frontend: **12 passed** across three files, including actual Vue component
  navigation and workflow interaction.
- Frontend production build: **passed**.
- Existing website production build: **passed**.
- Real local-server smoke test: **passed** with temporary private state and
  available alternate ports. This starts the actual Uvicorn/Vite processes and
  checks automatic local authentication, direct API rejection without a token,
  hostile Origin/Host/Fetch Metadata rejection, token privacy, duplicate launches
  and graceful shutdown. Package/helper installation is deliberately skipped.
- Python compilation, launcher Bash syntax, executable bit and git whitespace
  checks: **passed**.
- Generated sudoers policy parsed successfully with `visudo -cf`; it was not
  installed into the host during validation.
- Real read-only radio discovery succeeded: ath9k_htc and iwlwifi radios reported
  AP and monitor capability. No interface configuration was changed.

Non-failing tool warnings: Starlette/httpx test-client deprecation, stale
Browserslist data, and the frontend bundle size advisory.

## Still unverified

No real AP session was started. One discovered radio carries the host's existing
management connection, and it was not repurposed. Actual privileged first-run
apt/helper installation, DHCP/DNS delivery, HTTP detection on Android/iOS/Windows,
radio isolation, authorized real-capture candidate matching, adapter unplugging,
and on-hardware crash/restoration checks remain outstanding. Follow the hardware
checklist in [captive-portal.md](captive-portal.md). Automated mocks do not establish
production hardware compatibility.

The original non-portal wireless endpoints retain their existing sudo privilege
requirements. The new launcher grants only the captive portal helper; it does not
grant arbitrary root commands to the backend. The production frontend build alone
also needs an authenticated deployment; automatic local auth is provided by the
launcher's loopback Vite server.

## Restart commands

From the repository directory, as your normal user:

```bash
./airmongui.sh restart
```

Or stop and start explicitly:

```bash
./airmongui.sh stop
./airmongui.sh
```

Open http://localhost:5173/. The default ports were already occupied in the
validation environment; the launcher correctly refused them. Stop their owner
before using the defaults, or intentionally set `AIRMON_GUI_BACKEND_PORT` and
`AIRMON_GUI_FRONTEND_PORT`. No unrelated process was stopped during validation.

## Files created

- `airmongui.sh`
- `backend/app/portal/__init__.py`
- `backend/app/portal/helper.py`
- `backend/app/portal/service.py`
- `backend/app/routes/portal.py`
- `backend/tests/test_launcher.py`
- `backend/tests/test_portal.py`
- `docs/captive-portal-implementation.md`
- `docs/captive-portal.md`
- `frontend/src/utils/portal.js`
- `frontend/src/utils/portal.spec.js`
- `frontend/src/views/CaptivePortalView.spec.js`
- `frontend/src/views/CaptivePortalView.vue`
- `scripts/launcher.py`
- `scripts/smoke_local.py`

## Files modified

- `README.md`
- `backend/app/routes/aireplay.py`
- `backend/app/routes/airodump.py`
- `backend/app/routes/handshake.py`
- `backend/app/routes/interfaces.py`
- `backend/app/routes/terminal.py`
- `backend/app/utils.py`
- `backend/main.py`
- `frontend/package-lock.json`
- `frontend/package.json`
- `frontend/src/App.vue`
- `frontend/src/api/index.js`
- `frontend/src/components/AppSidebar.vue`
- `frontend/src/composables/useAuth.js`
- `frontend/vite.config.js`
