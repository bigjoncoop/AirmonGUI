"""
Regression tests for the network-scan fixes:

1. Capture files written by airodump-ng under sudo are root-owned and 0600; the
   backend must still parse them instead of returning HTTP 500.
2. airodump-ng's continuous screen repaints must not grow the .log without
   bound — the drain thread keeps only a trailing window on disk.
3. Stopping monitor mode must actually restart NetworkManager (airmon-ng's
   check-kill stops it) and report the outcome.
"""
import builtins
import os
import sys

from app import utils
from app.routes import interfaces


# ── 1. privileged CSV read ──────────────────────────────────────────────────

CSV = (
    "BSSID, First time seen, channel, Privacy, ESSID\n"
    "AA:BB:CC:DD:EE:FF, 2026-12-04, 6, WPA2, TestNet\n"
    "\n"
    "Station MAC, First time seen, BSSID\n"
    "11:22:33:44:55:66, 2026-12-04, AA:BB:CC:DD:EE:FF\n"
)


def test_parse_reads_unreadable_csv_via_sudo(tmp_path, monkeypatch):
    path = tmp_path / "cap-01.csv"
    path.write_text(CSV)

    # Simulate a root-owned 0600 file: the direct open raises PermissionError,
    # and the sudo fallback (run_command) returns the contents.
    real_open = builtins.open

    def denying_open(p, *args, **kwargs):
        if str(p) == str(path):
            raise PermissionError(13, "Permission denied")
        return real_open(p, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", denying_open)
    monkeypatch.setattr(
        utils,
        "run_command",
        lambda cmd, timeout=60: {"success": True, "stdout": CSV, "stderr": "", "returncode": 0},
    )

    data = utils.parse_airodump_csv(str(path))
    assert data["networks"][0]["ESSID"] == "TestNet"
    assert data["clients"][0]["Station MAC"] == "11:22:33:44:55:66"


def test_parse_missing_file_is_empty(tmp_path):
    data = utils.parse_airodump_csv(str(tmp_path / "nope-01.csv"))
    assert data == {"networks": [], "clients": []}


# ── 2. capped log ───────────────────────────────────────────────────────────

def test_capped_log_bounds_file_size(tmp_path):
    log_path = str(tmp_path / "scan.log")
    cap = 16 * 1024
    # Emit far more than the cap, the way airodump-ng floods its screen output.
    command = [
        sys.executable,
        "-c",
        "import sys\nfor i in range(200000): sys.stdout.write('LINE-%08d\\n' % i)",
    ]
    process, thread = utils.start_capped_log(command, log_path, cap_bytes=cap)
    process.wait(timeout=30)
    thread.join(timeout=5)

    size = os.path.getsize(log_path)
    assert size <= cap, f"log grew to {size} bytes, cap was {cap}"
    # The trailing window must survive: the very last line is kept.
    tail = open(log_path, "rb").read().decode("utf-8", "ignore")
    assert "LINE-00199999" in tail


# ── 3. NetworkManager restore on monitor stop ───────────────────────────────

def test_monitor_stop_restarts_network_manager(client, monkeypatch):
    def fake_run(cmd, timeout=60):
        return {"success": True, "stdout": "monitor mode disabled", "stderr": "", "returncode": 0}

    monkeypatch.setattr(interfaces, "run_command", fake_run)
    monkeypatch.setattr(interfaces, "guard_portal_adapter", lambda *a, **k: None)
    monkeypatch.setattr(interfaces, "_enrich_with_macs", lambda ifaces: ifaces)
    monkeypatch.setattr(
        interfaces,
        "restart_network_manager",
        lambda: {"restarted": True, "detail": "NetworkManager: started"},
    )

    resp = client.post("/api/monitor", json={"interface": "wlan0mon", "action": "stop"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["network_restore"] == "NetworkManager: started"
    assert "NetworkManager restarted" in body["stdout"]


def test_monitor_start_does_not_touch_network_manager(client, monkeypatch):
    called = {"restart": False}

    def fake_run(cmd, timeout=60):
        return {"success": True, "stdout": "monitor mode enabled", "stderr": "", "returncode": 0}

    def fake_restart():
        called["restart"] = True
        return {"restarted": True, "detail": "x"}

    monkeypatch.setattr(interfaces, "run_command", fake_run)
    monkeypatch.setattr(interfaces, "guard_portal_adapter", lambda *a, **k: None)
    monkeypatch.setattr(interfaces, "_enrich_with_macs", lambda ifaces: ifaces)
    monkeypatch.setattr(interfaces, "restart_network_manager", fake_restart)

    resp = client.post("/api/monitor", json={"interface": "wlan0", "action": "start"})
    assert resp.status_code == 200
    assert resp.json()["network_restore"] is None
    assert called["restart"] is False


def test_restart_network_manager_falls_back_to_second_name(monkeypatch):
    seen = []

    def fake_run(cmd, timeout=60):
        service = cmd[-1]
        seen.append(service)
        if service == "NetworkManager":
            return {"success": False, "stdout": "", "stderr": "Unit NetworkManager.service not found.", "returncode": 5}
        return {"success": True, "stdout": "", "stderr": "", "returncode": 0}

    monkeypatch.setattr(utils, "run_command", fake_run)
    monkeypatch.setattr(utils, "command_prefix", lambda: [])

    result = utils.restart_network_manager()
    assert result["restarted"] is True
    assert seen == ["NetworkManager", "network-manager"]
