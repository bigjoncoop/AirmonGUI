import csv
import glob
import io
import os
import re
import subprocess
import threading
import time
import uuid
from typing import List, Optional, Tuple

from fastapi import HTTPException

from .config import CAPTURE_DIR, MAX_ACTIVE_JOBS
from .state import JOBS

_ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def command_prefix() -> List[str]:
    """Return sudo prefix when not running as root."""
    if os.geteuid() == 0:
        return []
    return ["sudo"]


def new_job_id() -> str:
    return uuid.uuid4().hex


def count_active_jobs() -> int:
    """Number of tool processes currently alive across all job types."""
    return sum(
        1
        for job in JOBS.values()
        if (process := job.get("process")) and process.poll() is None
    )


def enforce_job_quota() -> None:
    """Reject a new job once the concurrent-process limit is reached."""
    if count_active_jobs() >= MAX_ACTIVE_JOBS:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Too many active jobs (limit {MAX_ACTIVE_JOBS}). "
                "Stop a running job before starting another."
            ),
        )


def run_command(command: List[str], timeout: int = 60) -> dict:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "success": completed.returncode == 0,
            "stdout": completed.stdout.strip(),
            "stderr": completed.stderr.strip(),
            "returncode": completed.returncode,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "success": False,
            "stdout": exc.stdout or "",
            "stderr": f"Command timed out after {timeout}s",
            "returncode": -1,
        }


def clean_terminal_output(value: str, max_lines: int = 80) -> str:
    """Convert terminal-style output with ANSI cursor controls into readable lines."""
    if not value:
        return ""
    text = value.replace("\r\n", "\n").replace("\r", "\n")
    text = _ANSI_RE.sub("", text)
    text = _CTRL_RE.sub("", text)
    lines = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.strip():
            lines.append(line)
    return "\n".join(lines[-max_lines:])


def _read_interface_channel(iface: str) -> str:
    """Best-effort channel readback using iw first, iwconfig second."""
    try:
        iw = subprocess.run(
            command_prefix() + ["iw", "dev", iface, "info"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        match = re.search(r"\bchannel\s+(\d+)\b", iw.stdout + iw.stderr, re.IGNORECASE)
        if match:
            return match.group(1)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    try:
        iwconfig = subprocess.run(
            command_prefix() + ["iwconfig", iface],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        match = re.search(r"\bChannel[:=](\d+)\b", iwconfig.stdout + iwconfig.stderr, re.IGNORECASE)
        if match:
            return match.group(1)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return ""


def interface_mode(iface: str) -> str:
    """Return the interface type from `iw dev <iface> info`: 'monitor', 'managed', or ''.

    Empty string means it could not be determined (iw missing, interface gone).
    """
    try:
        info = subprocess.run(
            command_prefix() + ["iw", "dev", iface, "info"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        match = re.search(r"\btype\s+(\w+)", info.stdout + info.stderr, re.IGNORECASE)
        if match:
            return match.group(1).lower()
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return ""


def set_interface_channel(iface: str, channel: str | int, attempts: int = 3) -> dict:
    """Set and verify a wireless interface channel before targeted capture/deauth."""
    target = str(channel).strip()
    if not target.isdigit() or not (1 <= int(target) <= 165):
        raise HTTPException(status_code=400, detail="Channel must be between 1 and 165")

    commands = [
        command_prefix() + ["iw", "dev", iface, "set", "channel", target],
        command_prefix() + ["iwconfig", iface, "channel", target],
    ]
    errors: list[str] = []
    current = ""

    for _ in range(attempts):
        for command in commands:
            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )
                if result.returncode != 0 and result.stderr.strip():
                    errors.append(f"{' '.join(command)}: {result.stderr.strip()}")
            except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
                errors.append(f"{' '.join(command)}: {exc}")
        time.sleep(0.25)
        current = _read_interface_channel(iface)
        if current == target:
            return {
                "success": True,
                "requested": target,
                "current": current,
                "verified": True,
                "method": "direct",
                "stderr": "\n".join(dict.fromkeys(errors)),
            }

    if current and current != target:
        errors.append(f"Requested channel {target}; readback currently reports channel {current}.")
    elif not current:
        errors.append("Requested channel set could not be verified by iw or iwconfig.")

    # The usual cause is a managed interface: managed mode rejects channel changes
    # and reports no channel back. Say so instead of a bare "unknown". Only flag
    # "managed" — an AP/mesh or a renamed monitor VIF can still capture, so don't
    # mislabel those (matches the scan-start guard in routes/airodump.py).
    if interface_mode(iface) == "managed":
        errors.append(
            f"{iface} is in managed mode, not monitor mode. Enable monitor mode "
            f"first (usually creates {iface}mon)."
        )

    return {
        "success": False,
        "requested": target,
        "current": current,
        "verified": False,
        "method": "direct",
        "stderr": "\n".join(dict.fromkeys(errors)),
    }


def stop_conflicting_airodump_jobs(interface: str) -> list[str]:
    """Stop active scan jobs on the same interface before a channel-locked action."""
    stopped: list[str] = []
    for job_id, job in JOBS.items():
        if job.get("type") != "airodump" or job.get("interface") != interface:
            continue
        process = job.get("process")
        if not process or process.poll() is not None:
            continue
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
        log_handle = job.get("log_handle")
        if log_handle and not log_handle.closed:
            log_handle.close()
        stopped.append(job_id)
    return stopped


def sanitize_name(value: str) -> str:
    """Strip unsafe characters from user-supplied file name components."""
    return re.sub(r"[^a-zA-Z0-9._-]", "_", value.strip())


def safe_capture_path(name: str) -> str:
    """Resolve a capture name to an absolute path inside the capture directory.

    Rejects traversal that escapes the directory and any name that is (or
    resolves through) a symlink, so a planted link cannot redirect a root write
    outside the capture directory.
    """
    base = os.path.realpath(CAPTURE_DIR)
    joined = os.path.join(base, name)
    if os.path.islink(joined):
        raise HTTPException(status_code=400, detail="Invalid capture path")
    candidate = os.path.realpath(joined)
    if candidate != base and not candidate.startswith(base + os.sep):
        raise HTTPException(status_code=400, detail="Invalid capture path")
    return candidate


def ensure_capture_dir(path: str) -> str:
    """Create the capture directory privately and refuse an unsafe one.

    Run at startup. A symlinked, non-directory, or wrong-owner path is rejected
    rather than written into as root. The directory is forced to mode 0700.
    """
    if os.path.islink(path):
        raise RuntimeError(f"Capture directory {path!r} is a symlink; refusing to use it.")
    if os.path.exists(path):
        if not os.path.isdir(path):
            raise RuntimeError(f"Capture path {path!r} is not a directory.")
    else:
        os.makedirs(path, mode=0o700, exist_ok=True)
    if os.lstat(path).st_uid != os.geteuid():
        raise RuntimeError(
            f"Capture directory {path!r} is not owned by the current user; refusing to use it."
        )
    os.chmod(path, 0o700)
    return path


def secure_open(path: str, mode: str = "r", *, encoding: str = "utf-8"):
    """Open a file without following a final symlink, creating it mode 0600.

    Used for every log and capture-adjacent file the backend writes. O_NOFOLLOW
    makes a planted symlink fail instead of letting a root write clobber its
    target; the 0600 mode keeps the contents private.
    """
    if "a" in mode:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
    elif "w" in mode:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    else:
        flags = os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    if "b" in mode:
        return os.fdopen(fd, mode)
    return os.fdopen(fd, mode, encoding=encoding)


def latest_airodump_path(output_prefix: str, extension: str, start_time: int) -> str:
    """Return the newest <prefix>-NN.<ext> written for a job, falling back to -01.

    airodump-ng never overwrites an existing capture: a reused prefix advances the
    numeric suffix (-02, -03, ...). Resolving the newest file at read time avoids
    returning stale or empty data from a hardcoded -01 path.
    """
    pattern = re.compile(rf"^{re.escape(output_prefix)}-\d+\.{re.escape(extension)}$")
    paths = [p for p in glob.glob(f"{output_prefix}-*.{extension}") if pattern.match(p)]
    recent = [p for p in paths if os.path.getmtime(p) >= start_time - 1]
    if not recent:
        return f"{output_prefix}-01.{extension}"
    return max(recent, key=os.path.getmtime)


def parse_airmon_interfaces(output: str) -> List[dict]:
    lines = [line for line in output.splitlines() if line.strip()]
    if not lines:
        return []

    header_index = None
    for i, line in enumerate(lines):
        lower = line.strip().lower()
        if lower.startswith("interface") or lower.startswith("phy"):
            header_index = i
            break

    if header_index is None or header_index + 1 >= len(lines):
        return []

    header_line = lines[header_index].strip()
    headers = re.split(r"\s{2,}|\t", header_line)
    headers = [h.strip().lower() for h in headers]

    parsed = []
    for row in lines[header_index + 1 :]:
        columns = re.split(r"\s{2,}|\t", row.strip())
        if len(columns) < 2:
            continue
        entry = {headers[i]: columns[i] for i in range(min(len(headers), len(columns)))}
        # Detect monitor mode heuristically
        iface_name = entry.get("interface", "")
        entry["monitor_mode"] = iface_name.endswith("mon")
        parsed.append(entry)

    return parsed


def read_privileged_text(path: str) -> str | None:
    """Read a text file, falling back to a privileged read when it is denied.

    airodump-ng runs under sudo, so its .csv/.cap output is owned by root with
    mode 0600. The backend runs unprivileged and cannot open those files
    directly, which previously surfaced as an HTTP 500 on every results poll.
    When a direct read is refused, re-read through the same sudo prefix used to
    launch the tool.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return handle.read()
    except PermissionError:
        result = run_command(command_prefix() + ["cat", path], timeout=30)
        if result["success"]:
            return result["stdout"]
        return None
    except OSError:
        return None


# Keep the most recent slice of a tool's output on disk. airodump-ng (and other
# aircrack-ng tools) repaint their full ANSI screen many times per second, so a
# plain stdout redirect grows the log without bound — scans were leaving behind
# .log files of several hundred MB each. The latest screen frame always holds the
# current table, so a trailing window loses nothing useful.
DEFAULT_LOG_CAP_BYTES = 256 * 1024


def _write_capped_log(log_path: str, data: bytes) -> None:
    """Replace the log with the given bytes, without following a symlink."""
    try:
        fd = os.open(
            log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
        )
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
    except OSError:
        pass


def _drain_to_capped_log(process: subprocess.Popen, log_path: str, cap_bytes: int) -> None:
    buf = bytearray()
    last_flush = 0.0
    stream = process.stdout
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > cap_bytes:
                del buf[: len(buf) - cap_bytes]
            now = time.monotonic()
            # Throttle disk writes: airodump-ng emits many KB/s, but one flush a
            # second keeps the on-disk tail fresh without constant rewriting.
            if now - last_flush >= 1.0:
                _write_capped_log(log_path, bytes(buf))
                last_flush = now
    except (OSError, ValueError):
        pass
    finally:
        _write_capped_log(log_path, bytes(buf))
        try:
            stream.close()
        except OSError:
            pass


def start_capped_log(
    command: List[str], log_path: str, cap_bytes: int = DEFAULT_LOG_CAP_BYTES
) -> Tuple[subprocess.Popen, threading.Thread]:
    """Launch a process, draining its output into a size-capped log file.

    Returns the process and the daemon thread draining it. The thread keeps only
    the trailing ``cap_bytes`` of output on disk, so a long-running, chatty tool
    cannot fill the capture directory.
    """
    # Create the file up front so a results poll finds it before the first flush.
    secure_open(log_path, "w").close()
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
    )
    thread = threading.Thread(
        target=_drain_to_capped_log,
        args=(process, log_path, cap_bytes),
        daemon=True,
    )
    thread.start()
    return process, thread


def parse_airodump_csv(path: str) -> dict:
    if not os.path.exists(path):
        return {"networks": [], "clients": []}

    content = read_privileged_text(path)
    if content is None:
        return {"networks": [], "clients": []}

    networks: List[dict] = []
    clients: List[dict] = []
    section = "networks"
    headers: List[str] = []

    reader = csv.reader(io.StringIO(content))
    for row in reader:
        if not row:
            section = "separator"
            headers = []
            continue
        if row[0].strip().lower() == "station mac":
            section = "clients"
            headers = [col.strip() for col in row]
            continue
        if section == "separator":
            headers = [col.strip() for col in row]
            section = "networks"
            continue
        if not headers:
            headers = [col.strip() for col in row]
            continue

        entry = {headers[i]: row[i].strip() for i in range(min(len(headers), len(row)))}
        if section == "clients":
            clients.append(entry)
        else:
            networks.append(entry)

    return {"networks": networks, "clients": clients}


def restart_network_manager() -> dict:
    """Best-effort (re)start of NetworkManager after monitor mode.

    `airmon-ng check kill` stops NetworkManager (and friends) so they cannot
    reclaim the adapter, but nothing ever starts them again — leaving the host
    with no normal Wi-Fi once monitor mode is turned off. `systemctl start` is a
    no-op when the service is already running, so this is safe to call whenever
    monitor mode is stopped or the app shuts down.

    Returns ``{"restarted": bool, "detail": str}``; never raises.
    """
    attempts: List[str] = []
    restarted = False
    for service in ("NetworkManager", "network-manager"):
        res = run_command(command_prefix() + ["systemctl", "start", service], timeout=30)
        if res["success"]:
            attempts.append(f"{service}: started")
            restarted = True
            break
        err = (res.get("stderr") or "").lower()
        # "Unit network-manager.service not found" → try the other name quietly.
        if "not found" in err or "could not be found" in err:
            continue
        attempts.append(f"{service}: {res.get('stderr') or 'failed'}")
    if not attempts:
        attempts.append("no NetworkManager service found")
    return {"restarted": restarted, "detail": "; ".join(attempts)}


def guard_portal_adapter(interface: str | None = None) -> None:
    """Prevent legacy wireless operations from changing a reserved portal radio."""
    from .portal.service import manager
    active = manager.last.get('state') not in ('stopped', None)
    reserved = [manager.last.get('configuration', {}).get('interface')] if active else []
    if manager.scan_interface:
        reserved.append(manager.scan_interface)
    for name in filter(None, reserved):
        if interface is None or interface == name:
            raise HTTPException(409, 'Adapter is reserved by Captive Portal. Stop its session or scan first.')
        from pathlib import Path
        first = Path('/sys/class/net', name, 'phy80211')
        second = Path('/sys/class/net', interface, 'phy80211')
        if first.exists() and second.exists() and first.resolve() == second.resolve():
            raise HTTPException(409, 'Physical radio is reserved by Captive Portal')
