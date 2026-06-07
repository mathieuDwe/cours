"""
Wi-Fi and wired reconnaissance engine.
Scans Wi-Fi networks (SSID, BSSID, channel, signal, encryption)
and wired devices via ARP.
"""
import asyncio
import re
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


async def _run_cmd(cmd: list[str], timeout: int = 15) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(stderr.decode(errors="replace").strip())
        return stdout.decode(errors="replace")
    except (asyncio.TimeoutError, FileNotFoundError, RuntimeError) as e:
        raise RuntimeError(str(e))


def _parse_iwlist_scan(raw: str) -> list[dict[str, Any]]:
    networks = []
    current: dict[str, Any] = {}
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("Cell"):
            if current:
                networks.append(current)
            current = {"ssid": "", "bssid": "", "channel": 0,
                        "signal_dbm": 0, "encryption": "", "mode": ""}
            m = re.search(r"Address:\s*([0-9A-Fa-f:]{17})", line)
            if m:
                current["bssid"] = m.group(1).upper()
        elif 'ESSID:' in line:
            m = re.search(r'ESSID:"(.+)"', line)
            if m:
                current["ssid"] = m.group(1)
        elif "Channel:" in line:
            m = re.search(r"Channel[:\s]*(\d+)", line)
            if m:
                current["channel"] = int(m.group(1))
        elif "Signal level" in line:
            m = re.search(r"Signal level[=:](-?\d+)\s*dBm", line)
            if m:
                current["signal_dbm"] = int(m.group(1))
        elif "Encryption key:" in line:
            if "off" in line.lower():
                current["encryption"] = "Ouvret"
            else:
                current["encryption"] = "Oui"
        elif "IE:" in line and any(w in line for w in ("WPA", "WPA2", "WPA3")):
            if "WPA3" in line:
                current["encryption"] = "WPA3"
            elif "WPA2" in line and "WPA" not in current.get("encryption", ""):
                current["encryption"] = "WPA2"
            elif "WPA" in line and current.get("encryption") in ("Oui", ""):
                current["encryption"] = "WPA"
        elif "Mode:" in line:
            m = re.search(r"Mode[:\s]*(\S+)", line)
            if m:
                current["mode"] = m.group(1)
    if current:
        networks.append(current)
    return networks


def _parse_arp_scan(raw: str) -> list[dict[str, Any]]:
    devices = []
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            ip = parts[0].strip()
            mac = parts[1].strip().upper()
            vendor = parts[2].strip() if len(parts) > 2 else ""
            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip) and \
               re.match(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$", mac):
                devices.append({"ip": ip, "mac": mac, "vendor": vendor,
                                "hostname": "", "status": "up"})
    return devices


def _parse_ip_neigh(raw: str) -> list[dict[str, Any]]:
    devices = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "dev":
            ip = parts[0].strip()
            mac = parts[4].strip().upper() if len(parts) > 4 else ""
            state = parts[-1] if len(parts) > 5 else ""
            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
                devices.append({"ip": ip, "mac": mac, "vendor": "",
                                "hostname": "", "status": state})
    return devices


async def _scan_wifi_real(interface: str | None, timeout: int) -> list[dict[str, Any]]:
    if not interface:
        try:
            out = await _run_cmd(["iwconfig"], timeout=10)
            for line in out.splitlines():
                if "IEEE 802.11" in line:
                    interface = line.split()[0]
                    break
        except RuntimeError:
            pass
    if not interface:
        raise RuntimeError("Aucune interface Wi-Fi trouvée")
    raw = await _run_cmd(["iwlist", interface, "scan"], timeout=timeout)
    return _parse_iwlist_scan(raw)


async def _scan_wired_real(timeout: int) -> list[dict[str, Any]]:
    try:
        raw = await _run_cmd(["arp-scan", "--local", "--timeout", str(timeout)], timeout=timeout + 10)
        devices = _parse_arp_scan(raw)
        if devices:
            return devices
    except (RuntimeError, FileNotFoundError):
        pass
    try:
        raw = await _run_cmd(["ip", "neigh"], timeout=10)
        return _parse_ip_neigh(raw)
    except RuntimeError:
        raise RuntimeError("Impossible de scanner le réseau filaire")


async def run_wifi_scan(interface: str | None = None, timeout: int = 30) -> dict[str, Any]:
    scan_id = str(uuid4())
    started_at = datetime.now(timezone.utc).isoformat()
    result: dict[str, Any] = {
        "scan_id": scan_id, "status": "running", "interface": interface or "",
        "wifi_networks": [], "wired_devices": [],
        "total_wifi": 0, "total_wired": 0, "duration_seconds": 0.0,
        "started_at": started_at, "completed_at": "", "error": None,
    }
    t0 = datetime.now(timezone.utc)

    errors: list[str] = []

    try:
        result["wifi_networks"] = await _scan_wifi_real(interface, timeout)
        result["interface"] = interface or "auto-détecté"
    except (RuntimeError, FileNotFoundError) as e:
        errors.append(f"Wi-Fi: {e}")

    try:
        result["wired_devices"] = await _scan_wired_real(timeout)
    except (RuntimeError, FileNotFoundError) as e:
        errors.append(f"Filaire: {e}")

    result["total_wifi"] = len(result["wifi_networks"])
    result["total_wired"] = len(result["wired_devices"])
    result["duration_seconds"] = (datetime.now(timezone.utc) - t0).total_seconds()
    result["completed_at"] = datetime.now(timezone.utc).isoformat()
    if errors:
        result["error"] = " | ".join(errors)
    result["status"] = "completed" if len(errors) < 2 else "error"
    return result
