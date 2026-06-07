"""
IP Reconnaissance engine.
Provides: GeoIP location, DNS lookups, WHOIS, IP reputation, simple port scanning.
"""
import asyncio
import ipaddress
import re
import socket
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from rate_limiter import IP_API_LIMITER, ABUSEIPDB_LIMITER


async def _run_cmd(cmd: list[str], timeout: int = 15) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(stderr.decode(errors="replace").strip() or stdout.decode(errors="replace").strip())
        return stdout.decode(errors="replace")
    except (asyncio.TimeoutError, FileNotFoundError, RuntimeError) as e:
        raise RuntimeError(str(e))


def _is_valid_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def _is_valid_domain(target: str) -> bool:
    return bool(re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$', target))


async def _resolve_dns(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as e:
        raise RuntimeError(f"DNS resolution failed: {e}")


async def _reverse_dns(ip: str) -> str:
    try:
        hostname, _, _ = await asyncio.get_event_loop().run_in_executor(None, socket.gethostbyaddr, ip)
        return hostname
    except (socket.herror, socket.gaierror):
        return ""


async def _dns_lookup(target: str, record_type: str = "ANY") -> list[dict[str, Any]]:
    records = []
    try:
        out = await _run_cmd(["dig", "+short", "+noall", "+answer", target, record_type], timeout=10)
        for line in out.splitlines():
            line = line.strip()
            if line:
                records.append({"type": record_type, "value": line, "ttl": 0})
    except RuntimeError:
        pass
    return records


async def _whois_lookup(target: str) -> dict[str, Any]:
    whois_data: dict[str, Any] = {
        "domain": target, "registrar": "", "creation_date": "", "expiration_date": "",
        "updated_date": "", "name_servers": [], "org_name": "", "org_country": "",
        "abuse_email": "", "abuse_phone": "",
    }
    try:
        out = await _run_cmd(["whois", target], timeout=20)
        patterns = {
            "registrar": [r"Registrar:\s*(.+)", r"registrar:\s*(.+)", r"Sponsoring Registrar:\s*(.+)", r"Registrar Organization:\s*(.+)"],
            "creation_date": [r"Creation Date:\s*(.+)", r"created:\s*(.+)", r"creation_date:\s*(.+)"],
            "expiration_date": [r"Registry Expiry Date:\s*(.+)", r"Expiration Date:\s*(.+)", r"expire:\s*(.+)", r"expiration_date:\s*(.+)"],
            "updated_date": [r"Updated Date:\s*(.+)", r"changed:\s*(.+)", r"updated_date:\s*(.+)"],
            "org_name": [r"OrgName:\s*(.+)", r"org-name:\s*(.+)", r"organization:\s*(.+)", r"person:\s*(.+)"],
            "org_country": [r"Country:\s*(.+)", r"country:\s*(.+)"],
            "abuse_email": [r"Abuse Email:\s*(.+)", r"abuse-mailbox:\s*(.+)", r"e-mail:\s*(.+)"],
            "abuse_phone": [r"Abuse Phone:\s*(.+)", r"phone:\s*(.+)"],
        }
        for key, pattern_list in patterns.items():
            for pat in pattern_list:
                m = re.search(pat, out, re.IGNORECASE)
                if m:
                    val = m.group(1).strip()
                    whois_data[key] = val
                    break
        for m in re.finditer(r"Name Server:\s*(.+)", out, re.IGNORECASE):
            ns = m.group(1).strip().lower()
            if ns not in whois_data["name_servers"]:
                whois_data["name_servers"].append(ns)
        for m in re.finditer(r"nserver:\s*(.+)", out, re.IGNORECASE):
            ns = m.group(1).strip().lower()
            if ns not in whois_data["name_servers"]:
                whois_data["name_servers"].append(ns)
    except (RuntimeError, FileNotFoundError):
        pass
    return whois_data


async def _geolocate_ip(ip: str) -> dict[str, Any]:
    geo: dict[str, Any] = {
        "ip": ip, "country": "", "country_code": "", "region": "", "city": "",
        "latitude": 0.0, "longitude": 0.0, "isp": "", "org": "", "asn": "", "timezone": "",
    }
    try:
        import aiohttp
        async with IP_API_LIMITER:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,city,lat,lon,isp,org,as,timezone",
                    timeout=10,
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data.get("status") == "success":
                            geo.update({
                                "country": data.get("country", ""),
                                "country_code": data.get("countryCode", ""),
                                "region": data.get("region", ""),
                                "city": data.get("city", ""),
                                "latitude": data.get("lat", 0.0),
                                "longitude": data.get("lon", 0.0),
                                "isp": data.get("isp", ""),
                                "org": data.get("org", ""),
                                "asn": data.get("as", ""),
                                "timezone": data.get("timezone", ""),
                            })
    except Exception:
        pass
    return geo


async def _check_reputation(ip: str) -> dict[str, Any]:
    rep: dict[str, Any] = {
        "ip": ip, "is_vpn": False, "is_proxy": False, "is_tor": False,
        "is_datacenter": False, "is_malicious": False, "risk_score": 0,
        "reports": [], "source": "",
    }
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private:
            rep["source"] = "private_range"
            return rep
    except ValueError:
        pass
    import os
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY", "")
    if abuse_key:
        try:
            import aiohttp
            async with ABUSEIPDB_LIMITER:
                async with aiohttp.ClientSession() as session:
                    async with session.get(
                        "https://api.abuseipdb.com/api/v2/check",
                        params={"ipAddress": ip, "maxAgeInDays": "90"},
                        headers={"Key": abuse_key, "Accept": "application/json"},
                        timeout=10,
                    ) as resp:
                        if resp.status == 200:
                            data = (await resp.json()).get("data", {})
                            rep.update({
                                "is_malicious": data.get("abuseConfidenceScore", 0) > 50,
                                "risk_score": data.get("abuseConfidenceScore", 0),
                                "is_vpn": data.get("isVPN", False),
                                "is_proxy": data.get("isProxy", False),
                                "is_tor": data.get("isTor", False),
                                "is_datacenter": data.get("isDatacenter", False),
                                "source": "abuseipdb",
                                "reports": data.get("reports", []),
                            })
                            return rep
        except Exception:
            pass
    return rep


async def _scan_ports_simple(target: str) -> list[dict[str, Any]]:
    common_ports = [22, 21, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995,
                    1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9090, 27017]
    service_map = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 139: "NetBIOS", 143: "IMAP",
        443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
        1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 3306: "MySQL",
        3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
        8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9090: "Webadmin", 27017: "MongoDB",
    }

    async def _check_port(port: int) -> dict | None:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(target, port), timeout=2)
            writer.close()
            await writer.wait_closed()
            banner = ""
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(target, port), timeout=1)
                banner = (await asyncio.wait_for(r.read(1024), timeout=1)).decode(errors="replace").strip()[:100]
                w.close()
                await w.wait_closed()
            except Exception:
                pass
            return {"port": port, "protocol": "tcp", "state": "open",
                    "service": service_map.get(port, "unknown"), "banner": banner}
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return None

    done = await asyncio.gather(*[_check_port(p) for p in common_ports])
    return [r for r in done if r is not None]


async def run_ip_recon(target: str, timeout: int = 30) -> dict[str, Any]:
    scan_id = str(uuid4())
    started_at = datetime.now(timezone.utc).isoformat()
    result: dict[str, Any] = {
        "scan_id": scan_id, "target": target, "status": "running",
        "geo": None, "dns": [], "rDNS": "", "whois": None,
        "reputation": None, "open_ports": [], "duration_seconds": 0.0,
        "started_at": started_at, "completed_at": "", "error": None,
    }
    t0 = datetime.now(timezone.utc)
    errors = []
    ip_target = target
    is_domain = _is_valid_domain(target)
    is_ip = _is_valid_ip(target)

    if is_domain and not is_ip:
        try:
            ip_target = await _resolve_dns(target)
            result["target"] = target
        except RuntimeError as e:
            errors.append(f"DNS resolution: {e}")

    if is_ip or (not is_domain and _is_valid_ip(ip_target)):
        tasks = {}
        if is_ip:
            tasks["geo"] = _geolocate_ip(ip_target)
            tasks["reverse"] = _reverse_dns(ip_target)
            tasks["reputation"] = _check_reputation(ip_target)
            tasks["ports"] = _scan_ports_simple(ip_target)
        if is_domain or is_ip:
            for rt in ("A", "AAAA", "MX", "NS", "TXT"):
                tasks[f"dns_{rt.lower()}"] = _dns_lookup(target, rt)
        tasks["whois"] = _whois_lookup(target)

        results_map = await asyncio.gather(*tasks.values(), return_exceptions=True)
        for idx, name in enumerate(list(tasks.keys())):
            val = results_map[idx]
            if isinstance(val, Exception):
                errors.append(f"{name}: {val}")
                continue
            if name == "geo":
                result["geo"] = val
            elif name == "reverse":
                result["rDNS"] = val
            elif name == "reputation":
                result["reputation"] = val
            elif name == "ports":
                result["open_ports"] = val
            elif name.startswith("dns_"):
                if result["dns"] is None:
                    result["dns"] = []
                result["dns"].extend(val)
            elif name == "whois":
                result["whois"] = val

    elif is_domain:
        tasks = {f"dns_{rt.lower()}": _dns_lookup(target, rt) for rt in ("A", "AAAA", "MX", "NS", "TXT")}
        tasks["whois"] = _whois_lookup(target)
        results_map = await asyncio.gather(*tasks.values(), return_exceptions=True)
        for idx, name in enumerate(list(tasks.keys())):
            val = results_map[idx]
            if isinstance(val, Exception):
                errors.append(f"{name}: {val}")
                continue
            if name.startswith("dns_"):
                if result["dns"] is None:
                    result["dns"] = []
                result["dns"].extend(val)
            elif name == "whois":
                result["whois"] = val

    result["duration_seconds"] = (datetime.now(timezone.utc) - t0).total_seconds()
    result["completed_at"] = datetime.now(timezone.utc).isoformat()
    result["status"] = "completed" if not errors else "degraded"
    if errors:
        result["error"] = "; ".join(errors[:3])
    return result
