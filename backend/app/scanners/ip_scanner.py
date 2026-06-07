"""
Moteur de reconnaissance IP.
Fournit : géolocalisation IP, DNS reverse, WHOIS, réputation IP, scan de ports simple.
"""

import asyncio
import ipaddress
import re
import socket
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from app.scanners.rate_limiter import IP_API_LIMITER, ABUSEIPDB_LIMITER


async def _run_cmd(cmd: list[str], timeout: int = 15) -> str:
    """Exécute une commande shell et retourne la sortie."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(stderr.decode(errors="replace").strip() or stdout.decode(errors="replace").strip())
        return stdout.decode(errors="replace")
    except (asyncio.TimeoutError, FileNotFoundError, RuntimeError) as e:
        raise RuntimeError(str(e))


def _is_valid_ip(target: str) -> bool:
    """Vérifie si la cible est une IP valide."""
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def _is_valid_domain(target: str) -> bool:
    """Vérifie si la cible ressemble à un nom de domaine."""
    return bool(re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$', target))


async def _resolve_dns(target: str) -> str:
    """Résout un nom de domaine en IP."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as e:
        raise RuntimeError(f"Résolution DNS échouée: {e}")


async def _reverse_dns(ip: str) -> str:
    """Effectue une résolution DNS inverse."""
    try:
        hostname, _, _ = await asyncio.get_event_loop().run_in_executor(None, socket.gethostbyaddr, ip)
        return hostname
    except (socket.herror, socket.gaierror):
        return ""


async def _dns_lookup(target: str, record_type: str = "ANY") -> list[dict[str, Any]]:
    """Interroge les enregistrements DNS via dig."""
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
    """Effectue une recherche WHOIS via whois."""
    whois_data: dict[str, Any] = {
        "domain": target,
        "registrar": "",
        "creation_date": "",
        "expiration_date": "",
        "updated_date": "",
        "name_servers": [],
        "org_name": "",
        "org_country": "",
        "abuse_email": "",
        "abuse_phone": "",
    }
    try:
        out = await _run_cmd(["whois", target], timeout=20)

        # Parsing patterns communs WHOIS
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
                    if key == "name_servers":
                        whois_data[key].append(val)
                    else:
                        whois_data[key] = val
                    break

        # Name servers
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
    """Géolocalisation IP via ip-api.com (API gratuite)."""
    geo: dict[str, Any] = {
        "ip": ip,
        "country": "",
        "country_code": "",
        "region": "",
        "city": "",
        "latitude": 0.0,
        "longitude": 0.0,
        "isp": "",
        "org": "",
        "asn": "",
        "timezone": "",
    }
    try:
        import aiohttp
        async with IP_API_LIMITER:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,city,lat,lon,isp,org,as,timezone", timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data.get("status") == "success":
                            geo["country"] = data.get("country", "")
                            geo["country_code"] = data.get("countryCode", "")
                            geo["region"] = data.get("region", "")
                            geo["city"] = data.get("city", "")
                            geo["latitude"] = data.get("lat", 0.0)
                            geo["longitude"] = data.get("lon", 0.0)
                            geo["isp"] = data.get("isp", "")
                            geo["org"] = data.get("org", "")
                            geo["asn"] = data.get("as", "")
                            geo["timezone"] = data.get("timezone", "")
    except ImportError:
        pass  # aiohttp pas installé, on utilise les données simulées
    except Exception:
        pass

    return geo


async def _check_reputation(ip: str) -> dict[str, Any]:
    """Vérifie la réputation d'une IP via AbuseIPDB ou données simulées."""
    rep: dict[str, Any] = {
        "ip": ip,
        "is_vpn": False,
        "is_proxy": False,
        "is_tor": False,
        "is_datacenter": False,
        "is_malicious": False,
        "risk_score": 0,
        "reports": [],
        "source": "",
    }
    # Vérification basique : IPs privées sont sûres
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private:
            rep["is_datacenter"] = False
            rep["risk_score"] = 0
            rep["source"] = "private_range"
            return rep
    except ValueError:
        pass

    # Tentative d'appel AbuseIPDB si une clé est configurée
    import os
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY", "")
    if abuse_key:
        try:
            import aiohttp
            async with ABUSEIPDB_LIMITER:
                async with aiohttp.ClientSession() as session:
                    async with session.get(
                        f"https://api.abuseipdb.com/api/v2/check",
                        params={"ipAddress": ip, "maxAgeInDays": "90"},
                        headers={"Key": abuse_key, "Accept": "application/json"},
                        timeout=10,
                    ) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            d = data.get("data", {})
                            rep["is_malicious"] = d.get("abuseConfidenceScore", 0) > 50
                            rep["risk_score"] = d.get("abuseConfidenceScore", 0)
                            rep["is_vpn"] = d.get("isVPN", False)
                            rep["is_proxy"] = d.get("isProxy", False)
                            rep["is_tor"] = d.get("isTor", False)
                            rep["is_datacenter"] = d.get("isDatacenter", False)
                            rep["source"] = "abuseipdb"
                            rep["reports"] = d.get("reports", [])
                            return rep
        except Exception:
            pass

    # Données simulées basées sur la classe d'IP
    try:
        first_octet = int(ip.split(".")[0])
        if first_octet in (10, 172, 192):
            rep["source"] = "simulated_private"
        elif first_octet < 50:
            rep["risk_score"] = 15
            rep["source"] = "simulated_ranges"
        else:
            rep["risk_score"] = 5
            rep["source"] = "simulated_public"
    except (ValueError, IndexError):
        pass

    return rep


async def _scan_ports_simple(target: str) -> list[dict[str, Any]]:
    """Scan de ports simple avec connect TCP pour les ports communs."""
    common_ports = [22, 21, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9090, 27017]
    results = []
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
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(target, port),
                timeout=2,
            )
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
            return {
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": service_map.get(port, "unknown"),
                "banner": banner,
            }
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return None

    tasks = [_check_port(p) for p in common_ports]
    done = await asyncio.gather(*tasks)
    for r in done:
        if r is not None:
            results.append(r)
    return results


async def run_ip_recon(target: str, timeout: int = 30) -> dict[str, Any]:
    """
    Lance une reconnaissance IP complète : géolocalisation, DNS, WHOIS, réputation, ports.
    """
    scan_id = str(uuid4())
    started_at = datetime.now(timezone.utc).isoformat()
    result: dict[str, Any] = {
        "scan_id": scan_id,
        "target": target,
        "status": "running",
        "geo": None,
        "dns": [],
        "rDNS": "",
        "whois": None,
        "reputation": None,
        "open_ports": [],
        "duration_seconds": 0.0,
        "started_at": started_at,
        "completed_at": "",
        "error": None,
    }

    t0 = datetime.now(timezone.utc)
    errors = []

    # Déterminer si la cible est une IP, un domaine ou un range
    ip_target = target
    is_domain = _is_valid_domain(target)
    is_ip = _is_valid_ip(target)

    if is_domain and not is_ip:
        # Résoudre le domaine en IP
        try:
            ip_target = await _resolve_dns(target)
            result["target"] = target
            result["geo"] = {"ip": ip_target, "country": "", "country_code": "", "region": "", "city": "", "latitude": 0.0, "longitude": 0.0, "isp": "", "org": "", "asn": "", "timezone": ""}
        except RuntimeError as e:
            errors.append(f"Résolution DNS: {e}")

    if is_ip or (not is_domain and _is_valid_ip(ip_target)):
        # IP valide → toutes les vérifications
        tasks = {}

        if is_ip:
            tasks["geo"] = _geolocate_ip(ip_target)
            tasks["reverse"] = _reverse_dns(ip_target)
            tasks["reputation"] = _check_reputation(ip_target)
            tasks["ports"] = _scan_ports_simple(ip_target)

        if is_domain or is_ip:
            tasks["dns_a"] = _dns_lookup(target, "A")
            tasks["dns_aaaa"] = _dns_lookup(target, "AAAA")
            tasks["dns_mx"] = _dns_lookup(target, "MX")
            tasks["dns_ns"] = _dns_lookup(target, "NS")
            tasks["dns_txt"] = _dns_lookup(target, "TXT")

        tasks["whois"] = _whois_lookup(target)

        # Exécuter en parallèle
        results_map = await asyncio.gather(*tasks.values(), return_exceptions=True)

        task_names = list(tasks.keys())
        for idx, name in enumerate(task_names):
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
        # Domaine seulement : DNS + WHOIS
        tasks = {
            "dns_a": _dns_lookup(target, "A"),
            "dns_aaaa": _dns_lookup(target, "AAAA"),
            "dns_mx": _dns_lookup(target, "MX"),
            "dns_ns": _dns_lookup(target, "NS"),
            "dns_txt": _dns_lookup(target, "TXT"),
            "whois": _whois_lookup(target),
        }
        results_map = await asyncio.gather(*tasks.values(), return_exceptions=True)
        task_names = list(tasks.keys())
        for idx, name in enumerate(task_names):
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

    # Finalisation
    result["duration_seconds"] = (datetime.now(timezone.utc) - t0).total_seconds()
    result["completed_at"] = datetime.now(timezone.utc).isoformat()
    result["status"] = "completed" if not errors else "degraded"
    if errors:
        result["error"] = "; ".join(errors[:3])

    return result
