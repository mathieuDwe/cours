"""
Real network brute-force engine.
Supports SSH (paramiko), FTP (ftplib), HTTP Basic Auth (httpx).
"""
import asyncio
import socket
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


class ScanStore:
    _scans: dict[str, dict[str, Any]] = {}

    @classmethod
    def set(cls, scan_id: str, data: dict[str, Any]) -> None:
        cls._scans[scan_id] = data

    @classmethod
    def get(cls, scan_id: str) -> dict[str, Any] | None:
        return cls._scans.get(scan_id)


async def _check_port(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


async def _try_ssh_bruteforce(host: str, port: int, username: str, password: str,
                               timeout: float = 5.0) -> dict[str, Any]:
    def _attempt() -> dict[str, Any]:
        import paramiko
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(hostname=host, port=port, username=username, password=password,
                           timeout=timeout, look_for_keys=False, allow_agent=False)
            client.close()
            return {"success": True, "banner": f"SSH {host}:{port}"}
        except paramiko.AuthenticationException:
            return {"success": False, "error": "auth_failed"}
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            return {"success": False, "error": str(e)}
        except Exception as e:
            return {"success": False, "error": str(e)}
    return await asyncio.to_thread(_attempt)


async def _try_ftp_bruteforce(host: str, port: int, username: str, password: str,
                               timeout: float = 5.0) -> dict[str, Any]:
    def _attempt() -> dict[str, Any]:
        import ftplib
        try:
            ftp = ftplib.FTP()
            ftp.connect(host, port, timeout=timeout)
            ftp.login(username, password)
            banner = ftp.welcome or f"FTP {host}:{port}"
            ftp.quit()
            return {"success": True, "banner": banner}
        except ftplib.error_perm:
            return {"success": False, "error": "auth_failed"}
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            return {"success": False, "error": str(e)}
        except Exception as e:
            return {"success": False, "error": str(e)}
    return await asyncio.to_thread(_attempt)


async def _try_http_bruteforce(host: str, port: int, username: str, password: str,
                                timeout: float = 5.0) -> dict[str, Any]:
    import httpx
    try:
        scheme = "https" if port == 443 else "http"
        url = f"{scheme}://{host}:{port}/"
        async with httpx.AsyncClient(timeout=timeout, verify=False) as client:
            resp = await client.get(url, auth=(username, password))
            if resp.status_code == 200:
                return {"success": True, "banner": f"HTTP {host}:{port} — {resp.status_code}"}
            elif resp.status_code == 401:
                return {"success": False, "error": "auth_failed"}
            else:
                return {"success": False, "error": f"http_{resp.status_code}"}
    except Exception as e:
        return {"success": False, "error": str(e)}


SERVICE_HANDLERS = {
    "SSH": _try_ssh_bruteforce,
    "FTP": _try_ftp_bruteforce,
    "HTTP": _try_http_bruteforce,
    "HTTPS": _try_http_bruteforce,
}

DEFAULT_PORTS = {"SSH": 22, "FTP": 21, "HTTP": 80, "HTTPS": 443}

ALL_SERVICES = ["SSH", "FTP", "HTTP", "HTTPS"]


async def _bruteforce_single(
    host: str,
    service: str,
    port: int,
    usernames: list[str],
    passwords: list[str],
    delay_ms: int,
    max_attempts: int,
    started_at: str,
) -> dict[str, Any]:
    """Brute force one service. Retourne un dict de résultats individuels."""
    import asyncio

    handler = SERVICE_HANDLERS.get(service)
    if not handler:
        return {
            "service": service, "port": port, "status": "error",
            "error": "Service non supporté", "attempts": 0,
            "success": False, "credentials": None,
            "logs": [f"[ERR] Service non supporté: {service}"],
            "duration_seconds": 0,
        }

    is_open = await _check_port(host, port)
    if not is_open:
        return {
            "service": service, "port": port, "status": "error",
            "error": f"Port {port} fermé", "attempts": 0,
            "success": False, "credentials": None,
            "logs": [f"[ERR] Port {port} fermé sur {host}"],
            "duration_seconds": 0,
        }

    logs = [f"[OK] Port {port} ouvert — test de {len(usernames)}×{len(passwords)} identifiants"]
    attempt = 0
    found_credentials = None
    total_possible = min(len(usernames) * len(passwords), max_attempts)
    svc_start = datetime.now(timezone.utc)

    for username in usernames:
        if found_credentials:
            break
        for password in passwords:
            if attempt >= max_attempts:
                break
            result = await handler(host, port, username, password)
            attempt += 1
            if result.get("success"):
                found_credentials = {"user": username, "pass": password}
                logs.append(f"[ALERTE] {service} — Accès trouvé! {username}:{password}")
                break
            elif attempt <= 5 or attempt % 15 == 0:
                logs.append(f"  [{attempt}/{total_possible}] {username}:{password} → refusé")
            if delay_ms > 0:
                await asyncio.sleep(delay_ms / 1000)

    duration = (datetime.now(timezone.utc) - svc_start).total_seconds()

    if found_credentials:
        logs.append(f"[SUCCÈS] {service} — Identifiants valides: {found_credentials['user']} / {found_credentials['pass']}")
    else:
        logs.append(f"[FIN] {service} — Aucun accès après {attempt} tentatives.")

    return {
        "service": service, "port": port, "status": "completed",
        "attempts": attempt, "total_possible": total_possible,
        "success": found_credentials is not None,
        "credentials": found_credentials, "logs": logs,
        "duration_seconds": duration,
    }


async def run_bruteforce_all(
    host: str,
    usernames: list[str] | None = None,
    passwords: list[str] | None = None,
    delay_ms: int = 500,
    max_attempts: int = 100,
) -> dict[str, Any]:
    """Brute force tous les services supportés (SSH, FTP, HTTP, HTTPS)."""
    scan_id = str(uuid4())
    started_at = datetime.now(timezone.utc).isoformat()

    if usernames is None:
        usernames = ["admin", "root", "user", "test", "guest", "administrator"]
    if passwords is None:
        passwords = ["admin", "password", "123456", "root", "admin123",
                      "Password123", "letmein", "welcome"]

    master_logs = []
    master_logs.append(f"═══════════════════════════════════")
    master_logs.append(f"BRUTEFORCE MULTI-SERVICES sur {host}")
    master_logs.append(f"═══════════════════════════════════")
    master_logs.append(f"Tentatives: {len(usernames)} users × {len(passwords)} passwords × {len(ALL_SERVICES)} services")

    service_results = []
    overall_success = False
    all_credentials = []

    for svc in ALL_SERVICES:
        port = DEFAULT_PORTS[svc]
        master_logs.append(f"")
        master_logs.append(f"── [{svc}] Port {port} ──")
        result = await _bruteforce_single(
            host, svc, port, usernames, passwords,
            delay_ms, max_attempts, started_at,
        )
        service_results.append(result)
        for line in result.get("logs", []):
            master_logs.append(f"  {line}")
        if result.get("success"):
            overall_success = True
            all_credentials.append(result["credentials"])

    completed_at = datetime.now(timezone.utc).isoformat()
    duration = (datetime.fromisoformat(completed_at) - datetime.fromisoformat(started_at)).total_seconds()

    master_logs.append(f"")
    master_logs.append(f"═══════════════════════════════════")
    if all_credentials:
        master_logs.append(f"[RÉSULTAT] {len(all_credentials)} accès trouvé(s)!")
        for c in all_credentials:
            master_logs.append(f"  → {c['user']} / {c['pass']}")
    else:
        master_logs.append(f"[RÉSULTAT] Aucun accès trouvé sur les {len(ALL_SERVICES)} services.")
    master_logs.append(f"═══════════════════════════════════")

    result = {
        "scan_id": scan_id,
        "host": host,
        "service": "ALL",
        "status": "completed",
        "started_at": started_at,
        "completed_at": completed_at,
        "duration_seconds": duration,
        "success": overall_success,
        "credentials": all_credentials[0] if all_credentials else None,
        "services": service_results,
        "logs": master_logs,
    }

    ScanStore.set(scan_id, result)
    return result


async def run_bruteforce(
    host: str,
    service: str = "SSH",
    port: int | None = None,
    usernames: list[str] | None = None,
    passwords: list[str] | None = None,
    delay_ms: int = 500,
    max_attempts: int = 100,
) -> dict[str, Any]:
    # Si "ALL", lancer tous les services
    if service.upper() == "ALL":
        return await run_bruteforce_all(host, usernames, passwords, delay_ms, max_attempts)

    scan_id = str(uuid4())
    started_at = datetime.now(timezone.utc).isoformat()

    if usernames is None:
        usernames = ["admin", "root", "user", "test", "guest", "administrator"]
    if passwords is None:
        passwords = ["admin", "password", "123456", "root", "admin123",
                      "Password123", "letmein", "welcome"]

    port = port or DEFAULT_PORTS.get(service.upper(), 22)

    is_open = await _check_port(host, port)
    if not is_open:
        return {"scan_id": scan_id, "host": host, "service": service, "port": port,
                "status": "error", "error": f"Port {port} closed or unreachable",
                "started_at": started_at,
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "duration_seconds": 0, "attempts": 0, "success": False,
                "credentials": None, "logs": [f"[ERR] Port {port} fermé sur {host}"]}

    handler = SERVICE_HANDLERS.get(service.upper())
    if not handler:
        return {"scan_id": scan_id, "host": host, "service": service, "port": port,
                "status": "error", "error": f"Service non supporté: {service}",
                "started_at": started_at,
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "duration_seconds": 0, "attempts": 0, "success": False,
                "credentials": None, "logs": [f"[ERR] Service non supporté: {service}"]}

    logs = [f"[OK] Port {port} ouvert sur {host}, début du bruteforce {service}..."]
    logs.append(f"[INFO] {len(usernames)} users × {len(passwords)} passwords = {len(usernames) * len(passwords)} tentatives")

    attempt = 0
    found_credentials = None
    total_attempts = min(len(usernames) * len(passwords), max_attempts)

    for u_idx, username in enumerate(usernames):
        if found_credentials:
            break
        for p_idx, password in enumerate(passwords):
            if attempt >= max_attempts:
                break
            result = await handler(host, port, username, password)
            attempt += 1
            if result.get("success"):
                found_credentials = {"user": username, "pass": password}
                logs.append(f"[ALERTE] Accès trouvé! {username}:{password}")
                break
            elif attempt <= 10 or attempt % 10 == 0:
                logs.append(f"  [{attempt}/{total_attempts}] {username}:{password} → refusé")
            if delay_ms > 0:
                await asyncio.sleep(delay_ms / 1000)

    completed_at = datetime.now(timezone.utc).isoformat()
    duration = (datetime.fromisoformat(completed_at) - datetime.fromisoformat(started_at)).total_seconds()

    if found_credentials:
        logs.append(f"[SUCCÈS] Identifiants valides: {found_credentials['user']} / {found_credentials['pass']}")
    else:
        logs.append(f"[FIN] Aucun accès trouvé après {attempt} tentatives.")

    result = {
        "scan_id": scan_id, "host": host, "service": service, "port": port,
        "status": "completed", "started_at": started_at, "completed_at": completed_at,
        "duration_seconds": duration, "attempts": attempt,
        "total_possible": total_attempts, "success": found_credentials is not None,
        "credentials": found_credentials, "logs": logs,
    }

    ScanStore.set(scan_id, result)
    return result
