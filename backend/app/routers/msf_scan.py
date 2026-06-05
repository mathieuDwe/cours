"""
Routeur pour les scans et exploits Metasploit.
Supporte les modules exploit, auxiliary et post.
"""

from fastapi import APIRouter, HTTPException, status

from app.models.schemas import MsfScanRequest, MsfExploitRequest
from app.scanners.msf_scanner import run_msf_scan, run_msf_exploit, run_msf_post, get_msf_modules
from app.scanners.scan_manager import ScanStore

router = APIRouter(prefix="/api/msf", tags=["Metasploit"])


@router.post("/scan", status_code=status.HTTP_201_CREATED)
async def start_msf_scan(payload: MsfScanRequest) -> dict:
    """
    Lance un scan Metasploit réel (ou simulé en fallback).
    Types de modules supportés : exploit, auxiliary, post.
    """
    result = await run_msf_scan(
        target=payload.target,
        module_type=payload.module_type,
        module=payload.module,
        payload=payload.payload,
        port=payload.port,
        timeout=payload.timeout,
    )

    ScanStore.set(result["scan_id"], result)

    return result


@router.post("/exploit", status_code=status.HTTP_201_CREATED)
async def start_msf_exploit(payload: MsfExploitRequest) -> dict:
    """
    Lance un exploit Metasploit sur la cible spécifiée.
    """
    result = await run_msf_exploit(
        target=payload.target,
        exploit_module=payload.exploit_module,
        payload=payload.payload,
        port=payload.port,
        lhost=payload.lhost,
        lport=payload.lport,
    )

    ScanStore.set(result["scan_id"], result)

    return result


@router.get("/modules")
async def list_msf_modules() -> dict:
    """Liste les modules Metasploit disponibles dans le catalogue."""
    modules = get_msf_modules()
    return {
        "total": sum(len(v) for v in modules.values()),
        "modules": modules,
    }


@router.get("/scan/{scan_id}")
async def get_msf_scan(scan_id: str) -> dict:
    """Récupère les résultats d'un scan Metasploit précédent."""
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="MSF scan not found")
    return result
