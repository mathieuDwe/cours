"""
Routeur pour les scans réseau (nmap).
"""

from fastapi import APIRouter, HTTPException, status

from app.core.config import get_settings
from app.models.schemas import NetworkScanRequest
from app.scanners.network_scanner import run_nmap_scan
from app.scanners.scan_manager import ScanStore, save_scan_to_db
from app.security.scope_guard import all_targets_authorized

router = APIRouter(prefix="/api/scan", tags=["Network Scan"])


@router.post("/network", status_code=status.HTTP_201_CREATED)
async def start_network_scan(payload: NetworkScanRequest) -> dict:
    """
    Lance un scan réseau réel avec nmap sur la cible spécifiée.
    """
    settings = get_settings()
    if not all_targets_authorized([payload.target], settings.authorized_networks):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Target {payload.target} is not in authorized networks",
        )

    scan_result = await run_nmap_scan(
        target=payload.target,
        ports=payload.ports,
        arguments=payload.arguments,
        timeout=payload.timeout,
    )

    ScanStore.set(scan_result["scan_id"], scan_result)

    # Sauvegarde async en base
    await save_scan_to_db(scan_result)

    return scan_result


@router.get("/{scan_id}")
async def get_scan(scan_id: str) -> dict:
    """Récupère les résultats d'un scan par son ID."""
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@router.get("/{scan_id}/hosts")
async def get_scan_hosts(scan_id: str) -> list[dict]:
    """Liste les hôtes découverts lors d'un scan."""
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result.get("hosts", [])


@router.get("/{scan_id}/hosts/{host_ip}")
async def get_scan_host_detail(scan_id: str, host_ip: str) -> dict:
    """Détails d'un hôte spécifique découvert lors du scan."""
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    for host in result.get("hosts", []):
        if host["ip"] == host_ip:
            return host
    raise HTTPException(status_code=404, detail="Host not found in scan results")


@router.get("/history/list")
async def list_scans() -> list[dict]:
    """Liste tous les scans effectués (en mémoire)."""
    scans = ScanStore.list()
    # Retourne uniquement les métadonnées pour alléger
    summary = []
    for s in scans:
        summary.append({
            "scan_id": s.get("scan_id"),
            "target": s.get("target"),
            "status": s.get("status"),
            "started_at": s.get("started_at"),
            "completed_at": s.get("completed_at"),
            "duration_seconds": s.get("duration_seconds"),
            "total_hosts": s.get("total_hosts"),
            "total_open_ports": s.get("total_open_ports"),
        })
    return summary
