"""
Routeur pour la reconnaissance IP (géolocalisation, DNS, WHOIS, réputation).
"""

from fastapi import APIRouter, HTTPException, status

from app.core.config import get_settings
from app.models.schemas import IpReconRequest
from app.scanners.ip_scanner import run_ip_recon
from app.scanners.scan_manager import ScanStore
from app.security.scope_guard import all_targets_authorized

router = APIRouter(prefix="/api/ip", tags=["IP Recon"])


@router.post("/recon", status_code=status.HTTP_201_CREATED)
async def start_ip_recon(payload: IpReconRequest) -> dict:
    """
    Lance une reconnaissance IP complète : géolocalisation, DNS, WHOIS,
    réputation et scan de ports simple.
    """
    settings = get_settings()
    if not all_targets_authorized([payload.target], settings.authorized_networks):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Target {payload.target} is not in authorized networks",
        )

    result = await run_ip_recon(
        target=payload.target,
        timeout=payload.timeout,
    )

    ScanStore.set(result["scan_id"], result)

    return result


@router.get("/history/list")
async def list_ip_history() -> list[dict]:
    """Liste toutes les reconnaissances IP stockées."""
    return ScanStore.list()


@router.get("/recon/{scan_id}")
async def get_ip_recon(scan_id: str) -> dict:
    """Récupère les résultats d'une reconnaissance IP précédente."""
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="IP recon scan not found")
    return result
