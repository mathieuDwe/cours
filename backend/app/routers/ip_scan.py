"""
Routeur pour la reconnaissance IP (géolocalisation, DNS, WHOIS, réputation).
"""

from fastapi import APIRouter, HTTPException, status

from app.models.schemas import IpReconRequest
from app.scanners.ip_scanner import run_ip_recon
from app.scanners.scan_manager import ScanStore

router = APIRouter(prefix="/api/ip", tags=["IP Recon"])


@router.post("/recon", status_code=status.HTTP_201_CREATED)
async def start_ip_recon(payload: IpReconRequest) -> dict:
    """
    Lance une reconnaissance IP complète : géolocalisation, DNS, WHOIS,
    réputation et scan de ports simple.
    """
    result = await run_ip_recon(
        target=payload.target,
        timeout=payload.timeout,
    )

    ScanStore.set(result["scan_id"], result)

    return result


@router.get("/recon/{scan_id}")
async def get_ip_recon(scan_id: str) -> dict:
    """Récupère les résultats d'une reconnaissance IP précédente."""
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="IP recon scan not found")
    return result
