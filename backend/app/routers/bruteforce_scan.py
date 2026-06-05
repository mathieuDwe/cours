"""
Routeur pour les tests de bruteforce réseau réel.
Supporte SSH, FTP, HTTP Basic Auth.
"""

from fastapi import APIRouter, HTTPException, status

from app.core.config import get_settings
from app.models.schemas import BruteForceRequest
from app.scanners.bruteforce_scanner import run_bruteforce
from app.security.scope_guard import all_targets_authorized

router = APIRouter(prefix="/api/bruteforce", tags=["Brute Force"])


@router.post("/start", status_code=status.HTTP_201_CREATED)
async def start_bruteforce(payload: BruteForceRequest) -> dict:
    """
    Lance un test de bruteforce réel sur le service spécifié.
    """
    settings = get_settings()
    if not all_targets_authorized([payload.host], settings.authorized_networks):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Target {payload.host} is not in authorized networks",
        )

    try:
        result = await run_bruteforce(
            host=payload.host,
            service=payload.service,
            port=payload.port,
            usernames=payload.usernames,
            passwords=payload.passwords,
            delay_ms=payload.delay_ms,
            max_attempts=payload.max_attempts,
        )
        return result
    except Exception:
        raise HTTPException(status_code=500, detail="Internal server error during bruteforce scan")


@router.get("/scan/{scan_id}")
async def get_bruteforce_result(scan_id: str) -> dict:
    """Récupère le résultat d'un bruteforce précédent."""
    from app.scanners.scan_manager import ScanStore
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result
