"""
Routeur pour la reconnaissance Wi-Fi et Filaire (ARP).
"""

from fastapi import APIRouter, HTTPException, status

from app.models.schemas import WifiScanRequest
from app.scanners.wifi_scanner import run_wifi_scan
from app.scanners.scan_manager import ScanStore, save_scan_to_db

router = APIRouter(prefix="/api/wifi", tags=["Wi-Fi / Filaire"])


@router.post("/scan", status_code=status.HTTP_201_CREATED)
async def start_wifi_scan(payload: WifiScanRequest) -> dict:
    """
    Lance un scan Wi-Fi + découverte filaire (ARP) sur l'interface spécifiée.
    """
    scan_result = await run_wifi_scan(
        interface=payload.interface,
        timeout=payload.timeout,
    )

    ScanStore.set(scan_result["scan_id"], scan_result)

    # Sauvegarde async en base
    await save_scan_to_db(scan_result)

    return scan_result


@router.get("/{scan_id}")
async def get_wifi_scan(scan_id: str) -> dict:
    """Récupère les résultats d'un scan Wi-Fi par son ID."""
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@router.get("/history/list")
async def list_wifi_scans() -> list[dict]:
    """Liste les scans Wi-Fi effectués (en mémoire)."""
    scans = ScanStore.list()
    return [
        {
            "scan_id": s.get("scan_id"),
            "interface": s.get("interface"),
            "status": s.get("status"),
            "total_wifi": s.get("total_wifi"),
            "total_wired": s.get("total_wired"),
            "started_at": s.get("started_at"),
            "completed_at": s.get("completed_at"),
            "duration_seconds": s.get("duration_seconds"),
        }
        for s in scans
        if "wifi_networks" in s or "wired_devices" in s
    ]
