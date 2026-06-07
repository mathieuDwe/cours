"""
wifi-scanner microservice
Wi-Fi and wired (ARP) network reconnaissance.
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel

from scanner import run_wifi_scan
from scan_manager import ScanStore


class WifiScanRequest(BaseModel):
    interface: str | None = None
    timeout: int = 30


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield


app = FastAPI(
    title="Wi-Fi Scanner Microservice",
    description="Wi-Fi network scanning and wired ARP discovery",
    version="0.2.0",
    lifespan=lifespan,
)


@app.post("/api/wifi/scan", status_code=status.HTTP_201_CREATED)
async def start_wifi_scan(payload: WifiScanRequest) -> dict:
    scan_result = await run_wifi_scan(interface=payload.interface, timeout=payload.timeout)
    ScanStore.set(scan_result["scan_id"], scan_result)
    return scan_result


@app.get("/api/wifi/{scan_id}")
async def get_wifi_scan(scan_id: str) -> dict:
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@app.get("/api/wifi/history/list")
async def list_wifi_scans() -> list[dict]:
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


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
