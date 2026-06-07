"""
network-scanner microservice
Combines Network Scanning (nmap) and IP Reconnaissance (GeoIP, DNS, WHOIS, reputation).
"""
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel

# ---------------------------------------------------------------------------
# Import local modules
# ---------------------------------------------------------------------------
from scanner_network import run_nmap_scan
from scanner_ip import run_ip_recon
from scan_manager import ScanStore
from scope_guard import all_targets_authorized


# ======================== Pydantic Models ========================


class NetworkScanRequest(BaseModel):
    target: str
    ports: str | None = None
    arguments: str | None = None
    timeout: int = 300


class IpReconRequest(BaseModel):
    target: str
    timeout: int = 30

# ---------------------------------------------------------------------------
# In-memory config (would come from env in production)
# ---------------------------------------------------------------------------
AUTHORIZED_NETWORKS = [
    "127.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12",
]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield


app = FastAPI(
    title="Network Scanner Microservice",
    description="IP/DNS/Whois/Geolocation reconnaissance & Network port scanning via nmap",
    version="0.2.0",
    lifespan=lifespan,
)


# ======================== Network Scan (nmap) ========================


@app.post("/api/scan/network", status_code=status.HTTP_201_CREATED)
async def start_network_scan(payload: NetworkScanRequest) -> dict:
    if not all_targets_authorized([payload.target], AUTHORIZED_NETWORKS):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail=f"Target {payload.target} is not in authorized networks")
    scan_result = await run_nmap_scan(target=payload.target, ports=payload.ports,
                                       arguments=payload.arguments, timeout=payload.timeout)
    ScanStore.set(scan_result["scan_id"], scan_result)
    return scan_result


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str) -> dict:
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@app.get("/api/scan/{scan_id}/hosts")
async def get_scan_hosts(scan_id: str) -> list[dict]:
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result.get("hosts", [])


@app.get("/api/scan/{scan_id}/hosts/{host_ip}")
async def get_scan_host_detail(scan_id: str, host_ip: str) -> dict:
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    for host in result.get("hosts", []):
        if host["ip"] == host_ip:
            return host
    raise HTTPException(status_code=404, detail="Host not found in scan results")


@app.get("/api/scan/history/list")
async def list_scans() -> list[dict]:
    scans = ScanStore.list()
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


# ======================== IP Reconnaissance ========================


@app.post("/api/ip/recon", status_code=status.HTTP_201_CREATED)
async def start_ip_recon(payload: IpReconRequest) -> dict:
    if not all_targets_authorized([payload.target], AUTHORIZED_NETWORKS):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail=f"Target {payload.target} is not in authorized networks")
    result = await run_ip_recon(target=payload.target, timeout=payload.timeout)
    ScanStore.set(result["scan_id"], result)
    return result


@app.get("/api/ip/history/list")
async def list_ip_history() -> list[dict]:
    return ScanStore.list()


@app.get("/api/ip/recon/{scan_id}")
async def get_ip_recon(scan_id: str) -> dict:
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="IP recon scan not found")
    return result


# ======================== Health ========================


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
