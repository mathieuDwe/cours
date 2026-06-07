"""
bruteforce-scanner microservice
Real network brute-force testing for SSH, FTP, HTTP Basic Auth.
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel

from scanner import run_bruteforce
from scope_guard import all_targets_authorized


class BruteForceRequest(BaseModel):
    host: str
    service: str = "SSH"
    port: int | None = None
    usernames: list[str] | None = None
    passwords: list[str] | None = None
    delay_ms: int = 500
    max_attempts: int = 100

AUTHORIZED_NETWORKS = [
    "127.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12",
]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield


app = FastAPI(
    title="Bruteforce Scanner Microservice",
    description="Real network brute-force testing for SSH, FTP, HTTP",
    version="0.2.0",
    lifespan=lifespan,
)


@app.post("/api/bruteforce/start", status_code=status.HTTP_201_CREATED)
async def start_bruteforce(payload: BruteForceRequest) -> dict:
    if not all_targets_authorized([payload.host], AUTHORIZED_NETWORKS):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail=f"Target {payload.host} is not in authorized networks")
    try:
        result = await run_bruteforce(
            host=payload.host, service=payload.service, port=payload.port,
            usernames=payload.usernames, passwords=payload.passwords,
            delay_ms=payload.delay_ms, max_attempts=payload.max_attempts,
        )
        return result
    except Exception:
        raise HTTPException(status_code=500, detail="Internal server error during bruteforce scan")


@app.get("/api/bruteforce/scan/{scan_id}")
async def get_bruteforce_result(scan_id: str) -> dict:
    from scanner import ScanStore
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
