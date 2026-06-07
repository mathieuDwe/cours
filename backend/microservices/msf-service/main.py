"""
msf-service microservice
Metasploit integration — scan, exploit, and post-exploitation modules.
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel

from scanner import run_msf_scan, run_msf_exploit, run_msf_post, get_msf_modules
from scope_guard import all_targets_authorized


class MsfScanRequest(BaseModel):
    target: str
    module_type: str = "exploit"
    module: str | None = None
    payload: str | None = None
    port: int | None = None
    timeout: int = 60


class MsfExploitRequest(BaseModel):
    target: str
    exploit_module: str
    payload: str = "linux/x64/meterpreter_reverse_tcp"
    port: int | None = None
    lhost: str = "172.21.0.1"
    lport: int = 4444


class MsfPostRequest(BaseModel):
    target: str
    post_module: str
    session_id: str | None = None

AUTHORIZED_NETWORKS = [
    "127.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12",
]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield


app = FastAPI(
    title="Metasploit Service Microservice",
    description="Metasploit RPC integration with scan, exploit, and post modules",
    version="0.2.0",
    lifespan=lifespan,
)


@app.post("/api/msf/scan", status_code=status.HTTP_201_CREATED)
async def start_msf_scan(payload: MsfScanRequest) -> dict:
    if not all_targets_authorized([payload.target], AUTHORIZED_NETWORKS):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail=f"Target {payload.target} not authorized")
    result = await run_msf_scan(target=payload.target, module_type=payload.module_type,
                                 module_name=payload.module, payload=payload.payload,
                                 port=payload.port, timeout=payload.timeout)
    return result


@app.post("/api/msf/exploit", status_code=status.HTTP_201_CREATED)
async def start_msf_exploit(payload: MsfExploitRequest) -> dict:
    if not all_targets_authorized([payload.target], AUTHORIZED_NETWORKS):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail=f"Target {payload.target} not authorized")
    result = await run_msf_exploit(target=payload.target, exploit_module=payload.exploit_module,
                                    payload=payload.payload, port=payload.port,
                                    lhost=payload.lhost, lport=payload.lport)
    return result


@app.post("/api/msf/post", status_code=status.HTTP_201_CREATED)
async def start_msf_post(payload: MsfPostRequest) -> dict:
    result = await run_msf_post(target=payload.target, post_module=payload.post_module,
                                 session_id=payload.session_id)
    return result


@app.get("/api/msf/modules")
async def list_msf_modules() -> dict:
    modules = get_msf_modules()
    return {"total": sum(len(v) for v in modules.values()), "modules": modules}


@app.get("/api/msf/scan/{scan_id}")
async def get_msf_scan(scan_id: str) -> dict:
    from scanner import ScanStore
    result = ScanStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="MSF scan not found")
    return result


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
