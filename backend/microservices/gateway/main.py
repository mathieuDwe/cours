"""
API Gateway — single entry point for the OSINT microservices platform.
Routes requests to the appropriate microservice and aggregates responses where needed.
"""
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

# ---------------------------------------------------------------------------
# Routing table: path prefix -> microservice base URL
# ---------------------------------------------------------------------------
SERVICE_ROUTES: dict[str, str] = {
    "/api/auth/": "http://dashboard-service:8007",
    "/api/scan/": "http://network-scanner:8001",
    "/api/ip/": "http://network-scanner:8001",
    "/api/vulns/": "http://vuln-scanner:8002",
    "/api/bruteforce/": "http://bruteforce-scanner:8003",
    "/api/wifi/": "http://host.docker.internal:8004",
    "/api/msf/": "http://msf-service:8005",
    "/api/sqlmap/": "http://sqlmap-service:8006",
    "/api/dashboard": "http://dashboard-service:8007",
    "/api/campaigns": "http://dashboard-service:8007",
    "/api/campaigns/": "http://dashboard-service:8007",
    "/api/scopes": "http://dashboard-service:8007",
    "/api/scopes/": "http://dashboard-service:8007",
    "/api/audit-logs": "http://dashboard-service:8007",
    "/api/campaign-signatures/verify": "http://dashboard-service:8007",
    "/api/campaign-signatures": "http://dashboard-service:8007",
    "/api/campaign-signatures/": "http://dashboard-service:8007",
    "/api/config/": "http://dashboard-service:8007",
    "/api/authorizations": "http://dashboard-service:8007",
    "/api/authorizations/": "http://dashboard-service:8007",
    "/api/lab/": "http://dashboard-service:8007",
    "/health": "",  # handled locally
}

PROXY_TIMEOUT = 60.0

client: httpx.AsyncClient | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global client
    client = httpx.AsyncClient(timeout=PROXY_TIMEOUT)
    yield
    if client is not None:
        await client.aclose()


app = FastAPI(
    title="OSINT Platform Gateway",
    description="API Gateway for OSINT microservices architecture",
    version="0.3.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _match_service(path: str) -> str | None:
    """Return the base URL for the microservice that handles *path*, or None."""
    # exact match first (longest prefix wins)
    matched = None
    matched_len = 0
    for prefix, url in SERVICE_ROUTES.items():
        if path.startswith(prefix) and len(prefix) > matched_len:
            matched = url
            matched_len = len(prefix)
    return matched


async def _proxy_request(method: str, path: str, request: Request) -> Response:
    """Proxy an incoming request to the target microservice."""
    base_url = _match_service(path)
    if not base_url:
        raise HTTPException(status_code=502, detail=f"No route configured for {path}")

    target_url = f"{base_url}{path}"
    query_params = dict(request.query_params)
    # Read and cache body once (Starlette caches internally, but explicit is safer)
    body_bytes = await request.body()

    try:
        resp = await client.request(
            method=method,
            url=target_url,
            params=query_params,
            content=body_bytes or None,
            headers={k: v for k, v in request.headers.items()
                     if k.lower() not in ("host", "content-length")},
            follow_redirects=True,
        )
    except httpx.ConnectError:
        raise HTTPException(
            status_code=503,
            detail=f"Service at {base_url} is unreachable",
        )
    except httpx.TimeoutException:
        raise HTTPException(
            status_code=504,
            detail=f"Service at {base_url} timed out",
        )

    # Build response preserving content-type
    content_type = resp.headers.get("content-type", "")
    if "text/plain" in content_type:
        return PlainTextResponse(resp.text, status_code=resp.status_code,
                                 headers=dict(resp.headers))
    return JSONResponse(content=resp.json() if resp.content else None,
                        status_code=resp.status_code,
                        headers=dict(resp.headers))


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/health")
async def api_health() -> dict:
    """Check all downstream microservices health."""
    statuses: dict[str, str] = {}
    for prefix, url in SERVICE_ROUTES.items():
        if not url:
            continue
        try:
            r = await client.get(f"{url}/health", timeout=5.0)
            statuses[prefix] = "ok" if r.status_code == 200 else f"error-{r.status_code}"
        except Exception as e:
            statuses[prefix] = f"unreachable ({type(e).__name__})"
    return {"gateway": "ok", "services": statuses}


# ---------------------------------------------------------------------------
# Catch-all proxy routes
# ---------------------------------------------------------------------------

@app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def catch_all_proxy(path: str, request: Request):
    """Proxy all /api/* requests to the appropriate microservice."""
    full_path = f"/api/{path}"
    return await _proxy_request(request.method, full_path, request)
