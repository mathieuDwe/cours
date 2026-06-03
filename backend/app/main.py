from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings
from app.db.mongo import close_mongo, connect_mongo, get_database
from app.models.schemas import AuditLog, AuthorizedScope, AuthorizedScopeCreate, Campaign, CampaignCreate
from app.security.scope_guard import all_targets_authorized


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not getattr(app.state, "skip_mongo", False):
        await connect_mongo()
    yield
    if not getattr(app.state, "skip_mongo", False):
        await close_mongo()


app = FastAPI(
    title="Network Lab Analyzer",
    description="Plateforme de découverte et d'analyse réseau pour audits autorisés.",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


async def log_action(log: AuditLog) -> None:
    await get_database().audit_logs.insert_one(log.model_dump(mode="json"))


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/config/safety")
async def safety_config() -> dict:
    settings = get_settings()
    return {
        "environment": settings.app_env,
        "phase2_auth_tests_enabled": settings.enable_phase2_auth_tests,
        "authorized_target_ranges": settings.authorized_networks,
        "max_ports_per_host": settings.max_ports_per_host,
        "max_concurrent_scans": settings.max_concurrent_scans,
        "scan_timeout_seconds": settings.scan_timeout_seconds,
    }


@app.post("/api/scopes", response_model=AuthorizedScope, status_code=status.HTTP_201_CREATED)
async def create_scope(payload: AuthorizedScopeCreate) -> AuthorizedScope:
    scope = AuthorizedScope(**payload.model_dump())
    await get_database().authorized_scopes.insert_one(scope.model_dump(mode="json"))
    await log_action(AuditLog(action="scope_create", decision="allowed", metadata={"scope_id": scope.id}))
    return scope


@app.get("/api/scopes")
async def list_scopes() -> list[dict]:
    rows = []
    async for item in get_database().authorized_scopes.find({}, {"_id": 0}):
        rows.append(item)
    return rows


@app.post("/api/campaigns", response_model=Campaign, status_code=status.HTTP_201_CREATED)
async def create_campaign(payload: CampaignCreate) -> Campaign:
    settings = get_settings()
    if len(payload.ports) > settings.max_ports_per_host:
        raise HTTPException(status_code=400, detail="Too many ports requested")
    scope = await get_database().authorized_scopes.find_one({"id": payload.scope_id, "active": True}, {"_id": 0})
    if scope is None:
        raise HTTPException(status_code=404, detail="Active authorized scope not found")
    cidrs = list(set(scope["cidrs"] + settings.authorized_networks))
    if not all_targets_authorized(payload.targets, cidrs):
        await log_action(AuditLog(action="campaign_create", decision="blocked", reason="Target outside authorized scope"))
        raise HTTPException(status_code=403, detail="All targets must be inside an authorized scope")
    campaign = Campaign(**payload.model_dump())
    await get_database().campaigns.insert_one(campaign.model_dump(mode="json"))
    await log_action(AuditLog(action="campaign_create", decision="allowed", campaign_id=campaign.id))
    return campaign


@app.get("/api/campaigns")
async def list_campaigns() -> list[dict]:
    rows = []
    async for item in get_database().campaigns.find({}, {"_id": 0}).sort("created_at", -1):
        rows.append(item)
    return rows


@app.post("/api/campaigns/{campaign_id}/start")
async def start_campaign(campaign_id: str) -> dict:
    db = get_database()
    campaign = await db.campaigns.find_one({"id": campaign_id}, {"_id": 0})
    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    if campaign["phases_enabled"].get("auth_validation") and not get_settings().enable_phase2_auth_tests:
        await log_action(AuditLog(action="campaign_start", decision="blocked", reason="Phase 2 disabled", campaign_id=campaign_id))
        raise HTTPException(status_code=403, detail="Phase 2 authentication validation is disabled")

    completed_at = datetime.now(timezone.utc).isoformat()
    await db.campaigns.update_one(
        {"id": campaign_id},
        {"$set": {"status": "completed", "started_at": completed_at, "completed_at": completed_at}},
    )
    await log_action(AuditLog(action="campaign_start", decision="allowed", campaign_id=campaign_id, metadata={"dry_run": campaign.get("dry_run", True)}))
    return {"status": "completed", "campaign_id": campaign_id, "mode": "dry-run" if campaign.get("dry_run", True) else "bounded-scan-placeholder"}


@app.get("/api/audit-logs")
async def list_audit_logs() -> list[dict]:
    rows = []
    async for item in get_database().audit_logs.find({}, {"_id": 0}).sort("timestamp", -1).limit(100):
        rows.append(item)
    return rows
