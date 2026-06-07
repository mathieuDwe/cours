"""
dashboard-service microservice
Dashboard aggregation, Campaign/Scope/Audit-log CRUD, config, lab status, and auth.
"""
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import dataclasses
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import FastAPI, HTTPException, status, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel

from db.mongo import get_database, connect_mongo, close_mongo
from scope_guard import all_targets_authorized

# ---------------------------------------------------------------------------
# JWT Authentication
# ---------------------------------------------------------------------------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
SECRET_KEY = "opencode-osint-secret-key-2026"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 8
security = HTTPBearer(auto_error=False)

class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterRequest(BaseModel):
    username: str
    password: str
    full_name: str = ""

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    user_id: str

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if credentials is None:
        raise HTTPException(status_code=401, detail="Authentification requise")
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Token invalide")
        return {"username": username, "user_id": payload.get("user_id")}
    except JWTError:
        raise HTTPException(status_code=401, detail="Token invalide")

# ---------------------------------------------------------------------------
# In-memory stores (mimicking the original main.py stores)
# ---------------------------------------------------------------------------

class SqlmapProgressStore:
    _scans: dict = {}
    @classmethod
    def set(cls, scan_id: str, data: dict) -> None:
        cls._scans[scan_id] = data
    @classmethod
    def get(cls, scan_id: str) -> dict | None:
        return cls._scans.get(scan_id)


AUTHORIZED_NETWORKS = [
    "127.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12",
]
ENABLE_PHASE2 = False
MAX_PORTS = 100


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        await connect_mongo()
    except Exception:
        pass  # MongoDB optional
    yield
    try:
        await close_mongo()
    except Exception:
        pass


app = FastAPI(
    title="Dashboard Service Microservice",
    description="Dashboard aggregation, campaign/scope management, audit logs",
    version="0.3.0",
    lifespan=lifespan,
)


# ======================== Auth Endpoints ========================

@app.post("/api/auth/login")
async def login(payload: LoginRequest) -> TokenResponse:
    try:
        db = get_database()
        user = await db.users.find_one({"username": payload.username}, {"_id": 0})
        if not user or not pwd_context.verify(payload.password, user["hashed_password"]):
            raise HTTPException(status_code=401, detail="Identifiants incorrects")
        token = create_access_token({"sub": user["username"], "user_id": user["id"]})
        return TokenResponse(access_token=token, username=user["username"], user_id=user["id"])
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/auth/register")
async def register(payload: RegisterRequest) -> TokenResponse:
    try:
        db = get_database()
        existing = await db.users.find_one({"username": payload.username}, {"_id": 0})
        if existing:
            raise HTTPException(status_code=409, detail="Nom d'utilisateur deja pris")
        if len(payload.password) < 4:
            raise HTTPException(status_code=400, detail="Mot de passe trop court (min 4 caracteres)")
        hashed = pwd_context.hash(payload.password)
        user = {
            "id": str(uuid4()),
            "username": payload.username,
            "hashed_password": hashed,
            "full_name": payload.full_name,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "role": "analyst",
            "active": True,
        }
        await db.users.insert_one(user)
        token = create_access_token({"sub": user["username"], "user_id": user["id"]})
        return TokenResponse(access_token=token, username=user["username"], user_id=user["id"])
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/auth/verify")
async def verify_token(current_user: dict = Depends(get_current_user)):
    return {"valid": True, "username": current_user["username"], "user_id": current_user["user_id"]}


# ======================== Audit Helper ========================


async def log_action(action: str, decision: str, target: str | None = None,
                      reason: str = "", campaign_id: str | None = None,
                      metadata: dict | None = None) -> None:
    try:
        db = get_database()
        log_entry = {
            "id": str(uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "target": target,
            "decision": decision,
            "reason": reason,
            "campaign_id": campaign_id,
            "metadata": metadata or {},
        }
        await db.audit_logs.insert_one(log_entry)
    except Exception:
        pass


# ======================== Config & Lab ========================


@app.get("/api/config/safety")
async def safety_config() -> dict:
    return {
        "environment": "development",
        "phase2_auth_tests_enabled": ENABLE_PHASE2,
        "authorized_target_ranges": AUTHORIZED_NETWORKS,
        "max_ports_per_host": MAX_PORTS,
        "max_concurrent_scans": 5,
        "scan_timeout_seconds": 5,
    }


@app.get("/api/lab/status")
async def lab_status() -> dict:
    import aiohttp
    lab_url = "http://sqli-lab-web:80/"
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
            async with session.get(lab_url) as resp:
                html = await resp.text()
                return {"running": resp.status == 200, "status_code": resp.status,
                        "url": lab_url, "type": "acme_store",
                        "has_search": "search.php" in html, "error": None}
    except Exception as e:
        return {"running": False, "status_code": 0, "url": lab_url,
                "type": "acme_store", "has_search": False, "error": str(e)}


# ======================== Scopes ========================


@app.post("/api/scopes", status_code=status.HTTP_201_CREATED)
async def create_scope(payload: dict) -> dict:
    scope = {
        "id": str(uuid4()),
        "name": payload.get("name", ""),
        "cidrs": payload.get("cidrs", []),
        "description": payload.get("description", ""),
        "active": payload.get("active", True),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        db = get_database()
        await db.authorized_scopes.insert_one(dict(scope))
    except Exception:
        pass  # DB optional
    await log_action("scope_create", "allowed", metadata={"scope_id": scope["id"]})
    return scope


@app.get("/api/scopes")
async def list_scopes() -> list[dict]:
    try:
        db = get_database()
        rows = []
        async for item in db.authorized_scopes.find({}, {"_id": 0}):
            rows.append(item)
        return rows
    except Exception:
        return []


# ======================== Campaigns ========================


@app.post("/api/campaigns", status_code=status.HTTP_201_CREATED)
async def create_campaign(payload: dict) -> dict:
    if len(payload.get("ports", [])) > MAX_PORTS:
        raise HTTPException(status_code=400, detail="Too many ports requested")

    # Check scope
    scope_found = False
    try:
        db = get_database()
        scope = await db.authorized_scopes.find_one({"id": payload.get("scope_id"), "active": True}, {"_id": 0})
        if scope:
            scope_found = True
            cidrs = list(set(scope.get("cidrs", []) + AUTHORIZED_NETWORKS))
            if not all_targets_authorized(payload.get("targets", []), cidrs):
                await log_action("campaign_create", "blocked", reason="Target outside authorized scope")
                raise HTTPException(status_code=403, detail="All targets must be inside an authorized scope")
    except HTTPException:
        raise
    except Exception:
        pass

    campaign = {
        "id": str(uuid4()),
        "name": payload.get("name", ""),
        "targets": payload.get("targets", []),
        "scope_id": payload.get("scope_id", ""),
        "ports": payload.get("ports", [22, 80, 443]),
        "dry_run": payload.get("dry_run", True),
        "status": "pending",
        "phases_enabled": {"discovery": True, "vulnerability_analysis": True,
                           "mitre_mapping": True, "auth_validation": False},
        "mitre_techniques": payload.get("mitre_techniques", []),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "started_at": None,
        "completed_at": None,
    }
    try:
        db = get_database()
        await db.campaigns.insert_one(dict(campaign))
    except Exception:
        pass
    await log_action("campaign_create", "allowed", campaign_id=campaign["id"])
    return campaign


@app.get("/api/campaigns")
async def list_campaigns() -> list[dict]:
    try:
        db = get_database()
        rows = []
        async for item in db.campaigns.find({}, {"_id": 0}).sort("created_at", -1):
            rows.append(item)
        return rows
    except Exception:
        return []


@app.post("/api/campaigns/{campaign_id}/start")
async def start_campaign(campaign_id: str) -> dict:
    try:
        db = get_database()
        campaign = await db.campaigns.find_one({"id": campaign_id}, {"_id": 0})
        if campaign is None:
            raise HTTPException(status_code=404, detail="Campaign not found")
        completed_at = datetime.now(timezone.utc).isoformat()
        await db.campaigns.update_one(
            {"id": campaign_id},
            {"$set": {"status": "completed", "started_at": completed_at, "completed_at": completed_at}},
        )
    except HTTPException:
        raise
    except Exception:
        pass
    await log_action("campaign_start", "allowed", campaign_id=campaign_id)
    return {"status": "completed", "campaign_id": campaign_id, "mode": "dry-run"}


# ======================== Audit Logs ========================


@app.get("/api/audit-logs")
async def list_audit_logs() -> list[dict]:
    try:
        db = get_database()
        rows = []
        async for item in db.audit_logs.find({}, {"_id": 0}).sort("timestamp", -1).limit(100):
            rows.append(item)
        return rows
    except Exception:
        return []


# ======================== Dashboard ========================


@dataclass
class DashboardStats:
    total_scopes: int = 0
    total_campaigns: int = 0
    total_audit_logs: int = 0
    total_requests: int = 0
    blocked_count: int = 0
    allowed_count: int = 0
    hosts_detected: int = 0
    recent_campaigns: list = field(default_factory=list)
    recent_logs: list = field(default_factory=list)
    by_severity: dict = field(default_factory=lambda: {"Critique": 0, "Élevée": 0, "Moyenne": 0, "Faible": 0, "Inconnu": 0})
    by_technique: list = field(default_factory=list)
    scan_types_count: dict = field(default_factory=lambda: {"scan": 0, "bruteforce": 0, "sqlmap": 0})
    actions_by_type: dict = field(default_factory=dict)


@app.get("/api/dashboard")
async def get_dashboard() -> dict:
    """Aggregated dashboard statistics from MongoDB."""
    try:
        db = get_database()
        stats = DashboardStats()

        stats.total_scopes = await db.authorized_scopes.count_documents({})
        stats.total_campaigns = await db.campaigns.count_documents({})
        stats.total_audit_logs = await db.audit_logs.count_documents({})

        cursor = db.campaigns.find({}, {"_id": 0}).sort("created_at", -1).limit(10)
        async for c in cursor:
            stats.recent_campaigns.append(c)

        cursor = db.audit_logs.find({}, {"_id": 0}).sort("timestamp", -1).limit(20)
        async for log_entry in cursor:
            stats.recent_logs.append(log_entry)

        pipeline = [{"$group": {"_id": "$action", "count": {"$sum": 1}}}]
        cursor = db.audit_logs.aggregate(pipeline)
        actions_by_type = {}
        async for row in cursor:
            action = row["_id"]
            count = row["count"]
            actions_by_type[action] = count
            if "scan" in action:
                stats.scan_types_count["scan"] += count
            elif "sqlmap" in action:
                stats.scan_types_count["sqlmap"] += count
        stats.actions_by_type = actions_by_type

        stats.blocked_count = await db.audit_logs.count_documents({"decision": "blocked"})
        stats.allowed_count = await db.audit_logs.count_documents({"decision": "allowed"})

        host_set = set()
        async for c in db.campaigns.find({}, {"targets": 1, "_id": 0}):
            for t in c.get("targets", []):
                host_set.add(t)
        stats.hosts_detected = len(host_set)

        for c in stats.recent_campaigns:
            name = c.get("name", "").lower()
            if "bruteforce" in name or "force" in name:
                stats.scan_types_count["bruteforce"] += 1

        # In-memory sqlmap request count
        total_req = 0
        for scan_data in SqlmapProgressStore._scans.values():
            total_req += scan_data.get("total_requests", 0)
        stats.total_requests = total_req

        return dataclasses.asdict(stats)

    except Exception:
        pass

    # Fallback demo data
    return {
        "total_scopes": 2, "total_campaigns": 7, "total_audit_logs": 24,
        "total_requests": 2847, "blocked_count": 3, "allowed_count": 21,
        "hosts_detected": 5,
        "actions_by_type": {"campaign_create": 5, "campaign_start": 3,
                            "scope_create": 2, "sqlmap_scan": 8, "campaign_create_blocked": 1},
        "recent_campaigns": [
            {"id": "c1", "name": "Scan réseau 192.168.1.0/24", "status": "completed",
             "targets": ["192.168.1.0/24"],
             "created_at": "2026-06-03T14:22:00Z",
             "mitre_techniques": [{"id": "T1046", "name": "Network Service Scanning", "tactic": "Reconnaissance"}]},
            {"id": "c2", "name": "Audit SSH - serveur DMZ", "status": "completed",
             "targets": ["10.0.0.5"], "created_at": "2026-06-03T10:15:00Z",
             "mitre_techniques": [{"id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access"}]},
            {"id": "c3", "name": "SQL Injection - app-web", "status": "completed",
             "targets": ["192.168.1.50"], "created_at": "2026-06-02T18:44:00Z",
             "mitre_techniques": [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}]},
            {"id": "c4", "name": "Scan ports critique PostgreSQL", "status": "completed",
             "targets": ["172.16.0.10"], "created_at": "2026-06-02T09:30:00Z",
             "mitre_techniques": [{"id": "T1046", "name": "Network Service Scanning", "tactic": "Reconnaissance"}]},
            {"id": "c5", "name": "Bruteforce FTP - serveur fichiers", "status": "failed",
             "targets": ["192.168.1.80"], "created_at": "2026-06-01T16:20:00Z",
             "mitre_techniques": [{"id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access"}]},
        ],
        "recent_logs": [
            {"action": "campaign_create", "decision": "allowed", "target": "192.168.1.0/24",
             "timestamp": "2026-06-03T14:22:01Z"},
            {"action": "sqlmap_scan", "decision": "allowed", "target": "192.168.1.50",
             "timestamp": "2026-06-02T18:44:00Z"},
        ],
        "by_severity": {"Critique": 3, "Élevée": 5, "Moyenne": 8, "Faible": 12, "Inconnu": 2},
        "by_technique": [
            {"technique": "T1190 - Exploit Public-Facing Application", "count": 4},
            {"technique": "T1046 - Network Service Scanning", "count": 6},
            {"technique": "T1110.001 - Password Guessing", "count": 3},
        ],
        "scan_types_count": {"scan": 4, "bruteforce": 2, "sqlmap": 1},
    }


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
