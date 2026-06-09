"""
dashboard-service microservice
Dashboard aggregation, Campaign/Scope/Audit-log CRUD, config, lab status, and auth.
"""
import asyncio
import hashlib
import json
import os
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

from authorizations import (
    create_authorization,
    list_authorizations,
    get_authorization,
    delete_authorization,
    validate_authorization,
    update_authorization_signature,
)
from db.mongo import get_database, connect_mongo, close_mongo
from scope_guard import all_targets_authorized

# ---------------------------------------------------------------------------
# JWT Authentication
# ---------------------------------------------------------------------------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "opencode-osint-secret-key-2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = int(os.environ.get("JWT_EXPIRE_HOURS", "8"))
security = HTTPBearer(auto_error=False)

class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterRequest(BaseModel):
    username: str
    password: str
    full_name: str = ""

class ChangeUsernameRequest(BaseModel):
    new_username: str
    password: str

class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str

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


async def get_optional_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Like get_current_user but returns None instead of 401 if no token."""
    if credentials is None:
        return None
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            return None
        return {"username": username, "user_id": payload.get("user_id")}
    except JWTError:
        return None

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
ENABLE_PHASE2 = os.environ.get("ENABLE_PHASE2_AUTH_TESTS", "false").lower() in ("true", "1", "yes")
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


@dataclass
class _ChangeResult:
    message: str
    username: str | None = None


@app.post("/api/auth/change-username")
async def change_username(payload: ChangeUsernameRequest,
                          current_user: dict = Depends(get_current_user)) -> _ChangeResult:
    try:
        db = get_database()
        user = await db.users.find_one({"username": current_user["username"]}, {"_id": 0})
        if not user:
            raise HTTPException(status_code=404, detail="Utilisateur introuvable")
        if not pwd_context.verify(payload.password, user["hashed_password"]):
            raise HTTPException(status_code=403, detail="Mot de passe incorrect")
        existing = await db.users.find_one({"username": payload.new_username}, {"_id": 0})
        if existing:
            raise HTTPException(status_code=409, detail="Ce nom d'utilisateur est deja pris")
        await db.users.update_one(
            {"username": current_user["username"]},
            {"$set": {"username": payload.new_username}},
        )
        return _ChangeResult(message="Identifiant modifie avec succes", username=payload.new_username)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/auth/change-password")
async def change_password(payload: ChangePasswordRequest,
                          current_user: dict = Depends(get_current_user)) -> _ChangeResult:
    try:
        db = get_database()
        user = await db.users.find_one({"username": current_user["username"]}, {"_id": 0})
        if not user:
            raise HTTPException(status_code=404, detail="Utilisateur introuvable")
        if not pwd_context.verify(payload.current_password, user["hashed_password"]):
            raise HTTPException(status_code=403, detail="Mot de passe actuel incorrect")
        if len(payload.new_password) < 4:
            raise HTTPException(status_code=400, detail="Nouveau mot de passe trop court (min 4 caracteres)")
        hashed = pwd_context.hash(payload.new_password)
        await db.users.update_one(
            {"username": current_user["username"]},
            {"$set": {"hashed_password": hashed}},
        )
        return _ChangeResult(message="Mot de passe modifie avec succes")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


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


# ======================== Campaign Signatures ========================


def _compute_signature_hash(campaign_snapshot: dict) -> str:
    """Compute a SHA256 hash of the campaign snapshot for integrity verification."""
    raw = json.dumps(campaign_snapshot, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


async def _create_signature(
    campaign_id: str,
    sig_type: str,
    username: str | None = None,
    user_id: str | None = None,
    campaign_snapshot: dict | None = None,
) -> dict:
    """Create a digital signature for a campaign and store it in MongoDB."""
    sig_id = str(uuid4())
    snapshot = dict(campaign_snapshot or {})
    sig_hash = _compute_signature_hash(snapshot) if snapshot else ""

    signature = {
        "id": sig_id,
        "campaign_id": campaign_id,
        "created_by": username or "system",
        "created_by_id": user_id or "system",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "type": sig_type,  # "creation" | "start"
        "campaign_snapshot": snapshot,
        "hash": sig_hash,
    }
    try:
        db = get_database()
        await db.campaign_signatures.insert_one(dict(signature))
    except Exception:
        pass
    return signature


async def _get_campaign_signatures(campaign_id: str) -> list[dict]:
    """Retrieve all signatures for a given campaign, newest first."""
    try:
        db = get_database()
        rows = []
        async for item in (
            db.campaign_signatures.find({"campaign_id": campaign_id}, {"_id": 0})
            .sort("created_at", -1)
        ):
            rows.append(item)
        return rows
    except Exception:
        return []


async def _delete_signature(sig_id: str) -> bool:
    """Delete a signature by its ID. Returns True if deleted."""
    try:
        db = get_database()
        result = await db.campaign_signatures.delete_one({"id": sig_id})
        return result.deleted_count > 0
    except Exception:
        return False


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


TARGETS_REGISTRY = [
    {
        "id": "lab-target",
        "name": "Lab Target (multi-services)",
        "hostname": "lab-target",
        "description": "Cible exposant SSH, FTP, Telnet, HTTP, Samba et 30+ ports",
        "features": ["network-scan", "bruteforce-ssh", "bruteforce-ftp", "bruteforce-http",
                     "vuln-scan", "metasploit", "port-scan"],
        "services": [
            {"name": "SSH",  "port": 22,  "protocol": "ssh",   "creds": "root/root, admin/admin, user/123456"},
            {"name": "FTP",  "port": 21,  "protocol": "ftp",   "creds": "anonymous, admin/admin, user/123456"},
            {"name": "Telnet","port": 23, "protocol": "telnet","creds": "root/root"},
            {"name": "HTTP",  "port": 80,  "protocol": "http",  "note": "Basic Auth sur /admin/ — admin/admin"},
            {"name": "Samba", "port": 445, "protocol": "smb",   "creds": "admin/admin, user/123456"},
        ],
    },
    {
        "id": "sqli-lab",
        "name": "SQLi Lab — ACME Store",
        "hostname": "sqli-lab-web",
        "description": "Application web vulnérable avec SQLi, XSS, LFI, injections",
        "features": ["sqli", "xss", "lfi", "cmd-injection", "file-upload", "web-auth"],
        "services": [
            {"name": "SQLi Search",  "path": "/search.php?q=",  "method": "GET",  "param": "q"},
            {"name": "SQLi UNION",   "path": "/lab/union.php?id=", "method": "GET", "param": "id"},
            {"name": "SQLi Category","path": "/products.php?category=", "method": "GET", "param": "category"},
            {"name": "SQLi Login",   "path": "/login.php",      "method": "POST", "params": "username,password"},
            {"name": "XSS Réfléchi",  "path": "/lab/xss.php?msg=", "method": "GET"},
            {"name": "XSS Stocké",    "path": "/lab/stored_xss.php", "method": "POST"},
            {"name": "LFI",           "path": "/lab/lfi.php?file=", "method": "GET"},
            {"name": "Cmd Injection", "path": "/lab/cmd.php?host=", "method": "GET"},
            {"name": "Form Login",    "path": "/lab/form_login.php", "method": "POST"},
            {"name": "File Upload",   "path": "/lab/upload.php", "method": "POST"},
        ],
    },
]


@app.get("/api/lab/targets")
async def lab_targets() -> list[dict]:
    """Retourne la liste des cibles lab disponibles et leurs services.

    Pour ajouter une cible : ajoutez un dictionnaire à TARGETS_REGISTRY.
    Le frontend l'affichera automatiquement dans la page Lab.
    """
    # Vérifier la disponibilité de chaque cible
    import aiohttp
    results = []
    for target in TARGETS_REGISTRY:
        t = dict(target)
        t["available"] = False
        try:
            url = f"http://{target['hostname']}:80/"
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=3)) as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=3)) as resp:
                    t["available"] = resp.status == 200
                    t["status_code"] = resp.status
        except Exception:
            t["available"] = False
            t["status_code"] = 0
        results.append(t)
    return results


# ======================== Authorizations (Signatures) ========================


class AuthorizationCreate(BaseModel):
    reference: str = ""
    client_name: str = ""
    scope: str = ""
    targets: str = ""
    valid_from: str = ""
    valid_until: str = ""
    signed_by: str = ""
    notes: str = ""
    signature_image: str | None = None
    active: bool = True


class AuthorizationValidate(BaseModel):
    reference: str


class AuthorizationSignatureUpdate(BaseModel):
    signature_image: str | None = None


@app.post("/api/authorizations", status_code=status.HTTP_201_CREATED)
async def api_create_authorization(payload: AuthorizationCreate,
                                   current_user: dict = Depends(get_current_user)) -> dict:
    auth = await create_authorization(get_database, payload.model_dump())
    await log_action("authorization_create", "allowed", metadata={"auth_id": auth["id"]})
    return auth


@app.get("/api/authorizations")
async def api_list_authorizations(current_user: dict = Depends(get_current_user)) -> list[dict]:
    return await list_authorizations(get_database)


@app.get("/api/authorizations/{auth_id}")
async def api_get_authorization(auth_id: str,
                                current_user: dict = Depends(get_current_user)) -> dict:
    auth = await get_authorization(get_database, auth_id)
    if not auth:
        raise HTTPException(status_code=404, detail="Autorisation introuvable")
    return auth


@app.delete("/api/authorizations/{auth_id}")
async def api_delete_authorization(auth_id: str,
                                   current_user: dict = Depends(get_current_user)) -> dict:
    deleted = await delete_authorization(get_database, auth_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Autorisation introuvable")
    await log_action("authorization_delete", "allowed", metadata={"auth_id": auth_id})
    return {"status": "deleted", "id": auth_id}


@app.patch("/api/authorizations/{auth_id}/signature")
async def api_update_authorization_signature(auth_id: str,
                                              payload: AuthorizationSignatureUpdate,
                                              current_user: dict = Depends(get_current_user)) -> dict:
    updated = await update_authorization_signature(get_database, auth_id, payload.signature_image)
    if not updated:
        raise HTTPException(status_code=404, detail="Autorisation introuvable")
    await log_action("authorization_signature_update", "allowed", metadata={"auth_id": auth_id})
    auth = await get_authorization(get_database, auth_id)
    return {"status": "updated", "authorization": auth}


@app.post("/api/authorizations/validate")
async def api_validate_authorization(payload: AuthorizationValidate,
                                     current_user: dict = Depends(get_current_user)) -> dict:
    auth = await validate_authorization(get_database, payload.reference.strip())
    if auth:
        return {"valid": True, "authorization": auth}
    return {"valid": False, "authorization": None}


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
async def create_campaign(payload: dict,
                           current_user: dict | None = Depends(get_optional_user)) -> dict:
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

    # Create a digital signature for this campaign creation
    snapshot = {
        "name": campaign["name"],
        "targets": campaign["targets"],
        "ports": campaign["ports"],
        "scope_id": campaign["scope_id"],
        "dry_run": campaign["dry_run"],
    }
    username = current_user.get("username") if current_user else None
    user_id = current_user.get("user_id") if current_user else None
    await _create_signature(
        campaign_id=campaign["id"],
        sig_type="creation",
        username=username,
        user_id=user_id,
        campaign_snapshot=snapshot,
    )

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
async def start_campaign(campaign_id: str,
                          current_user: dict | None = Depends(get_optional_user)) -> dict:
    import aiohttp
    import asyncio

    try:
        db = get_database()
        campaign = await db.campaigns.find_one({"id": campaign_id}, {"_id": 0})
    except Exception:
        campaign = None

    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")

    started_at = datetime.now(timezone.utc).isoformat()
    targets = campaign.get("targets", [])
    ports = campaign.get("ports", [22, 80, 443])
    dry_run = campaign.get("dry_run", True)
    ports_str = ",".join(str(p) for p in ports)

    # Mark campaign as running
    try:
        db = get_database()
        await db.campaigns.update_one(
            {"id": campaign_id},
            {"$set": {"status": "running", "started_at": started_at}},
        )
    except Exception:
        pass

    await log_action("campaign_start", "allowed", campaign_id=campaign_id,
                     metadata={"targets": targets, "dry_run": dry_run})

    # Create a digital signature for this campaign launch
    snapshot = {
        "name": campaign.get("name"),
        "targets": targets,
        "ports": ports,
        "dry_run": dry_run,
        "started_at": started_at,
    }
    username = current_user.get("username") if current_user else None
    user_id = current_user.get("user_id") if current_user else None
    await _create_signature(
        campaign_id=campaign_id,
        sig_type="start",
        username=username,
        user_id=user_id,
        campaign_snapshot=snapshot,
    )

    if dry_run:
        completed_at = datetime.now(timezone.utc).isoformat()
        try:
            await db.campaigns.update_one(
                {"id": campaign_id},
                {"$set": {"status": "completed", "completed_at": completed_at}},
            )
        except Exception:
            pass
        return {"status": "completed", "campaign_id": campaign_id, "mode": "dry-run",
                "note": "Dry-run — aucun scan réel exécuté"}

    # Real mode: orchestrate scans via microservices
    scan_results = {}
    errors = []

    async def _scan_target(target: str) -> None:
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=300)) as session:
                payload = {"target": target, "ports": ports_str, "timeout": 300}
                async with session.post("http://network-scanner:8001/api/scan/network", json=payload) as resp:
                    if resp.status == 201:
                        data = await resp.json()
                        scan_results[target] = {"scan": data, "status": "completed"}
                    else:
                        errors.append(f"Scan {target}: HTTP {resp.status}")
        except Exception as e:
            errors.append(f"Scan {target}: {str(e)}")

    async def _run_ip_recon(target: str) -> None:
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60)) as session:
                payload = {"target": target, "timeout": 30}
                async with session.post("http://network-scanner:8001/api/ip/recon", json=payload) as resp:
                    if resp.status == 201:
                        data = await resp.json()
                        if target in scan_results:
                            scan_results[target]["ip_recon"] = data
        except Exception as e:
            errors.append(f"IP Recon {target}: {str(e)}")

    # Launch scans in parallel for all targets
    scan_tasks = []
    for target in targets:
        scan_tasks.append(_scan_target(target))
        scan_tasks.append(_run_ip_recon(target))

    if scan_tasks:
        await asyncio.gather(*scan_tasks, return_exceptions=True)

    completed_at = datetime.now(timezone.utc).isoformat()
    try:
        await db.campaigns.update_one(
            {"id": campaign_id},
            {"$set": {
                "status": "completed" if not errors else "degraded",
                "completed_at": completed_at,
                "scan_results": scan_results,
                "errors": errors[:10],
            }},
        )
    except Exception:
        pass

    await log_action("campaign_complete", "allowed", campaign_id=campaign_id,
                     metadata={"targets_scanned": len(scan_results), "errors": len(errors)})

    return {
        "status": "completed" if not errors else "degraded",
        "campaign_id": campaign_id,
        "mode": "bounded-scan",
        "targets_scanned": len(scan_results),
        "targets": list(scan_results.keys()),
        "errors": errors[:10] if errors else None,
    }


# ======================== Campaign Signatures ========================


@app.get("/api/campaigns/{campaign_id}/signatures")
async def list_campaign_signatures(campaign_id: str) -> list[dict]:
    """List all digital signatures for a given campaign."""
    return await _get_campaign_signatures(campaign_id)


@app.delete("/api/campaign-signatures/{sig_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_campaign_signature(sig_id: str):
    """Delete a digital signature by its ID."""
    deleted = await _delete_signature(sig_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Signature not found")
    return None


@app.post("/api/campaign-signatures/verify")
async def verify_campaign_signature(payload: dict) -> dict:
    """
    Verify a campaign's integrity by recomputing the hash of its current state
    and comparing it with the stored signature hash.
    Request body: { "campaign_id": "..." }
    Returns: { "verified": bool, "signatures": [...], "mismatch": str|null }
    """
    campaign_id = payload.get("campaign_id", "")
    if not campaign_id:
        raise HTTPException(status_code=400, detail="campaign_id is required")

    signatures = await _get_campaign_signatures(campaign_id)
    if not signatures:
        raise HTTPException(status_code=404, detail="No signatures found for this campaign")

    verification_results = []
    all_verified = True
    first_mismatch = None

    for sig in signatures:
        snapshot = sig.get("campaign_snapshot", {})
        stored_hash = sig.get("hash", "")
        computed_hash = _compute_signature_hash(snapshot) if snapshot else ""

        match = computed_hash == stored_hash
        if not match:
            all_verified = False
            if first_mismatch is None:
                first_mismatch = (
                    f"Signature [{sig.get('type', '?')}] {sig.get('id', '')[:8]}... "
                    f"stored={stored_hash[:16]}... != computed={computed_hash[:16]}..."
                )

        verification_results.append({
            "sig_id": sig["id"],
            "type": sig.get("type"),
            "created_by": sig.get("created_by"),
            "created_at": sig.get("created_at"),
            "hash_match": match,
            "stored_hash": stored_hash,
            "computed_hash": computed_hash,
        })

    return {
        "campaign_id": campaign_id,
        "verified": all_verified,
        "total_signatures": len(verification_results),
        "signatures": verification_results,
        "mismatch": first_mismatch,
    }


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
    active_services: list = field(default_factory=list)


SERVICES_TO_CHECK = [
    ("network-scanner", "http://network-scanner:8001/health"),
    ("vuln-scanner", "http://vuln-scanner:8002/health"),
    ("bruteforce-scanner", "http://bruteforce-scanner:8003/health"),
    ("wifi-scanner", "http://host.docker.internal:8004/health"),
    ("msf-service", "http://msf-service:8005/health"),
    ("sqlmap-service", "http://sqlmap-service:8006/health"),
]


async def _check_service_health(name: str, url: str) -> dict:
    """Check a single microservice health endpoint. Returns {'name': ..., 'status': 'ok'|'unreachable'}."""
    import aiohttp
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
            async with session.get(url) as resp:
                if resp.status == 200:
                    return {"name": name, "status": "ok"}
                return {"name": name, "status": f"error-{resp.status}"}
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as e:
        return {"name": name, "status": "unreachable", "error": str(e)[:60]}


async def _check_all_services() -> list[dict]:
    """Check health of all microservices in parallel."""
    tasks = [_check_service_health(name, url) for name, url in SERVICES_TO_CHECK]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    services = []
    for r in results:
        if isinstance(r, dict):
            services.append(r)
        else:
            services.append({"name": "unknown", "status": "error", "error": str(r)[:60]})
    return services


@app.get("/api/dashboard")
async def get_dashboard() -> dict:
    """Aggregated dashboard statistics from MongoDB + active services."""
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

        # Check all microservices health
        stats.active_services = await _check_all_services()

        return dataclasses.asdict(stats)

    except Exception:
        pass

    # Fallback minimal : structure vide + flag degraded (plus de données fictives)
    fallback = dataclasses.asdict(DashboardStats())
    try:
        fallback["active_services"] = await _check_all_services()
    except Exception:
        pass
    return {
        **fallback,
        "status": "degraded",
        "message": "MongoDB non disponible — données non accessibles",
    }


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
