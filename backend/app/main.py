import hashlib
import json
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import dataclasses
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import FastAPI, HTTPException, status, Depends
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings
from app.db.mongo import close_mongo, connect_mongo, get_database
from app.models.schemas import AuditLog, AuthorizedScope, AuthorizedScopeCreate, Campaign, CampaignCreate, SqlmapScanRequest, SqlmapDumpRequest, SqlmapQueryRequest, SqlmapExportRequest, SqlmapModifyRequest
from app.routers.network_scan import router as network_scan_router
from app.routers.vuln_scan import router as vuln_scan_router
from app.routers.bruteforce_scan import router as bruteforce_scan_router
from app.routers.wifi_scan import router as wifi_scan_router
from app.routers.ip_scan import router as ip_scan_router
from app.routers.msf_scan import router as msf_scan_router
from app.routers.auth import router as auth_router, init_default_admin, get_optional_user
from app.scanners.sqlmap_scanner import run_sqlmap_scan, run_sqlmap_tables_dump, run_sqlmap_query, run_sqlmap_export, run_sqlmap_modify, SqlmapProgressStore
from app.security.scope_guard import all_targets_authorized
from app.security.middleware import SecurityMiddleware


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not getattr(app.state, "skip_mongo", False):
        await connect_mongo()
        await init_default_admin()
    yield
    if not getattr(app.state, "skip_mongo", False):
        await close_mongo()


app = FastAPI(
    title="Network Lab Analyzer",
    description="Plateforme de découverte et d'analyse réseau pour audits autorisés.",
    version="0.1.0",
    lifespan=lifespan,
)

settings = get_settings()

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(SecurityMiddleware)

# Inclure les routeurs
app.include_router(network_scan_router)
app.include_router(vuln_scan_router)
app.include_router(bruteforce_scan_router)
app.include_router(wifi_scan_router)
app.include_router(ip_scan_router)
app.include_router(msf_scan_router)
app.include_router(auth_router)


async def log_action(log: AuditLog) -> None:
    """Enregistre une action d'audit. Ignore silencieusement si MongoDB est indisponible."""
    try:
        await get_database().audit_logs.insert_one(log.model_dump(mode="json"))
    except (RuntimeError, Exception):
        pass  # MongoDB peut ne pas être disponible (tests, démarrage)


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


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/lab/status")
async def lab_status() -> dict:
    """Vérifie si le SQLi Lab est accessible."""
    import aiohttp
    lab_url = "http://sqli-lab-web:80/"
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
            async with session.get(lab_url) as resp:
                html = await resp.text()
                return {
                    "running": resp.status == 200,
                    "status_code": resp.status,
                    "url": lab_url,
                    "type": "acme_store",
                    "has_search": "search.php" in html,
                    "error": None,
                }
    except Exception as e:
        return {
            "running": False,
            "status_code": 0,
            "url": lab_url,
            "type": "acme_store",
            "has_search": False,
            "error": str(e),
        }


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
async def create_campaign(payload: CampaignCreate,
                           current_user: dict | None = Depends(get_optional_user)) -> Campaign:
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

    # Create a digital signature for this campaign creation
    snapshot = {
        "name": campaign.name,
        "targets": campaign.targets,
        "ports": campaign.ports,
        "scope_id": campaign.scope_id,
        "dry_run": campaign.dry_run,
    }
    username = current_user.get("username") if current_user else None
    user_id = current_user.get("user_id") if current_user else None
    await _create_signature(
        campaign_id=campaign.id,
        sig_type="creation",
        username=username,
        user_id=user_id,
        campaign_snapshot=snapshot,
    )

    return campaign


@app.get("/api/campaigns")
async def list_campaigns() -> list[dict]:
    rows = []
    async for item in get_database().campaigns.find({}, {"_id": 0}).sort("created_at", -1):
        rows.append(item)
    return rows


@app.post("/api/campaigns/{campaign_id}/start")
async def start_campaign(campaign_id: str,
                          current_user: dict | None = Depends(get_optional_user)) -> dict:
    db = get_database()
    campaign = await db.campaigns.find_one({"id": campaign_id}, {"_id": 0})
    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    if campaign.get("phases_enabled", {}).get("auth_validation") and not get_settings().enable_phase2_auth_tests:
        await log_action(AuditLog(action="campaign_start", decision="blocked", reason="Phase 2 disabled", campaign_id=campaign_id))
        raise HTTPException(status_code=403, detail="Phase 2 authentication validation is disabled")

    started_at = datetime.now(timezone.utc).isoformat()
    targets = campaign.get("targets", [])
    ports = campaign.get("ports", [22, 80, 443])
    dry_run = campaign.get("dry_run", True)
    ports_str = ",".join(str(p) for p in ports)

    # Marquer la campagne comme running
    await db.campaigns.update_one(
        {"id": campaign_id},
        {"$set": {"status": "running", "started_at": started_at}},
    )
    await log_action(AuditLog(action="campaign_start", decision="allowed", campaign_id=campaign_id, metadata={"targets": targets, "ports": ports, "dry_run": dry_run}))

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
        # Mode dry-run : ne fait que marquer comme complété
        completed_at = datetime.now(timezone.utc).isoformat()
        await db.campaigns.update_one(
            {"id": campaign_id},
            {"$set": {"status": "completed", "completed_at": completed_at}},
        )
        return {"status": "completed", "campaign_id": campaign_id, "mode": "dry-run", "note": "Dry-run — aucun scan réel exécuté"}

    # Mode réel : lancer les scans via les microservices
    import aiohttp
    import asyncio

    scan_results = {}
    errors = []

    async def _scan_target(target: str) -> None:
        """Lance un scan nmap réel sur la cible."""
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
        """Lance une reconnaissance IP."""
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

    # Lancer les scans en parallèle sur toutes les cibles
    scan_tasks = []
    for target in targets:
        scan_tasks.append(_scan_target(target))
        scan_tasks.append(_run_ip_recon(target))

    if scan_tasks:
        await asyncio.gather(*scan_tasks, return_exceptions=True)

    # Marquer la campagne comme complétée
    completed_at = datetime.now(timezone.utc).isoformat()
    await db.campaigns.update_one(
        {"id": campaign_id},
        {"$set": {
            "status": "completed" if not errors else "degraded",
            "completed_at": completed_at,
            "scan_results": scan_results,
            "errors": errors[:10],
        }},
    )

    await log_action(AuditLog(
        action="campaign_complete",
        decision="allowed",
        campaign_id=campaign_id,
        metadata={"targets_scanned": len(scan_results), "errors": len(errors)},
    ))

    return {
        "status": "completed" if not errors else "degraded",
        "campaign_id": campaign_id,
        "mode": "bounded-scan",
        "targets_scanned": len(scan_results),
        "targets": list(scan_results.keys()),
        "errors": errors[:10] if errors else None,
    }


@app.get("/api/audit-logs")
async def list_audit_logs() -> list[dict]:
    rows = []
    async for item in get_database().audit_logs.find({}, {"_id": 0}).sort("timestamp", -1).limit(100):
        rows.append(item)
    return rows


# --- SQLMap Injection Scan Endpoints ---

@app.post("/api/sqlmap/scan", response_model=dict, status_code=status.HTTP_201_CREATED)
async def sqlmap_scan(payload: SqlmapScanRequest) -> dict:
    """
    Lance une analyse SQL Injection (simulation sqlmap) sur l'URL cible.
    Retourne les vulnérabilités SQLi trouvées, les infos DB et le mapping MITRE.
    """
    await log_action(AuditLog(
        action="sqlmap_scan",
        decision="allowed",
        target=payload.url,
        metadata={"technique": payload.technique, "risk": payload.risk, "level": payload.level},
    ))

    result = await run_sqlmap_scan(
        url=payload.url,
        technique=payload.technique,
        risk=payload.risk,
        level=payload.level,
        data=payload.data,
        cookie=payload.cookie,
        db_type=payload.db_type,
    )

    SqlmapProgressStore.set(result["scan_id"], result)
    return result


@app.get("/api/sqlmap/scan/{scan_id}")
async def get_sqlmap_scan(scan_id: str) -> dict:
    """Récupère les résultats d'un scan sqlmap précédent."""
    result = SqlmapProgressStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@app.post("/api/sqlmap/dump")
async def sqlmap_dump(payload: SqlmapDumpRequest):
    """
    Extrait le contenu d'une table via sqlmap (--dump).
    Retourne du JSON par défaut, ou un tableau formaté en texte clair si `format: "text"`.
    """
    result = await run_sqlmap_tables_dump(
        scan_id=payload.scan_id,
        db_name=payload.database,
        table_name=payload.table,
    )

    if payload.format == "text":
        # Formatage en tableau texte lisible
        lines = []
        sep = f"+{'-' * 78}+"
        lines.append(sep)
        lines.append(f"|  EXTRACTION TABLE : {payload.database}.{payload.table}")
        lines.append(sep)

        cols = result.get("columns", [])
        rows = result.get("rows", [])

        if cols:
            header = " | ".join(f"{c:<20}" for c in cols)
            lines.append(f"|  {header}")
            lines.append(f"|  {'-' * len(header)}")

        for row in rows:
            formatted = " | ".join(f"{str(v):<20}" for v in row)
            lines.append(f"|  {formatted}")

        lines.append(sep)
        lines.append(f"|  {len(rows)} enregistrement(s) trouvé(s)")
        lines.append(sep)

        from fastapi.responses import PlainTextResponse
        return PlainTextResponse("\n".join(lines), media_type="text/plain; charset=utf-8")

    return result


# --- SQLMap Query / Export / Modify Endpoints ---

@app.post("/api/vulns/sqlmap/query", status_code=status.HTTP_200_OK)
async def sqlmap_query(payload: SqlmapQueryRequest) -> dict:
    """
    Exécute une requête SQL personnalisée via sqlmap (--sql-query).
    Supporte SELECT, INSERT, UPDATE, DELETE.
    """
    # Vérifier que le scan existe
    scan = SqlmapProgressStore.get(payload.scan_id)
    if not scan:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Scan not found")

    await log_action(AuditLog(
        action="sqlmap_query",
        decision="allowed",
        target=f"{payload.database}",
        metadata={"query_type": payload.query.strip().upper().split()[0] if payload.query.strip() else "unknown"},
    ))

    result = await run_sqlmap_query(
        scan_id=payload.scan_id,
        database=payload.database,
        query=payload.query,
    )
    return result


@app.post("/api/vulns/sqlmap/export")
async def sqlmap_export(payload: SqlmapExportRequest):
    """
    Exporte les données d'une table au format souhaité (csv, json, sql, text).
    Retourne un fichier pour csv/sql/text, ou du JSON pour json.
    """
    scan = SqlmapProgressStore.get(payload.scan_id)
    if not scan:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Scan not found")

    await log_action(AuditLog(
        action="sqlmap_export",
        decision="allowed",
        target=f"{payload.database}.{payload.table}",
        metadata={"format": payload.format, "where": payload.where},
    ))

    return await run_sqlmap_export(
        scan_id=payload.scan_id,
        database=payload.database,
        table=payload.table,
        export_format=payload.format,
        where=payload.where,
    )


@app.post("/api/vulns/sqlmap/modify", status_code=status.HTTP_200_OK)
async def sqlmap_modify(payload: SqlmapModifyRequest) -> dict:
    """
    Modifie les données d'une table (INSERT/UPDATE/DELETE) via sqlmap.
    """
    scan = SqlmapProgressStore.get(payload.scan_id)
    if not scan:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Scan not found")

    await log_action(AuditLog(
        action="sqlmap_modify",
        decision="allowed",
        target=f"{payload.database}.{payload.table}",
        metadata={"action": payload.action, "where": payload.where},
    ))

    result = await run_sqlmap_modify(
        scan_id=payload.scan_id,
        database=payload.database,
        table=payload.table,
        action=payload.action,
        data=payload.data,
        where=payload.where,
    )
    return result


# --- Dashboard Endpoint ---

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
    """
    Retourne les statistiques agrégées pour le tableau de bord.
    Fonctionne avec ou sans connexion MongoDB.
    """
    try:
        db = get_database()
        stats = DashboardStats()

        # Compter depuis MongoDB
        stats.total_scopes = await db.authorized_scopes.count_documents({})
        stats.total_campaigns = await db.campaigns.count_documents({})
        stats.total_audit_logs = await db.audit_logs.count_documents({})

        # Campagnes récentes
        cursor = db.campaigns.find({}, {"_id": 0}).sort("created_at", -1).limit(10)
        async for c in cursor:
            stats.recent_campaigns.append(c)

        # Logs récents
        cursor = db.audit_logs.find({}, {"_id": 0}).sort("timestamp", -1).limit(20)
        async for log_entry in cursor:
            stats.recent_logs.append(log_entry)

        # Compter les types d'action dans les logs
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

        # Compter les décisions bloquées / autorisées
        stats.blocked_count = await db.audit_logs.count_documents({"decision": "blocked"})
        stats.allowed_count = await db.audit_logs.count_documents({"decision": "allowed"})

        # Hôtes détectés (via les targets des campagnes)
        host_set = set()
        async for c in db.campaigns.find({}, {"targets": 1, "_id": 0}):
            for t in c.get("targets", []):
                host_set.add(t)
        stats.hosts_detected = len(host_set)

        # Compter par type de campagne (approximatif via le nom)
        for c in stats.recent_campaigns:
            name = c.get("name", "").lower()
            if "bruteforce" in name or "force" in name:
                stats.scan_types_count["bruteforce"] += 1

        # Agréger le total des requêtes depuis les scans sqlmap en mémoire
        total_req = 0
        for scan_data in SqlmapProgressStore._scans.values():
            total_req += scan_data.get("total_requests", 0)
        stats.total_requests = total_req

        return dataclasses.asdict(stats)

    except Exception:
        pass

    # Fallback minimal : structure vide + flag degraded (plus de données fictives)
    import dataclasses
    return {
        **dataclasses.asdict(DashboardStats()),
        "status": "degraded",
        "message": "MongoDB non disponible — données non accessibles",
    }
