from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class CampaignStatus(str, Enum):
    pending = "pending"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class AuthorizedScopeCreate(BaseModel):
    name: str = Field(min_length=3, max_length=80)
    cidrs: list[str] = Field(min_length=1)
    description: str = ""
    active: bool = True


class AuthorizedScope(AuthorizedScopeCreate):
    id: str = Field(default_factory=lambda: str(uuid4()))
    created_at: datetime = Field(default_factory=now_utc)


class CampaignCreate(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    targets: list[str] = Field(min_length=1)
    scope_id: str
    ports: list[int] = Field(default_factory=lambda: [22, 80, 443])
    dry_run: bool = True

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        if not ports:
            raise ValueError("At least one port is required")
        if any(port < 1 or port > 65535 for port in ports):
            raise ValueError("Ports must be between 1 and 65535")
        return ports


class Campaign(CampaignCreate):
    id: str = Field(default_factory=lambda: str(uuid4()))
    status: CampaignStatus = CampaignStatus.pending
    phases_enabled: dict[str, bool] = Field(default_factory=lambda: {
        "discovery": True,
        "vulnerability_analysis": True,
        "mitre_mapping": True,
        "auth_validation": False,
    })
    created_at: datetime = Field(default_factory=now_utc)
    started_at: datetime | None = None
    completed_at: datetime | None = None


class AuditLog(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=now_utc)
    action: str
    target: str | None = None
    decision: str
    reason: str = ""
    campaign_id: str | None = None
    metadata: dict = Field(default_factory=dict)


# --- SQLMap Injection Scan Models ---

class SqlmapScanRequest(BaseModel):
    url: str = Field(min_length=5, max_length=2048)
    technique: str | None = Field(default=None, description="Technique d'injection: boolean_blind, time_blind, error_based, union_query, stacked_queries, out_of_band")
    risk: int = Field(default=1, ge=1, le=3)
    level: int = Field(default=1, ge=1, le=5)
    data: str | None = Field(default=None, description="Données POST (ex: id=1&name=admin)")
    cookie: str | None = Field(default=None, description="Cookie HTTP à inclure")
    db_type: str | None = Field(default=None, description="Filtrer par type de base de données")


class SqlmapScanResponse(BaseModel):
    scan_id: str
    url: str
    status: str
    is_vulnerable: bool
    vulnerabilities: list[dict] = Field(default_factory=list)
    db_info: dict = Field(default_factory=dict)
    progress_logs: list[dict] = Field(default_factory=list)
    mitre_mapping: list[dict] = Field(default_factory=list)
    total_requests: int = 0
    duration_seconds: float = 0.0
    started_at: str = ""
    completed_at: str = ""


class SqlmapDumpRequest(BaseModel):
    scan_id: str
    database: str
    table: str
