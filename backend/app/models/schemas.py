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
