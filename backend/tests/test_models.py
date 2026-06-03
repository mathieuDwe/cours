import pytest
from pydantic import ValidationError

from app.models.schemas import CampaignCreate


def test_campaign_create_accepts_valid_ports() -> None:
    campaign = CampaignCreate(
        name="Lab campaign",
        targets=["192.168.1.10"],
        scope_id="scope-1",
        ports=[22, 80, 443],
    )

    assert campaign.dry_run is True
    assert campaign.ports == [22, 80, 443]


def test_campaign_create_rejects_invalid_port() -> None:
    with pytest.raises(ValidationError):
        CampaignCreate(
            name="Lab campaign",
            targets=["192.168.1.10"],
            scope_id="scope-1",
            ports=[0],
        )
