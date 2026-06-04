from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

import app.main as main_module
from app.main import app


class FakeCursor:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    def sort(self, *_args: Any) -> "FakeCursor":
        return self

    def limit(self, limit: int) -> "FakeCursor":
        self.rows = self.rows[:limit]
        return self

    def __aiter__(self) -> AsyncIterator[dict[str, Any]]:
        return self._iterate()

    async def _iterate(self) -> AsyncIterator[dict[str, Any]]:
        for row in self.rows:
            yield row


class FakeCollection:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    async def insert_one(self, document: dict[str, Any]) -> None:
        self.rows.append(document)

    async def find_one(self, query: dict[str, Any], *_args: Any) -> dict[str, Any] | None:
        for row in self.rows:
            if all(row.get(key) == value for key, value in query.items()):
                return row
        return None

    def find(self, *_args: Any) -> FakeCursor:
        return FakeCursor(list(self.rows))

    async def count_documents(self, query: dict[str, Any] | None = None) -> int:
        if query is None:
            return len(self.rows)
        count = 0
        for row in self.rows:
            if all(row.get(key) == value for key, value in query.items()):
                count += 1
        return count

    def aggregate(self, pipeline: list[dict[str, Any]]) -> FakeCursor:
        # Simulation simple: regroupe par champ _id et compte
        if pipeline and pipeline[0].get("$group", {}).get("_id") == "$action":
            from collections import Counter
            counter: Counter[str] = Counter()
            for row in self.rows:
                action = row.get("action", "unknown")
                counter[action] += 1
            return FakeCursor([{"_id": action, "count": count} for action, count in counter.items()])
        return FakeCursor([])

    async def update_one(self, query: dict[str, Any], update: dict[str, Any]) -> None:
        row = await self.find_one(query)
        if row is not None:
            row.update(update.get("$set", {}))


class FakeDatabase:
    def __init__(self) -> None:
        self.authorized_scopes = FakeCollection()
        self.campaigns = FakeCollection()
        self.audit_logs = FakeCollection()


@pytest.fixture()
def fake_db(monkeypatch: pytest.MonkeyPatch) -> FakeDatabase:
    database = FakeDatabase()
    app.state.skip_mongo = True
    monkeypatch.setattr(main_module, "get_database", lambda: database)
    return database


def test_create_scope_and_list_scopes(fake_db: FakeDatabase) -> None:
    with TestClient(app) as client:
        response = client.post(
            "/api/scopes",
            json={"name": "Lab LAN", "cidrs": ["192.168.1.0/24"], "description": "Test scope"},
        )
        list_response = client.get("/api/scopes")

    assert response.status_code == 201
    assert response.json()["name"] == "Lab LAN"
    assert list_response.status_code == 200
    assert len(list_response.json()) == 1
    assert len(fake_db.audit_logs.rows) == 1


def test_create_campaign_inside_scope_is_allowed(fake_db: FakeDatabase) -> None:
    with TestClient(app) as client:
        scope = client.post("/api/scopes", json={"name": "Lab LAN", "cidrs": ["192.168.1.0/24"]}).json()
        response = client.post(
            "/api/campaigns",
            json={
                "name": "Discovery dry-run",
                "targets": ["192.168.1.10"],
                "scope_id": scope["id"],
                "ports": [22, 80],
                "dry_run": True,
            },
        )

    assert response.status_code == 201
    assert response.json()["status"] == "pending"
    assert response.json()["phases_enabled"]["auth_validation"] is False
    assert len(fake_db.campaigns.rows) == 1


def test_create_campaign_outside_scope_is_blocked(fake_db: FakeDatabase) -> None:
    with TestClient(app) as client:
        scope = client.post("/api/scopes", json={"name": "Lab LAN", "cidrs": ["192.168.1.0/24"]}).json()
        response = client.post(
            "/api/campaigns",
            json={
                "name": "Blocked campaign",
                "targets": ["8.8.8.8"],
                "scope_id": scope["id"],
                "ports": [80],
            },
        )

    assert response.status_code == 403
    assert response.json()["detail"] == "All targets must be inside an authorized scope"


def test_create_campaign_with_unknown_scope_returns_404(fake_db: FakeDatabase) -> None:
    with TestClient(app) as client:
        response = client.post(
            "/api/campaigns",
            json={
                "name": "Unknown scope campaign",
                "targets": ["192.168.1.10"],
                "scope_id": "missing-scope",
                "ports": [80],
            },
        )

    assert response.status_code == 404
    assert response.json()["detail"] == "Active authorized scope not found"


def test_create_campaign_with_invalid_payload_returns_422(fake_db: FakeDatabase) -> None:
    with TestClient(app) as client:
        response = client.post("/api/campaigns", json={"name": "x"})

    assert response.status_code == 422


def test_start_campaign_completes_dry_run(fake_db: FakeDatabase) -> None:
    with TestClient(app) as client:
        scope = client.post("/api/scopes", json={"name": "Lab LAN", "cidrs": ["192.168.1.0/24"]}).json()
        campaign = client.post(
            "/api/campaigns",
            json={"name": "Dry run", "targets": ["192.168.1.20"], "scope_id": scope["id"], "ports": [443]},
        ).json()
        response = client.post(f"/api/campaigns/{campaign['id']}/start")

    assert response.status_code == 200
    assert response.json()["status"] == "completed"
    assert response.json()["mode"] == "dry-run"


def test_start_unknown_campaign_returns_404(fake_db: FakeDatabase) -> None:
    with TestClient(app) as client:
        response = client.post("/api/campaigns/missing-campaign/start")

    assert response.status_code == 404
    assert response.json()["detail"] == "Campaign not found"
