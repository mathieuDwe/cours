"""
Fixtures globales pour tous les tests.
Configure le mode test : MongoDB désactivé, fallback DB en place.
"""

from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.db.mongo import set_test_fallback_db


# -------- Fake MongoDB classes for test fallback --------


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


# -------- Global fixtures --------


@pytest.fixture(autouse=True)
def _mock_mongo():
    """Fixture automatique : remplace MongoDB par un fallback en mémoire."""
    from app.main import app

    fb = FakeDatabase()
    set_test_fallback_db(fb)
    app.state.skip_mongo = True
    yield
    set_test_fallback_db(None)


@pytest.fixture()
def client():
    """Fixture client HTTP synchronisé avec MongoDB désactivé."""
    from app.main import app

    app.state.skip_mongo = True
    with TestClient(app) as c:
        yield c
