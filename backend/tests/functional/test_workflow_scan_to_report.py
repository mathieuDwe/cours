"""
Tests fonctionnels (E2E) : workflow complet du scan au rapport.
Vérifie l'enchaînement : scan réseau → lookup CVE → enrichissement MITRE.
"""

from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.main import app
import app.main as main_module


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

    async def count_documents(self, *args: Any, **kwargs: Any) -> int:
        return len(self.rows)

    def aggregate(self, pipeline: list[dict[str, Any]]) -> FakeCursor:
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


class TestWorkflowScanToReport:
    """Tests du workflow complet : scan → CVE → MITRE → dashboard."""

    @pytest.fixture()
    def fake_db(self, monkeypatch: pytest.MonkeyPatch) -> FakeDatabase:
        database = FakeDatabase()
        monkeypatch.setattr(main_module, "get_database", lambda: database)
        return database

    def _make_client(self):
        app.state.skip_mongo = True
        return TestClient(app)

    @pytest.mark.functional
    def test_workflow_health_check(self):
        """Le endpoint /health doit être accessible."""
        app.state.skip_mongo = True
        with TestClient(app) as client:
            response = client.get("/health")
            assert response.status_code == 200
            assert response.json() == {"status": "ok"}

    @pytest.mark.functional
    def test_workflow_safety_config(self):
        """Le endpoint de config sécurité doit être accessible."""
        app.state.skip_mongo = True
        with TestClient(app) as client:
            response = client.get("/api/config/safety")
            assert response.status_code == 200
            assert "environment" in response.json()

    @pytest.mark.functional
    def test_workflow_cve_lookup_to_mitre(self):
        """Enchaînement : lookup CVE sur un service → résultats avec MITRE."""
        app.state.skip_mongo = True
        with TestClient(app) as client:
            # Étape 1 : CVE lookup sur OpenSSH
            lookup_resp = client.post(
                "/api/vulns/lookup",
                json={"services": [{"product": "OpenSSH", "version": "8.9p1", "port": 22}]},
            )
            assert lookup_resp.status_code == 200
            lookup_data = lookup_resp.json()
            assert lookup_data["total"] >= 1

            # Étape 2 : Vérifier que les résultats contiennent MITRE
            first_result = lookup_data["results"][0]
            assert "mitre_techniques" in first_result
            assert len(first_result["mitre_techniques"]) >= 1

            # Étape 3 : Vérifier le détail d'un CVE spécifique
            if first_result["cves"]:
                cve_id = first_result["cves"][0]["id"]
                cve_resp = client.get(f"/api/vulns/cve/{cve_id}")
                assert cve_resp.status_code == 200

            # Étape 4 : Vérifier le détail d'une technique MITRE
            mitre_id = first_result["mitre_techniques"][0]["id"]
            mitre_resp = client.get(f"/api/vulns/mitre/{mitre_id}")
            assert mitre_resp.status_code == 200

    @pytest.mark.functional
    def test_workflow_scan_and_enrich(self):
        """Enchaînement : scan réseau → enrichissement CVE/MITRE."""
        app.state.skip_mongo = True
        with TestClient(app) as client:
            # Étape 1 : Lancer un scan réseau (simulé)
            scan_resp = client.post(
                "/api/scan/network",
                json={"target": "127.0.0.1", "timeout": 10},
            )
            assert scan_resp.status_code == 201
            scan_data = scan_resp.json()

            # Étape 2 : Vérifier l'historique
            history_resp = client.get("/api/scan/history/list")
            assert history_resp.status_code == 200
            assert len(history_resp.json()) >= 1

            # Étape 3 : Enrichir avec CVE/MITRE (même si scan a échoué)
            hosts = scan_data.get("hosts", [])
            enrich_resp = client.post(
                "/api/vulns/scan-enrich",
                json={"hosts": hosts or [
                    {"ip": "127.0.0.1", "ports": [{"port": 22, "protocol": "tcp", "state": "open",
                                                    "service": "ssh", "product": "OpenSSH", "version": "8.9p1"}]},
                ]},
            )
            assert enrich_resp.status_code == 200
            enrich_data = enrich_resp.json()
            assert "hosts" in enrich_data
            assert "mitre_summary" in enrich_data

    @pytest.mark.functional
    def test_workflow_full_api_discovery(self, fake_db):
        """Découverte complète des endpoints API disponibles."""
        app.state.skip_mongo = True
        with TestClient(app) as client:
            endpoints = [
                ("GET", "/health"),
                ("GET", "/api/config/safety"),
                ("GET", "/api/scopes"),
                ("GET", "/api/campaigns"),
                ("GET", "/api/audit-logs"),
                ("GET", "/api/dashboard"),
                ("GET", "/api/scan/history/list"),
                ("GET", "/api/wifi/history/list"),
                ("GET", "/api/ip/history/list"),
                ("GET", "/api/vulns/mitre/tools"),
                ("GET", "/api/msf/modules"),
            ]
            for method, path in endpoints:
                response = client.get(path)
                assert response.status_code in (200, 404), f"{method} {path} returned {response.status_code}"

    @pytest.mark.functional
    def test_workflow_sqlmap_scan_to_export(self):
        """Enchaînement : scan SQL → dump → export JSON."""
        app.state.skip_mongo = True
        with TestClient(app) as client:
            # Étape 1 : Lancer un scan SQLi
            scan_resp = client.post(
                "/api/sqlmap/scan",
                json={"url": "http://test.com/page.php?id=1"},
            )
            assert scan_resp.status_code == 201
            scan_data = scan_resp.json()
            scan_id = scan_data["scan_id"]

            # Étape 2 : Dump de la table
            dump_resp = client.post(
                "/api/sqlmap/dump",
                json={"scan_id": scan_id, "database": "app_database", "table": "users"},
            )
            assert dump_resp.status_code == 200
            assert "columns" in dump_resp.json()

            # Étape 3 : Export JSON
            export_resp = client.post(
                "/api/vulns/sqlmap/export",
                json={"scan_id": scan_id, "database": "app_database", "table": "users", "format": "json"},
            )
            assert export_resp.status_code == 200
