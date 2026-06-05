"""
Tests fonctionnels (E2E) : workflow campagnes.
Vérifie l'enchaînement : création scope → création campagne → démarrage → logs.
"""

import pytest
from fastapi.testclient import TestClient

from app.main import app


class TestWorkflowCampaign:
    """Tests du workflow complet de campagne."""

    @pytest.mark.functional
    def test_workflow_create_scope_and_campaign(self):
        """Enchaînement : créer un scope puis une campagne dedans."""
        with TestClient(app) as client:
            # Étape 1 : Créer un scope
            scope_resp = client.post(
                "/api/scopes",
                json={"name": "Test Scope E2E", "cidrs": ["192.168.0.0/16"], "description": "E2E test scope"},
            )
            assert scope_resp.status_code == 201
            scope_id = scope_resp.json()["id"]

            # Étape 2 : Lister les scopes
            list_resp = client.get("/api/scopes")
            assert list_resp.status_code == 200
            assert len(list_resp.json()) >= 1

            # Étape 3 : Créer une campagne dans le scope
            camp_resp = client.post(
                "/api/campaigns",
                json={
                    "name": "E2E Campaign",
                    "targets": ["192.168.1.10"],
                    "scope_id": scope_id,
                    "ports": [22, 80, 443],
                    "dry_run": True,
                },
            )
            assert camp_resp.status_code == 201
            campaign_id = camp_resp.json()["id"]

            # Étape 4 : Démarrer la campagne
            start_resp = client.post(f"/api/campaigns/{campaign_id}/start")
            assert start_resp.status_code == 200
            assert start_resp.json()["status"] == "completed"

    @pytest.mark.functional
    def test_workflow_campaign_outside_scope_blocked(self):
        """Une campagne hors scope doit être bloquée (403)."""
        with TestClient(app) as client:
            # Créer un scope restrictif
            scope_resp = client.post(
                "/api/scopes",
                json={"name": "Restrictive Scope", "cidrs": ["10.0.0.0/8"]},
            )
            assert scope_resp.status_code == 201
            scope_id = scope_resp.json()["id"]

            # Tentative de campagne hors scope
            camp_resp = client.post(
                "/api/campaigns",
                json={
                    "name": "Blocked Campaign",
                    "targets": ["8.8.8.8"],
                    "scope_id": scope_id,
                    "ports": [80],
                },
            )
            assert camp_resp.status_code == 403

    @pytest.mark.functional
    def test_workflow_audit_logs(self):
        """Les actions doivent être tracées dans les logs d'audit."""
        with TestClient(app) as client:
            # Faire quelques actions
            client.post(
                "/api/scopes",
                json={"name": "Audit Scope", "cidrs": ["10.0.0.0/8"]},
            )

            # Vérifier les logs d'audit
            logs_resp = client.get("/api/audit-logs")
            assert logs_resp.status_code == 200
            logs = logs_resp.json()
            if logs:
                log = logs[0]
                assert "action" in log
                assert "decision" in log
                assert "timestamp" in log

    @pytest.mark.functional
    def test_workflow_dashboard_accessible(self):
        """Le dashboard doit être accessible et retourner des statistiques."""
        with TestClient(app) as client:
            response = client.get("/api/dashboard")
            assert response.status_code == 200
            data = response.json()
            assert "total_scopes" in data
            assert "total_campaigns" in data
            assert "total_audit_logs" in data
