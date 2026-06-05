"""
Tests fonctionnels (E2E) : workflow complet du scan au rapport.
Vérifie l'enchaînement : scan réseau → lookup CVE → enrichissement MITRE.
"""

import pytest


class TestWorkflowScanToReport:
    """Tests du workflow complet : scan → CVE → MITRE → dashboard."""

    @pytest.mark.functional
    def test_workflow_health_check(self, client):
        """Le endpoint /health doit être accessible."""
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}

    @pytest.mark.functional
    def test_workflow_safety_config(self, client):
        """Le endpoint de config sécurité doit être accessible."""
        response = client.get("/api/config/safety")
        assert response.status_code == 200
        assert "environment" in response.json()

    @pytest.mark.functional
    def test_workflow_cve_lookup_to_mitre(self, client):
        """Enchaînement : lookup CVE sur un service → résultats avec MITRE."""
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
    def test_workflow_scan_and_enrich(self, client):
        """Enchaînement : scan réseau → enrichissement CVE/MITRE."""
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
    def test_workflow_full_api_discovery(self, client):
        """Découverte complète des endpoints API disponibles."""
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
    def test_workflow_sqlmap_scan_to_export(self, client):
        """Enchaînement : scan SQL → dump → export JSON."""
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
