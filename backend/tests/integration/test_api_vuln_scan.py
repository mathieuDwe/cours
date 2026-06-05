"""
Tests d'intégration pour le routeur de vulnérabilités (vuln_scan.py).
Vérifie les endpoints CVE lookup, MITRE, enrichissement de scan.
"""

import pytest


class TestVulnScanApi:
    """Tests d'intégration pour les endpoints de vulnérabilités."""

    @pytest.mark.integration
    def test_cve_lookup_returns_results(self, client):
        """POST /api/vulns/lookup avec des services connus doit retourner des CVE."""
        response = client.post(
            "/api/vulns/lookup",
            json={
                "services": [
                    {"product": "OpenSSH", "version": "8.9p1", "port": 22},
                    {"product": "Apache httpd", "version": "2.4.51", "port": 80},
                ],
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert "results" in data
        assert "total" in data
        assert data["total"] >= 1

    @pytest.mark.integration
    def test_cve_lookup_structure(self, client):
        """Les résultats CVE doivent contenir les champs attendus."""
        response = client.post(
            "/api/vulns/lookup",
            json={"services": [{"product": "OpenSSH", "version": "8.9p1", "port": 22}]},
        )
        data = response.json()
        if data["results"]:
            result = data["results"][0]
            assert "port" in result
            assert "product" in result
            assert "version" in result
            assert "cves" in result
            assert "mitre_techniques" in result

    @pytest.mark.integration
    def test_cve_lookup_empty_services(self, client):
        """Une liste vide de services doit retourner 0 résultats."""
        response = client.post(
            "/api/vulns/lookup",
            json={"services": []},
        )
        assert response.status_code == 200
        assert response.json()["total"] == 0

    @pytest.mark.integration
    def test_cve_lookup_unknown_product(self, client):
        """Un produit inconnu doit retourner 0 CVE mais un résultat."""
        response = client.post(
            "/api/vulns/lookup",
            json={"services": [{"product": "UnknownProduct", "version": "1.0", "port": 99}]},
        )
        data = response.json()
        assert data["total"] >= 1
        assert data["results"][0]["cves"] == []

    @pytest.mark.integration
    def test_get_cve_detail_found(self, client):
        """GET /api/vulns/cve/{cve_id} pour un CVE connu doit retourner ses détails."""
        response = client.get("/api/vulns/cve/CVE-2024-6387")
        assert response.status_code == 200
        data = response.json()
        assert data["id"] == "CVE-2024-6387"
        assert data["source"] == "embedded_db"

    @pytest.mark.integration
    def test_get_cve_detail_not_found(self, client):
        """GET /api/vulns/cve/{cve_id} pour un CVE inconnu doit retourner 200 avec message."""
        response = client.get("/api/vulns/cve/CVE-0000-00000")
        assert response.status_code == 200
        assert "non trouvé" in response.json()["detail"].lower()

    @pytest.mark.integration
    def test_get_mitre_technique_found(self, client):
        """GET /api/vulns/mitre/{technique_id} pour une technique connue."""
        response = client.get("/api/vulns/mitre/T1190")
        assert response.status_code == 200
        assert response.json()["id"] == "T1190"

    @pytest.mark.integration
    def test_get_mitre_technique_not_found(self, client):
        """GET /api/vulns/mitre/{technique_id} pour une technique inconnue."""
        response = client.get("/api/vulns/mitre/T9999")
        assert response.status_code == 200
        assert "non trouvée" in response.json()["detail"].lower()

    @pytest.mark.integration
    def test_scan_enrich_with_hosts(self, client):
        """POST /api/vulns/scan-enrich avec des hôtes doit retourner des résultats enrichis."""
        response = client.post(
            "/api/vulns/scan-enrich",
            json={
                "hosts": [
                    {
                        "ip": "192.168.1.10",
                        "ports": [
                            {"port": 22, "protocol": "tcp", "state": "open",
                             "service": "ssh", "product": "OpenSSH", "version": "8.9p1"},
                        ],
                    },
                ],
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert "hosts" in data
        assert "mitre_summary" in data
        assert data["total_hosts"] == 1

    @pytest.mark.integration
    def test_get_mitre_tools_mapping(self, client):
        """GET /api/vulns/mitre/tools doit retourner le mapping complet."""
        response = client.get("/api/vulns/mitre/tools")
        assert response.status_code == 200
        data = response.json()
        assert "total_tools" in data
        assert data["total_tools"] >= 5
        assert "tools" in data
        assert "mapping" in data
