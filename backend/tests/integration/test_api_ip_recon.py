"""
Tests d'intégration pour le routeur IP (ip_scan.py).
Étend les tests existants avec des cas supplémentaires.
"""

import pytest


class TestIpReconApiExtended:
    """Tests d'intégration supplémentaires pour les endpoints IP recon."""

    @pytest.mark.integration
    def test_ip_recon_invalid_payload(self, client):
        """POST avec une cible trop courte doit retourner 422."""
        response = client.post(
            "/api/ip/recon",
            json={"target": "ab", "timeout": 5},
        )
        assert response.status_code == 422

    @pytest.mark.integration
    def test_ip_recon_empty_target(self, client):
        """POST avec une cible vide doit retourner 422."""
        response = client.post(
            "/api/ip/recon",
            json={"target": "", "timeout": 5},
        )
        assert response.status_code == 422

    @pytest.mark.integration
    def test_ip_recon_history_list(self, client):
        """GET /api/ip/history/list doit retourner une liste."""
        response = client.get("/api/ip/history/list")
        assert response.status_code == 200
        assert isinstance(response.json(), list)

    @pytest.mark.integration
    def test_ip_recon_response_structure(self, client):
        """La réponse doit contenir la structure complète."""
        response = client.post("/api/ip/recon", json={"target": "192.168.1.1", "timeout": 5})
        assert response.status_code == 201
        data = response.json()
        assert "scan_id" in data
        assert "target" in data
        assert "status" in data
        assert "geo" in data or "dns" in data
        assert "started_at" in data
        assert "completed_at" in data
        assert "duration_seconds" in data
