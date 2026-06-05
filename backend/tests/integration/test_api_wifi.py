"""
Tests d'intégration pour le routeur Wi-Fi (wifi_scan.py).
Étend les tests existants avec des cas supplémentaires.
"""

import pytest


class TestWifiApiExtended:
    """Tests d'intégration supplémentaires pour les endpoints Wi-Fi."""

    @pytest.mark.integration
    def test_wifi_scan_invalid_payload(self, client):
        """POST avec un timeout invalide doit retourner 422."""
        response = client.post(
            "/api/wifi/scan",
            json={"timeout": 0},
        )
        assert response.status_code == 422

    @pytest.mark.integration
    def test_wifi_scan_with_interface(self, client):
        """POST /api/wifi/scan avec une interface spécifique."""
        response = client.post(
            "/api/wifi/scan",
            json={"interface": "wlan0", "timeout": 5},
        )
        assert response.status_code == 201
        data = response.json()
        assert data["status"] in ("completed", "degraded")

    @pytest.mark.integration
    def test_wifi_history_list_empty(self, client):
        """GET /api/wifi/history/list sans scan préalable doit retourner une liste."""
        response = client.get("/api/wifi/history/list")
        assert response.status_code == 200
        assert isinstance(response.json(), list)

    @pytest.mark.integration
    def test_wifi_scan_response_structure(self, client):
        """La réponse doit contenir tous les champs attendus."""
        response = client.post(
            "/api/wifi/scan",
            json={"interface": None, "timeout": 5},
        )
        data = response.json()
        assert "scan_id" in data
        assert "wifi_networks" in data
        assert "wired_devices" in data
        assert "total_wifi" in data
        assert "total_wired" in data
        assert "started_at" in data
        assert "completed_at" in data
        assert "duration_seconds" in data
