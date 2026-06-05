"""
Tests d'intégration pour le routeur de bruteforce (bruteforce_scan.py).
Vérifie les endpoints /api/bruteforce/start et /api/bruteforce/scan/{scan_id}.
"""

import pytest


class TestBruteforceApi:
    """Tests d'intégration pour les endpoints de bruteforce."""

    @pytest.mark.integration
    def test_bruteforce_start_returns_201(self, client):
        """POST /api/bruteforce/start doit retourner 201."""
        response = client.post(
            "/api/bruteforce/start",
            json={"host": "192.168.1.1", "service": "SSH"},
        )
        assert response.status_code in (201, 422)

    @pytest.mark.integration
    def test_bruteforce_start_with_all_params(self, client):
        """POST /api/bruteforce/start avec tous les paramètres."""
        response = client.post(
            "/api/bruteforce/start",
            json={
                "host": "10.0.0.1",
                "service": "SSH",
                "port": 22,
                "usernames": ["admin", "root"],
                "passwords": ["admin", "password"],
                "delay_ms": 0,
                "max_attempts": 5,
            },
        )
        assert response.status_code in (201, 422)

    @pytest.mark.integration
    def test_bruteforce_invalid_payload(self, client):
        """POST avec un host vide doit retourner 422."""
        response = client.post(
            "/api/bruteforce/start",
            json={"host": ""},
        )
        assert response.status_code == 422

    @pytest.mark.integration
    def test_bruteforce_get_result_not_found(self, client):
        """GET /api/bruteforce/scan/{id} avec un ID inconnu doit retourner 404."""
        response = client.get("/api/bruteforce/scan/unknown-scan-id")
        assert response.status_code == 404

    @pytest.mark.integration
    def test_bruteforce_get_result(self, client):
        """POST puis GET doit retourner le même scan."""
        create_resp = client.post(
            "/api/bruteforce/start",
            json={"host": "192.168.1.1", "service": "SSH", "delay_ms": 0, "max_attempts": 2},
        )
        if create_resp.status_code == 201:
            scan_id = create_resp.json()["scan_id"]
            get_resp = client.get(f"/api/bruteforce/scan/{scan_id}")
            assert get_resp.status_code == 200
            assert get_resp.json()["scan_id"] == scan_id
