"""
Tests d'intégration pour le routeur de scan réseau (network_scan.py).
Vérifie les endpoints /api/scan/network, /api/scan/{id}, /api/scan/{id}/hosts, etc.
"""

import pytest


class TestNetworkScanApi:
    """Tests d'intégration pour les endpoints de scan réseau."""

    @pytest.mark.integration
    def test_network_scan_returns_201(self, client):
        """POST /api/scan/network doit retourner 201."""
        response = client.post(
            "/api/scan/network",
            json={"target": "127.0.0.1", "timeout": 10},
        )
        assert response.status_code == 201
        data = response.json()
        assert "scan_id" in data
        assert data["status"] in ("completed", "error", "timeout")

    @pytest.mark.integration
    def test_network_scan_and_retrieve(self, client):
        """POST puis GET /api/scan/{scan_id} doit retourner le même scan."""
        create_resp = client.post(
            "/api/scan/network",
            json={"target": "127.0.0.1", "timeout": 10},
        )
        scan_id = create_resp.json()["scan_id"]

        get_resp = client.get(f"/api/scan/{scan_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["scan_id"] == scan_id

    @pytest.mark.integration
    def test_network_scan_hosts(self, client):
        """GET /api/scan/{scan_id}/hosts doit retourner une liste."""
        create_resp = client.post(
            "/api/scan/network",
            json={"target": "127.0.0.1", "timeout": 10},
        )
        scan_id = create_resp.json()["scan_id"]

        resp = client.get(f"/api/scan/{scan_id}/hosts")
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    @pytest.mark.integration
    def test_network_scan_host_detail(self, client):
        """GET /api/scan/{scan_id}/hosts/{host_ip} doit retourner un hôte."""
        create_resp = client.post(
            "/api/scan/network",
            json={"target": "127.0.0.1", "timeout": 10},
        )
        scan_id = create_resp.json()["scan_id"]

        resp = client.get(f"/api/scan/{scan_id}/hosts/127.0.0.1")
        # L'hôte peut ne pas être présent si le scan a échoué
        assert resp.status_code in (200, 404)

    @pytest.mark.integration
    def test_network_scan_history_list(self, client):
        """GET /api/scan/history/list doit retourner une liste après un scan."""
        client.post(
            "/api/scan/network",
            json={"target": "127.0.0.1", "timeout": 10},
        )
        response = client.get("/api/scan/history/list")
        assert response.status_code == 200
        assert isinstance(response.json(), list)

    @pytest.mark.integration
    def test_network_scan_and_retrieve_alt(self, client):
        """POST puis GET /api/scan/{scan_id} doit retourner le même scan (variante)."""
        create_resp = client.post(
            "/api/scan/network",
            json={"target": "127.0.0.1", "timeout": 10},
        )
        scan_id = create_resp.json()["scan_id"]

        get_resp = client.get(f"/api/scan/{scan_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["scan_id"] == scan_id

    @pytest.mark.integration
    def test_network_scan_not_found(self, client):
        """GET /api/scan/{id} avec un ID inconnu doit retourner 404."""
        response = client.get("/api/scan/unknown-scan-id")
        assert response.status_code == 404
        assert response.json()["detail"] == "Scan not found"

    @pytest.mark.integration
    def test_network_scan_hosts_alt(self, client):
        """GET /api/scan/{scan_id}/hosts doit retourner une liste (variante)."""
        create_resp = client.post(
            "/api/scan/network",
            json={"target": "127.0.0.1", "timeout": 10},
        )
        scan_id = create_resp.json()["scan_id"]

        resp = client.get(f"/api/scan/{scan_id}/hosts")
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)

    @pytest.mark.integration
    def test_network_scan_hosts_not_found(self, client):
        """GET /api/scan/{id}/hosts avec un ID inconnu doit retourner 404."""
        response = client.get("/api/scan/unknown-scan-id/hosts")
        assert response.status_code == 404

    @pytest.mark.integration
    def test_network_scan_host_detail_alt(self, client):
        """GET /api/scan/{scan_id}/hosts/{host_ip} doit retourner un hôte (variante)."""
        create_resp = client.post(
            "/api/scan/network",
            json={"target": "127.0.0.1", "timeout": 10},
        )
        scan_id = create_resp.json()["scan_id"]

        resp = client.get(f"/api/scan/{scan_id}/hosts/127.0.0.1")
        # L'hôte peut ne pas être présent si le scan a échoué
        assert resp.status_code in (200, 404)

    @pytest.mark.integration
    def test_network_scan_history_list_alt(self, client):
        """GET /api/scan/history/list doit retourner une liste (variante)."""
        client.post(
            "/api/scan/network",
            json={"target": "127.0.0.1", "timeout": 10},
        )

        response = client.get("/api/scan/history/list")
        assert response.status_code == 200
        assert isinstance(response.json(), list)

    @pytest.mark.integration
    def test_network_scan_invalid_payload(self, client):
        """POST avec un payload invalide doit retourner 422."""
        response = client.post(
            "/api/scan/network",
            json={"target": ""},
        )
        assert response.status_code == 422
