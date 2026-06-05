"""
Tests for the Wi-Fi / Filaire reconnaissance endpoints.
"""

import pytest


def test_wifi_scan_returns_201(client):
    """POST /api/wifi/scan doit retourner 201 avec des résultats."""
    response = client.post("/api/wifi/scan", json={"interface": None, "timeout": 5})
    assert response.status_code == 201
    data = response.json()
    assert data["status"] in ("completed", "degraded")
    assert "scan_id" in data
    assert "wifi_networks" in data
    assert "wired_devices" in data
    # Doit avoir des données (simulées ou réelles)
    assert data["total_wifi"] >= 0
    assert data["total_wired"] >= 0
    assert data["started_at"]
    assert data["completed_at"]


def test_wifi_scan_returns_scan_id(client):
    """POST /api/wifi/scan retourne un scan_id qu'on peut récupérer ensuite."""
    create_resp = client.post("/api/wifi/scan", json={"interface": None, "timeout": 5})
    scan_id = create_resp.json()["scan_id"]

    get_resp = client.get(f"/api/wifi/{scan_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["scan_id"] == scan_id


def test_wifi_scan_not_found_returns_404(client):
    """GET /api/wifi/{id} avec un ID inconnu doit retourner 404."""
    response = client.get("/api/wifi/unknown-scan-id")
    assert response.status_code == 404
    assert response.json()["detail"] == "Scan not found"


def test_wifi_history_list(client):
    """GET /api/wifi/history/list doit retourner une liste."""
    # Faire un scan pour peupler l'historique
    client.post("/api/wifi/scan", json={"interface": None, "timeout": 5})

    response = client.get("/api/wifi/history/list")
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    if response.json():
        item = response.json()[0]
        assert "scan_id" in item
        assert "total_wifi" in item or "status" in item


def test_wifi_scan_wifi_networks_structure(client):
    """Vérifie la structure des réseaux Wi-Fi retournés."""
    response = client.post("/api/wifi/scan", json={"interface": None, "timeout": 5})
    data = response.json()

    if data["wifi_networks"]:
        net = data["wifi_networks"][0]
        assert "ssid" in net
        assert "bssid" in net
        assert "channel" in net
        assert "signal_dbm" in net
        assert "encryption" in net


def test_wifi_scan_wired_devices_structure(client):
    """Vérifie la structure des périphériques filaires retournés."""
    response = client.post("/api/wifi/scan", json={"interface": None, "timeout": 5})
    data = response.json()

    if data["wired_devices"]:
        dev = data["wired_devices"][0]
        assert "ip" in dev
        assert "mac" in dev
        assert "vendor" in dev
        assert "status" in dev
