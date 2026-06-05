"""
Tests unitaires pour le scanner IP (ip_scanner.py).
Vérifie les fonctions de validation, résolution DNS, geoloc, réputation, et scan de ports.
"""

import pytest
from app.scanners.ip_scanner import (
    _is_valid_ip,
    _is_valid_domain,
    _reverse_dns,
    _geolocate_ip,
    _check_reputation,
    _scan_ports_simple,
    _dns_lookup,
    _whois_lookup,
    run_ip_recon,
)


class TestIsValidIp:
    """Tests pour _is_valid_ip."""

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "ip,expected",
        [
            ("192.168.1.1", True),
            ("10.0.0.1", True),
            ("8.8.8.8", True),
            ("256.256.256.256", False),
            ("not-an-ip", False),
            ("", False),
        ],
    )
    def test_valid_ip(self, ip, expected):
        """Vérifie la validation d'adresses IP."""
        assert _is_valid_ip(ip) == expected


class TestIsValidDomain:
    """Tests pour _is_valid_domain."""

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "domain,expected",
        [
            ("example.com", True),
            ("sub.domain.org", True),
            ("localhost", False),
            ("192.168.1.1", False),
            ("", False),
            ("not_a_domain!", False),
        ],
    )
    def test_valid_domain(self, domain, expected):
        """Vérifie la validation de noms de domaine."""
        assert _is_valid_domain(domain) == expected


class TestReverseDns:
    """Tests pour _reverse_dns."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_reverse_dns_success(self, mocker):
        """Une résolution DNS inverse réussie doit retourner le hostname."""
        mocker.patch(
            "socket.gethostbyaddr",
            return_value=("server.example.com", [], ["93.184.216.34"]),
        )
        result = await _reverse_dns("93.184.216.34")
        assert result == "server.example.com"

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_reverse_dns_failure(self, mocker):
        """Une résolution DNS inverse échouée doit retourner une chaîne vide."""
        import socket
        mocker.patch(
            "socket.gethostbyaddr",
            side_effect=socket.herror("Host not found"),
        )
        result = await _reverse_dns("10.0.0.1")
        assert result == ""


class TestGeolocateIp:
    """Tests pour _geolocate_ip."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_geolocate_ip_returns_default_structure(self, mocker):
        """Même en cas d'échec, _geolocate_ip doit retourner la structure par défaut."""
        # Simuler une erreur de connexion à l'API de géolocalisation
        mocker.patch("aiohttp.ClientSession.get", side_effect=Exception("Connection error"))
        result = await _geolocate_ip("8.8.8.8")
        assert result["ip"] == "8.8.8.8"
        assert result["country"] == ""
        assert result["latitude"] == 0.0


class TestCheckReputation:
    """Tests pour _check_reputation."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_private_ip_is_safe(self):
        """Une IP privée doit être marquée comme sûre."""
        result = await _check_reputation("192.168.1.1")
        assert result["source"] == "private_range"
        assert result["risk_score"] == 0

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_simulated_public_ip(self, mocker):
        """Une IP publique simulée doit avoir un score de risque bas."""
        result = await _check_reputation("100.0.0.1")
        assert result["source"] == "simulated_public"
        assert result["risk_score"] == 5

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_ip_with_abuseipdb(self, mocker):
        """Si ABUSEIPDB_API_KEY est configurée, la fonction doit tenter un appel API."""
        mocker.patch.dict("os.environ", {"ABUSEIPDB_API_KEY": "test-key"})
        result = await _check_reputation("8.8.8.8")
        # Sans connexion réelle, la fonction retourne la structure simulée
        assert "source" in result


class TestScanPortsSimple:
    """Tests pour _scan_ports_simple."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_scan_ports_all_closed(self, mocker):
        """Si tous les ports sont fermés, la liste retournée doit être vide."""
        mocker.patch(
            "asyncio.open_connection",
            side_effect=OSError("Connection refused"),
        )
        result = await _scan_ports_simple("10.0.0.1")
        assert result == []

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_scan_ports_one_open(self, mocker):
        """Un port ouvert doit être retourné dans la liste."""
        mock_writer = mocker.AsyncMock()

        async def _open_connection_side_effect(host, port):
            if port == 22:
                return (mocker.AsyncMock(), mock_writer)
            raise OSError("Connection refused")

        mocker.patch(
            "asyncio.open_connection",
            side_effect=_open_connection_side_effect,
        )
        result = await _scan_ports_simple("192.168.1.10")
        assert len(result) >= 1
        assert any(p["port"] == 22 for p in result)


class TestRunIpRecon:
    """Tests pour run_ip_recon (intégration des sous-fonctions)."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_recon_with_private_ip(self, mocker):
        """Une IP privée doit retourner une structure complète."""
        mocker.patch("app.scanners.ip_scanner._is_valid_ip", return_value=True)
        mocker.patch("app.scanners.ip_scanner._is_valid_domain", return_value=False)
        mocker.patch("app.scanners.ip_scanner._geolocate_ip", return_value={"ip": "192.168.1.1", "country": "", "latitude": 0.0, "longitude": 0.0, "country_code": "", "region": "", "city": "", "isp": "", "org": "", "asn": "", "timezone": ""})
        mocker.patch("app.scanners.ip_scanner._reverse_dns", return_value="")
        mocker.patch("app.scanners.ip_scanner._check_reputation", return_value={"ip": "192.168.1.1", "source": "private_range", "risk_score": 0, "is_vpn": False, "is_proxy": False, "is_tor": False, "is_datacenter": False, "is_malicious": False, "reports": []})
        mocker.patch("app.scanners.ip_scanner._scan_ports_simple", return_value=[])
        mocker.patch("app.scanners.ip_scanner._dns_lookup", return_value=[])
        mocker.patch("app.scanners.ip_scanner._whois_lookup", return_value={"domain": "192.168.1.1"})

        result = await run_ip_recon("192.168.1.1")
        assert result["status"] in ("completed", "degraded")
        assert result["scan_id"] is not None
        assert result["geo"] is not None

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_recon_with_domain(self, mocker):
        """Un domaine doit déclencher résolution DNS + WHOIS."""
        mocker.patch("app.scanners.ip_scanner._is_valid_ip", return_value=False)
        mocker.patch("app.scanners.ip_scanner._is_valid_domain", return_value=True)
        mocker.patch("app.scanners.ip_scanner._resolve_dns", return_value="93.184.216.34")
        mocker.patch("app.scanners.ip_scanner._geolocate_ip", return_value={"ip": "93.184.216.34", "country": "", "latitude": 0.0, "longitude": 0.0, "country_code": "", "region": "", "city": "", "isp": "", "org": "", "asn": "", "timezone": ""})
        mocker.patch("app.scanners.ip_scanner._reverse_dns", return_value="")
        mocker.patch("app.scanners.ip_scanner._check_reputation", return_value={"ip": "93.184.216.34", "source": "simulated_public", "risk_score": 5})
        mocker.patch("app.scanners.ip_scanner._scan_ports_simple", return_value=[])
        mocker.patch("app.scanners.ip_scanner._dns_lookup", return_value=[{"type": "A", "value": "93.184.216.34"}])
        mocker.patch("app.scanners.ip_scanner._whois_lookup", return_value={"domain": "example.com", "registrar": "Example Registrar"})

        result = await run_ip_recon("example.com")
        assert result["status"] in ("completed", "degraded")
        assert result["target"] == "example.com"
