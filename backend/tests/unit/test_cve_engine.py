"""
Tests unitaires pour le moteur CVE (cve_engine.py).
Vérifie la recherche CVE, le parsing de version, et le scoring.
"""

import pytest
from app.scanners.cve_engine import (
    _score_to_severity,
    _parse_version,
    lookup_cve_nvd,
    find_cves_for_services,
    EMBEDDED_CVE_DB,
)


class TestScoreToSeverity:
    """Tests pour _score_to_severity : conversion score → sévérité."""

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "score,expected",
        [
            (9.8, "Critique"),
            (9.0, "Critique"),
            (7.5, "Élevée"),
            (7.0, "Élevée"),
            (5.5, "Moyenne"),
            (4.0, "Moyenne"),
            (3.9, "Faible"),
            (0.0, "Faible"),
        ],
    )
    def test_score_to_severity(self, score, expected):
        """Vérifie la conversion score numérique → label de sévérité."""
        assert _score_to_severity(score) == expected


class TestParseVersion:
    """Tests pour _parse_version : parsing de version string → float."""

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "ver,expected",
        [
            ("8.9p1", 0.0),  # Le 'p' dans "8.9p1" empêche la conversion en float
            ("2.4.51", 2.4),
            ("1.0", 1.0),
            ("1.2.3", 1.2),
            ("invalid", 0.0),
            ("", 0.0),
        ],
    )
    def test_parse_version(self, ver, expected):
        """Vérifie le parsing de chaînes de version."""
        assert _parse_version(ver) == expected


class TestEmbeddedCveDb:
    """Tests sur la base CVE embarquée."""

    @pytest.mark.unit
    def test_embedded_db_has_expected_products(self):
        """La base embarquée doit contenir les produits attendus."""
        expected_products = {"OpenSSH", "Apache httpd", "nginx", "vsftpd", "MySQL", "PostgreSQL", "MongoDB", "ProFTPD"}
        for prod in expected_products:
            assert prod in EMBEDDED_CVE_DB, f"Produit manquant: {prod}"

    @pytest.mark.unit
    def test_openssh_has_cve_2024_6387(self):
        """OpenSSH 8.9p1 doit contenir CVE-2024-6387 (regreSSHion)."""
        cves = EMBEDDED_CVE_DB["OpenSSH"]["8.9p1"]
        cve_ids = [c["id"] for c in cves]
        assert "CVE-2024-6387" in cve_ids

    @pytest.mark.unit
    def test_apache_has_path_traversal(self):
        """Apache httpd 2.4.41 doit contenir CVE-2021-41773."""
        cves = EMBEDDED_CVE_DB["Apache httpd"]["2.4.41"]
        cve_ids = [c["id"] for c in cves]
        assert "CVE-2021-41773" in cve_ids


def _mock_nvd_unreachable(mocker):
    """Patche get_database + httpx pour éviter tout appel réseau réel."""
    mocker.patch("app.scanners.cve_engine.get_database", side_effect=RuntimeError("No DB"))
    # On fait en sorte que httpx.AsyncClient lève une exception (pas de réseau)
    async def _raise(*args, **kwargs):
        raise ConnectionError("No network (mock)")
    fake_client = mocker.AsyncMock()
    fake_client.get = _raise
    fake_client.__aenter__ = mocker.AsyncMock(return_value=fake_client)
    fake_client.__aexit__ = mocker.AsyncMock()
    mocker.patch("app.scanners.cve_engine.httpx.AsyncClient", return_value=fake_client)


class TestLookupCveNvd:
    """Tests pour lookup_cve_nvd (sans vrai réseau)."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_lookup_known_product_embedded(self, mocker):
        """Un produit connu dans la base embarquée doit retourner des CVE."""
        _mock_nvd_unreachable(mocker)
        result = await lookup_cve_nvd("OpenSSH", "8.9p1")
        assert len(result) > 0
        assert any(c["id"] == "CVE-2024-6387" for c in result)

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_lookup_unknown_product(self, mocker):
        """Un produit inconnu doit retourner une liste vide."""
        _mock_nvd_unreachable(mocker)
        result = await lookup_cve_nvd("UnknownProduct", "1.0")
        assert result == []

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_lookup_case_insensitive(self, mocker):
        """La recherche doit être insensible à la casse."""
        _mock_nvd_unreachable(mocker)
        result_lower = await lookup_cve_nvd("openssh", "8.9p1")
        result_upper = await lookup_cve_nvd("OPENSSH", "8.9p1")
        assert len(result_lower) > 0
        assert len(result_upper) > 0

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_lookup_with_mongo_cache(self, mocker):
        """Si le cache MongoDB contient les données, les retourner."""
        fake_cve = [{"id": "CVE-FAKE", "score": 5.0, "severity": "Moyenne", "description": "Fake CVE"}]
        fake_collection = mocker.AsyncMock()
        fake_collection.find_one.return_value = {"key": "Test:1.0", "cves": fake_cve}

        fake_db = mocker.AsyncMock()
        fake_db.cve_cache = fake_collection
        mocker.patch("app.scanners.cve_engine.get_database", return_value=fake_db)

        result = await lookup_cve_nvd("Test", "1.0")
        assert result == fake_cve


class TestFindCvesForServices:
    """Tests pour find_cves_for_services."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_find_cves_open_service(self, mocker):
        """Un service ouvert avec un produit connu doit retourner des CVE."""
        _mock_nvd_unreachable(mocker)
        services = [{"product": "OpenSSH", "version": "8.9p1", "port": 22, "state": "open"}]
        results = await find_cves_for_services(services)
        assert len(results) == 1
        assert results[0]["port"] == 22
        assert len(results[0]["cves"]) > 0
        assert results[0]["max_severity"] in ("Élevée", "Moyenne", "Faible", "Critique")

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_find_cves_closed_service(self, mocker):
        """Un service fermé doit retourner une liste vide de CVE (require_open=True)."""
        _mock_nvd_unreachable(mocker)
        services = [{"product": "OpenSSH", "version": "8.9p1", "port": 22, "state": "filtered"}]
        results = await find_cves_for_services(services)
        assert len(results) == 1
        assert results[0]["cves"] == []

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_find_cves_require_open_false(self, mocker):
        """Avec require_open=False, un service fermé doit aussi être scruté."""
        _mock_nvd_unreachable(mocker)
        services = [{"product": "OpenSSH", "version": "8.9p1", "port": 22, "state": "filtered"}]
        results = await find_cves_for_services(services, require_open=False)
        assert len(results) == 1
        assert len(results[0]["cves"]) > 0

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_find_cves_empty_services(self, mocker):
        """Une liste vide de services doit retourner une liste vide."""
        _mock_nvd_unreachable(mocker)
        results = await find_cves_for_services([])
        assert results == []

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_find_cves_no_product(self, mocker):
        """Un service sans produit ne doit pas être analysé."""
        _mock_nvd_unreachable(mocker)
        services = [{"product": "", "version": "", "port": 22, "state": "open"}]
        results = await find_cves_for_services(services)
        assert results == []
