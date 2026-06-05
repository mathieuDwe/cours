"""
Tests unitaires pour le gestionnaire de scans (scan_manager.py).
Vérifie le stockage en mémoire ScanStore et les fonctions DB.
"""

import pytest
from app.scanners.scan_manager import ScanStore, save_scan_to_db, get_scans_from_db


class TestScanStore:
    """Tests pour ScanStore : stockage en mémoire des scans."""

    def setup_method(self):
        """Nettoie le store avant chaque test."""
        ScanStore._scans.clear()

    @pytest.mark.unit
    def test_set_and_get(self):
        """set puis get doit retourner le même scan."""
        ScanStore.set("scan-1", {"target": "192.168.1.1", "status": "completed"})
        result = ScanStore.get("scan-1")
        assert result["target"] == "192.168.1.1"

    @pytest.mark.unit
    def test_get_not_found(self):
        """get avec un ID inconnu doit retourner None."""
        assert ScanStore.get("nonexistent") is None

    @pytest.mark.unit
    def test_list_multiple_scans(self):
        """list doit retourner tous les scans stockés."""
        ScanStore.set("scan-1", {"target": "10.0.0.1"})
        ScanStore.set("scan-2", {"target": "10.0.0.2"})
        scans = ScanStore.list()
        assert len(scans) == 2

    @pytest.mark.unit
    def test_list_empty(self):
        """list sur un store vide doit retourner une liste vide."""
        assert ScanStore.list() == []

    @pytest.mark.unit
    def test_delete_existing(self):
        """delete d'un scan existant doit retourner True."""
        ScanStore.set("scan-1", {"target": "test"})
        assert ScanStore.delete("scan-1") is True
        assert ScanStore.get("scan-1") is None

    @pytest.mark.unit
    def test_delete_not_found(self):
        """delete d'un scan inexistant doit retourner False."""
        assert ScanStore.delete("nonexistent") is False

    @pytest.mark.unit
    def test_overwrite_existing(self):
        """set sur un ID existant doit écraser les données."""
        ScanStore.set("scan-1", {"target": "old"})
        ScanStore.set("scan-1", {"target": "new"})
        assert ScanStore.get("scan-1")["target"] == "new"


class TestSaveScanToDb:
    """Tests pour save_scan_to_db."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_save_with_mongo_error(self, mocker):
        """Si MongoDB est indisponible, save_scan_to_db ne doit pas lever d'exception."""
        mocker.patch("app.scanners.scan_manager.get_database", side_effect=RuntimeError("No DB"))
        # Ne doit pas lever d'exception
        await save_scan_to_db({"scan_id": "test", "target": "10.0.0.1"})

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_save_success(self, mocker):
        """Si MongoDB est disponible, le scan doit être inséré."""
        fake_collection = mocker.AsyncMock()
        fake_db = mocker.AsyncMock()
        fake_db.network_scans = fake_collection
        mocker.patch("app.scanners.scan_manager.get_database", return_value=fake_db)
        await save_scan_to_db({"scan_id": "test", "target": "10.0.0.1"})
        fake_collection.insert_one.assert_called_once()


class TestGetScansFromDb:
    """Tests pour get_scans_from_db."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_get_with_mongo_error(self, mocker):
        """Si MongoDB est indisponible, retourner une liste vide."""
        mocker.patch("app.scanners.scan_manager.get_database", side_effect=RuntimeError("No DB"))
        result = await get_scans_from_db()
        assert result == []

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_get_success(self, mocker):
        """Si MongoDB est disponible, retourner les scanners."""
        from unittest.mock import MagicMock

        async def _async_cursor():
            yield {"scan_id": "s1", "target": "10.0.0.1"}
            yield {"scan_id": "s2", "target": "10.0.0.2"}

        class FakeCursor:
            def sort(self, *a, **kw):
                return self
            def limit(self, *a, **kw):
                return self
            def __aiter__(self):
                return _async_cursor()

        fc = FakeCursor()
        # Utiliser MagicMock (pas AsyncMock) pour que find() retourne
        # directement le FakeCursor (non enveloppé dans une coroutine)
        fake_collection = MagicMock()
        fake_collection.find.return_value = fc
        fake_db = MagicMock()
        fake_db.network_scans = fake_collection
        mocker.patch("app.scanners.scan_manager.get_database", return_value=fake_db)
        result = await get_scans_from_db()
        assert len(result) == 2
