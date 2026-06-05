"""
Gestionnaire de scans réseau.
Stocke les résultats en mémoire et dans MongoDB.
"""

from typing import Any

from app.db.mongo import get_database


class ScanStore:
    """Stockage des résultats de scan réseau."""
    _scans: dict[str, dict[str, Any]] = {}

    @classmethod
    def set(cls, scan_id: str, data: dict[str, Any]) -> None:
        cls._scans[scan_id] = data

    @classmethod
    def get(cls, scan_id: str) -> dict[str, Any] | None:
        return cls._scans.get(scan_id)

    @classmethod
    def list(cls) -> list[dict[str, Any]]:
        return list(cls._scans.values())

    @classmethod
    def delete(cls, scan_id: str) -> bool:
        if scan_id in cls._scans:
            del cls._scans[scan_id]
            return True
        return False


async def save_scan_to_db(scan_data: dict[str, Any]) -> None:
    """Sauvegarde les résultats d'un scan dans MongoDB (copie pour éviter la mutation de l'ObjectId _id)."""
    try:
        db = get_database()
        await db.network_scans.insert_one(dict(scan_data))
    except Exception:
        pass  # MongoDB peut ne pas être disponible


async def get_scans_from_db() -> list[dict[str, Any]]:
    """Récupère les scans depuis MongoDB (sans _id)."""
    try:
        db = get_database()
        cursor = db.network_scans.find({}, {"_id": 0}).sort("started_at", -1).limit(50)
        return [doc async for doc in cursor]
    except Exception:
        return []
