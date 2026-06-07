"""In-memory scan result store."""
from typing import Any


class ScanStore:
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
