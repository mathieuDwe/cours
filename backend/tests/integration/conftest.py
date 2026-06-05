"""
Fixtures pour les tests d'intégration.
Mock les scanners réels (nmap, msf, sqlmap) pour éviter des appels système.
"""

import pytest


@pytest.fixture(autouse=True)
def _mock_scanners(monkeypatch):
    """Mock tous les scanners pour les tests d'intégration API."""

    async def mock_nmap_scan(*args, **kwargs):
        return {
            "scan_id": "mock-scan-id",
            "target": kwargs.get("target", args[0] if args else "unknown"),
            "status": "completed",
            "hosts": [
                {
                    "ip": "127.0.0.1",
                    "hostname": "localhost",
                    "status": "up",
                    "os": {"name": "Linux", "accuracy": 95},
                    "ports": [
                        {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh",
                         "product": "OpenSSH", "version": "8.9p1"},
                    ],
                },
            ],
            "total_hosts": 1,
            "total_open_ports": 1,
            "duration_seconds": 0.5,
            "started_at": "2026-01-01T00:00:00",
            "completed_at": "2026-01-01T00:00:01",
        }

    async def mock_msf_scan(*args, **kwargs):
        return {
            "scan_id": "mock-msf-id",
            "target": kwargs.get("target", args[0] if args else "unknown"),
            "module_type": "exploit",
            "module": "mock/module",
            "status": "completed",
            "session_info": None,
            "modules_used": [],
            "results": [],
            "mitre_mapping": [],
            "duration_seconds": 0.5,
            "started_at": "2026-01-01T00:00:00",
            "completed_at": "2026-01-01T00:00:01",
        }

    async def mock_msf_exploit(*args, **kwargs):
        return {
            "scan_id": "mock-msf-exploit-id",
            "target": kwargs.get("target", args[0] if args else "unknown"),
            "module_type": "exploit",
            "module": "mock/exploit",
            "status": "completed",
            "session_info": {"session_id": "MOCK-1", "type": "meterpreter"},
            "modules_used": [],
            "results": [],
            "mitre_mapping": [],
            "duration_seconds": 0.5,
            "started_at": "2026-01-01T00:00:00",
            "completed_at": "2026-01-01T00:00:01",
        }

    async def mock_msf_post(*args, **kwargs):
        return {
            "scan_id": "mock-msf-post-id",
            "target": kwargs.get("target", args[0] if args else "unknown"),
            "module_type": "post",
            "module": "mock/post",
            "status": "completed",
            "session_info": None,
            "modules_used": [],
            "results": [],
            "mitre_mapping": [],
            "duration_seconds": 0.5,
            "started_at": "2026-01-01T00:00:00",
            "completed_at": "2026-01-01T00:00:01",
        }

    async def mock_bruteforce(*args, **kwargs):
        result = {
            "scan_id": "mock-bf-id",
            "host": kwargs.get("host", args[0] if args else "unknown"),
            "service": kwargs.get("service", "SSH"),
            "port": 22,
            "status": "completed",
            "started_at": "2026-01-01T00:00:00",
            "completed_at": "2026-01-01T00:00:01",
            "duration_seconds": 0.1,
            "attempts": 0,
            "total_possible": 0,
            "success": False,
            "credentials": None,
            "logs": ["Mock scan completed"],
            "error": None,
        }
        # Stocker dans ScanStore comme le fait la vraie fonction
        from app.scanners.scan_manager import ScanStore
        ScanStore.set(result["scan_id"], result)
        return result

    monkeypatch.setattr("app.routers.network_scan.run_nmap_scan", mock_nmap_scan)
    monkeypatch.setattr("app.routers.msf_scan.run_msf_scan", mock_msf_scan)
    monkeypatch.setattr("app.routers.msf_scan.run_msf_exploit", mock_msf_exploit)
    monkeypatch.setattr("app.routers.msf_scan.run_msf_post", mock_msf_post)
    monkeypatch.setattr("app.routers.bruteforce_scan.run_bruteforce", mock_bruteforce)
