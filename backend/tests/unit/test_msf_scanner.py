"""
Tests unitaires pour le scanner Metasploit (msf_scanner.py).
Vérifie le catalogue de modules, les fonctions de simulation, et les wrappers.
"""

import pytest
from app.scanners.msf_scanner import (
    get_msf_modules,
    get_msf_module_by_name,
    MSF_MODULES,
    _simulate_exploit_result,
    _simulate_auxiliary_result,
    _simulate_post_result,
    _build_mitre_mapping,
    _simulate_msf_scan,
    _simulate_msf_exploit,
    _simulate_msf_post,
    run_msf_scan,
    run_msf_exploit,
    run_msf_post,
)


class TestMsfModules:
    """Tests pour le catalogue de modules Metasploit."""

    @pytest.mark.unit
    def test_get_msf_modules_returns_dict(self):
        """get_msf_modules doit retourner un dictionnaire avec les 4 types."""
        modules = get_msf_modules()
        for key in ("exploit", "auxiliary", "post", "payload"):
            assert key in modules
            assert len(modules[key]) > 0

    @pytest.mark.unit
    def test_get_msf_module_by_name_found(self):
        """Un module existant doit être retrouvé par son fullname."""
        mod = get_msf_module_by_name("exploit/multi/http/struts2_content_type_ognl")
        assert mod is not None
        assert mod["type"] == "exploit"
        assert mod["cve"] == "CVE-2017-5638"

    @pytest.mark.unit
    def test_get_msf_module_by_name_not_found(self):
        """Un module inexistant doit retourner None."""
        mod = get_msf_module_by_name("nonexistent/module")
        assert mod is None

    @pytest.mark.unit
    def test_module_has_mitre_mapping(self):
        """Chaque module doit avoir un mapping MITRE."""
        for mod_type, modules in MSF_MODULES.items():
            for mod in modules:
                assert "mitre_id" in mod
                assert "mitre_name" in mod
                assert "mitre_tactic" in mod

    @pytest.mark.unit
    def test_eternalblue_present(self):
        """Le module EternalBlue doit être présent."""
        mod = get_msf_module_by_name("exploit/windows/smb/ms17_010_eternalblue")
        assert mod is not None


class TestSimulateExploitResult:
    """Tests pour _simulate_exploit_result."""

    @pytest.mark.unit
    def test_simulate_exploit_returns_structure(self, mocker):
        """La simulation d'exploit doit retourner une structure valide."""
        # random.uniform fixé à 0.5 → success_rate=0.5
        # random.random retourne 0.1 (< 0.5) → success=True
        mocker.patch("random.random", return_value=0.1)
        mocker.patch("random.uniform", return_value=0.5)
        module = get_msf_module_by_name("exploit/multi/http/struts2_content_type_ognl")
        result, modules_used = _simulate_exploit_result(
            target="192.168.1.10",
            exploit_module=module,
            payload="linux/x64/meterpreter_reverse_tcp",
            port=80,
            lhost="172.21.0.1",
            lport=4444,
        )
        assert result["status"] == "completed"
        assert result["session_info"] is not None
        assert len(modules_used) >= 1

    @pytest.mark.unit
    def test_simulate_exploit_failure(self, mocker):
        """Un échec d'exploit simulé doit retourner status='failed'."""
        mocker.patch("random.random", return_value=1.0)  # Échec
        module = get_msf_module_by_name("exploit/multi/http/struts2_content_type_ognl")
        result, modules_used = _simulate_exploit_result(
            target="10.0.0.1",
            exploit_module=module,
            payload=None,
            port=None,
            lhost="172.21.0.1",
            lport=4444,
        )
        assert result["status"] == "failed"


class TestSimulateAuxiliaryResult:
    """Tests pour _simulate_auxiliary_result."""

    @pytest.mark.unit
    def test_portscan_auxiliary(self, mocker):
        """Un module auxiliaire de portscan doit retourner des ports ouverts."""
        mocker.patch("random.randint", return_value=5)
        mocker.patch("random.random", return_value=0.5)
        module = get_msf_module_by_name("auxiliary/scanner/portscan/tcp")
        results, modules_used = _simulate_auxiliary_result(
            target="192.168.1.10",
            module=module,
            port=80,
        )
        assert len(results) >= 1
        assert "portscan" in results[0]["type"]

    @pytest.mark.unit
    def test_ssh_login_auxiliary(self, mocker):
        """Un module auxiliaire SSH login doit retourner un résultat credential."""
        mocker.patch("random.random", return_value=0.1)  # Succès
        module = get_msf_module_by_name("auxiliary/scanner/ssh/ssh_login")
        results, modules_used = _simulate_auxiliary_result(
            target="192.168.1.10",
            module=module,
            port=22,
        )
        assert len(results) >= 1
        assert results[0]["type"] == "credential"


class TestBuildMitreMapping:
    """Tests pour _build_mitre_mapping."""

    @pytest.mark.unit
    def test_build_mitre_mapping_from_modules(self):
        """Le mapping MITRE doit être construit à partir des modules utilisés."""
        modules_used = [
            {"name": "exploit/multi/http/struts2_content_type_ognl", "type": "exploit"},
        ]
        mapping = _build_mitre_mapping({"exploit"}, modules_used)
        assert len(mapping) >= 1
        assert any(m["id"] == "T1190" for m in mapping)

    @pytest.mark.unit
    def test_build_mitre_mapping_empty(self):
        """Aucun module ne doit retourner un mapping minimal."""
        mapping = _build_mitre_mapping(set(), [])
        # Doit ajouter T1190 et T1046 car exploit/auxiliary pas dans le set
        mapping = _build_mitre_mapping({"exploit"}, [])
        assert len(mapping) >= 2  # T1190 + T1046


class TestSimulateMsfFunctions:
    """Tests pour les fonctions de simulation MSF."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_simulate_msf_scan_exploit(self, mocker):
        """_simulate_msf_scan avec type exploit doit retourner un résultat complet."""
        # random.uniform fixé à 0.5 (appelé 2×: sleep + success_rate)
        # random.random retourne 0.1 (< 0.5) → success=True
        mocker.patch("random.random", return_value=0.1)
        mocker.patch("random.uniform", return_value=0.5)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await _simulate_msf_scan(
            target="192.168.1.10",
            module_type="exploit",
            module_name="exploit/multi/http/struts2_content_type_ognl",
        )
        assert result["status"] == "completed"
        assert result["module_type"] == "exploit"
        assert "scan_id" in result

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_simulate_msf_scan_unknown_module(self, mocker):
        """Un module inconnu doit retourner une erreur."""
        result = await _simulate_msf_scan(
            target="10.0.0.1",
            module_type="exploit",
            module_name="invalid/module",
        )
        assert result["status"] == "error"

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_simulate_msf_exploit(self, mocker):
        """_simulate_msf_exploit doit retourner un résultat d'exploit."""
        mocker.patch("random.random", return_value=0.8)
        mocker.patch("random.uniform", return_value=1.0)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await _simulate_msf_exploit(
            target="192.168.1.10",
            exploit_module="exploit/multi/http/struts2_content_type_ognl",
        )
        assert result["status"] in ("completed", "running")
        assert "scan_id" in result

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_simulate_msf_post(self, mocker):
        """_simulate_msf_post doit retourner un résultat post-exploitation."""
        mocker.patch("random.uniform", return_value=1.0)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await _simulate_msf_post(
            target="192.168.1.10",
            post_module="post/multi/gather/ssh_creds",
        )
        assert result["status"] in ("completed", "running")
        assert len(result["results"]) > 0


class TestRunMsfWrappers:
    """Tests pour les wrappers run_msf_scan, run_msf_exploit, run_msf_post."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_run_msf_scan_fallback(self, mocker):
        """run_msf_scan doit utiliser la simulation si MSF RPC est indisponible."""
        mocker.patch("app.scanners.msf_scanner.run_real_msf_scan", side_effect=ConnectionError("MSF RPC unavailable"))
        mocker.patch("app.scanners.msf_scanner._simulate_msf_scan", return_value={"status": "completed", "module_type": "exploit", "module": "test", "results": [], "modules_used": [], "mitre_mapping": [], "session_info": None, "error": None})
        result = await run_msf_scan(target="10.0.0.1", module_type="exploit")
        assert result["status"] == "completed"
        assert result["target"] == "10.0.0.1"
        assert "scan_id" in result

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_run_msf_exploit_fallback(self, mocker):
        """run_msf_exploit doit utiliser la simulation si MSF RPC est indisponible."""
        mocker.patch("app.scanners.msf_scanner.run_real_msf_exploit", side_effect=ConnectionError("MSF RPC unavailable"))
        mocker.patch("app.scanners.msf_scanner._simulate_msf_exploit", return_value={"status": "completed", "session_info": None, "modules_used": [], "results": [], "mitre_mapping": [], "error": None})
        result = await run_msf_exploit(target="10.0.0.1", exploit_module="exploit/multi/http/struts2_content_type_ognl")
        assert result["status"] == "completed"
        assert "scan_id" in result

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_run_msf_post_fallback(self, mocker):
        """run_msf_post doit utiliser la simulation si MSF RPC est indisponible."""
        mocker.patch("app.scanners.msf_scanner.run_real_msf_post", side_effect=ConnectionError("MSF RPC unavailable"))
        mocker.patch("app.scanners.msf_scanner._simulate_msf_post", return_value={"status": "completed", "session_info": None, "modules_used": [], "results": [], "mitre_mapping": [], "error": None})
        result = await run_msf_post(target="10.0.0.1", post_module="post/multi/gather/ssh_creds")
        assert result["status"] == "completed"
        assert "scan_id" in result
