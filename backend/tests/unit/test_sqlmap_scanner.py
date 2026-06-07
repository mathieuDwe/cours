"""
Tests unitaires pour le scanner SQLMap (sqlmap_scanner.py).
Vérifie le parsing de sortie, les fonctions d'extraction, et la simulation.
"""

import pytest
from app.scanners.sqlmap_scanner import (
    _check_sqlmap_available,
    _resolve_technique_enum,
    _extract_db_type,
    _extract_db_version,
    _extract_payload,
    _extract_technique_from_line,
    _parse_sqlmap_output,
    _parse_db_info,
    _simulate_sqlmap_scan,
    run_sqlmap_scan,
    run_sqlmap_tables_dump,
    run_sqlmap_query,
    run_sqlmap_export,
    run_sqlmap_modify,
    SqlInjectionTechnique,
    DatabaseType,
    SqlmapProgressStore,
)


SAMPLE_SQLMAP_OUTPUT = """
[12:00:01] [INFO] testing connection to the target URL
[12:00:02] [INFO] checking if the target is protected by WAF/IDS
[12:00:03] [INFO] testing for MySQL error-based injection (GROUP BY clause)
[12:00:03] [PAYLOAD] 1 AND 1=2 UNION SELECT 1,2,3,4,5--
[12:00:04] [INFO] GET parameter 'id' appears to be MySQL error-based injectable
[12:00:04] [INFO] test for MySQL boolean-based blind
[12:00:05] [INFO] GET parameter 'id' is vulnerable!
[12:00:05] [INFO] back-end DBMS: MySQL 8.0.35
[12:00:05] [INFO] current database: 'app_database'
[12:00:05] [INFO] current user: 'db_admin@localhost'
"""


class TestCheckSqlmapAvailable:
    """Tests pour _check_sqlmap_available."""

    @pytest.mark.unit
    def test_sqlmap_not_available(self, mocker):
        """Si sqlmap n'est pas dans le PATH, retourner False."""
        mocker.patch("shutil.which", return_value=None)
        assert _check_sqlmap_available() is False

    @pytest.mark.unit
    def test_sqlmap_available(self, mocker):
        """Si sqlmap est dans le PATH, retourner True."""
        mocker.patch("shutil.which", return_value="/usr/bin/sqlmap")
        assert _check_sqlmap_available() is True


class TestResolveTechniqueEnum:
    """Tests pour _resolve_technique_enum."""

    @pytest.mark.unit
    def test_resolve_none(self):
        """None doit retourner None."""
        assert _resolve_technique_enum(None) is None

    @pytest.mark.unit
    def test_resolve_string_valid(self):
        """Une chaîne valide doit retourner l'enum correspondant."""
        result = _resolve_technique_enum("error_based")
        assert result == SqlInjectionTechnique.ERROR_BASED

    @pytest.mark.unit
    def test_resolve_string_invalid(self):
        """Une chaîne invalide doit retourner None."""
        assert _resolve_technique_enum("invalid") is None

    @pytest.mark.unit
    def test_resolve_enum_direct(self):
        """Un enum passé directement doit être retourné."""
        assert _resolve_technique_enum(SqlInjectionTechnique.TIME_BLIND) == SqlInjectionTechnique.TIME_BLIND


class TestExtractDbType:
    """Tests pour _extract_db_type."""

    @pytest.mark.unit
    def test_extract_mysql(self):
        """Doit extraire MySQL depuis la sortie sqlmap."""
        output = "back-end DBMS: MySQL 8.0.35"
        assert _extract_db_type(output) == "MySQL"

    @pytest.mark.unit
    def test_extract_postgresql(self):
        """Doit extraire PostgreSQL."""
        output = "the back-end DBMS is PostgreSQL"
        assert _extract_db_type(output) == "PostgreSQL"

    @pytest.mark.unit
    def test_extract_unknown(self):
        """Si aucun type n'est trouvé, retourner 'Unknown'."""
        assert _extract_db_type("no db info here") == "Unknown"

    @pytest.mark.unit
    def test_extract_empty(self):
        """Chaîne vide doit retourner 'Unknown'."""
        assert _extract_db_type("") == "Unknown"


class TestExtractDbVersion:
    """Tests pour _extract_db_version."""

    @pytest.mark.unit
    def test_extract_version_standard(self):
        """Doit extraire la version depuis 'back-end DBMS: MySQL 8.0.35'."""
        output = "back-end DBMS: MySQL 8.0.35"
        assert _extract_db_version(output) == "8.0.35"

    @pytest.mark.unit
    def test_extract_version_banner(self):
        """Doit extraire la version depuis un banner."""
        output = "banner: '8.0.35-0ubuntu0.22.04.1'"
        assert _extract_db_version(output) == "8.0.35"

    @pytest.mark.unit
    def test_extract_version_unknown(self):
        """Si aucune version n'est trouvée, retourner 'Unknown'."""
        assert _extract_db_version("") == "Unknown"


class TestExtractPayload:
    """Tests pour _extract_payload."""

    @pytest.mark.unit
    def test_extract_payload_found(self):
        """Doit extraire un payload depuis la sortie."""
        output = """GET parameter 'id' is vulnerable. Payload: 1 AND 1=2 UNION SELECT 1,2,3--"""
        payload = _extract_payload(output, "id")
        assert "UNION SELECT" in payload

    @pytest.mark.unit
    def test_extract_payload_fallback(self):
        """Si aucun payload n'est trouvé, retourner un fallback."""
        payload = _extract_payload("no payload here", "id")
        assert "=1'" in payload


class TestExtractTechniqueFromLine:
    """Tests pour _extract_technique_from_line."""

    @pytest.mark.unit
    def test_extract_boolean_blind(self):
        """Doit identifier boolean-based blind."""
        result = _extract_technique_from_line("boolean-based blind injection")
        assert result == SqlInjectionTechnique.BOOLEAN_BLIND

    @pytest.mark.unit
    def test_extract_time_blind(self):
        """Doit identifier time-based blind."""
        result = _extract_technique_from_line("time-based blind injection")
        assert result == SqlInjectionTechnique.TIME_BLIND

    @pytest.mark.unit
    def test_extract_unknown(self):
        """Une ligne sans technique reconnue doit retourner None."""
        assert _extract_technique_from_line("random info line") is None


class TestParseSqlmapOutput:
    """Tests pour _parse_sqlmap_output."""

    @pytest.mark.unit
    def test_parse_with_vulnerabilities(self):
        """Un output avec des vulnérabilités doit les parser."""
        vulns = _parse_sqlmap_output(SAMPLE_SQLMAP_OUTPUT)
        assert len(vulns) >= 1
        if vulns:
            vuln = vulns[0]
            assert "parameter" in vuln
            assert "technique" in vuln
            assert "payload" in vuln
            assert "confidence" in vuln

    @pytest.mark.unit
    def test_parse_empty_output(self):
        """Un output vide doit retourner une liste vide."""
        assert _parse_sqlmap_output("") == []

    @pytest.mark.unit
    def test_parse_no_vulnerabilities(self):
        """Un output sans vulnérabilité doit retourner une liste vide."""
        vulns = _parse_sqlmap_output("[INFO] Testing connection...\n[INFO] All tests completed.")
        assert vulns == []


class TestParseDbInfo:
    """Tests pour _parse_db_info."""

    @pytest.mark.unit
    def test_parse_db_info_full(self):
        """Un output complet doit retourner les infos DB."""
        output = SAMPLE_SQLMAP_OUTPUT
        info = _parse_db_info(output, "http://test.com/page.php?id=1")
        assert info["host"] == "test.com"
        assert info["db_type"] == "MySQL"
        assert info["current_database"] == "app_database"
        assert info["current_user"] == "db_admin@localhost"

    @pytest.mark.unit
    def test_parse_db_info_empty(self):
        """Un output vide doit retourner des valeurs par défaut."""
        info = _parse_db_info("", "http://test.com")
        assert info["db_type"] == "Unknown"


class TestSimulateSqlmapScan:
    """Tests pour _simulate_sqlmap_scan."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_simulate_scan_returns_structure(self, mocker):
        """La simulation doit retourner une structure complète."""
        mocker.patch("random.randint", return_value=2)
        mocker.patch("random.sample", return_value=[
            {"parameter": "id", "method": "GET", "technique": SqlInjectionTechnique.ERROR_BASED,
             "payload": "test", "db_type": DatabaseType.MYSQL, "db_version": "8.0.35",
             "confidence": 0.95, "description": "Test"},
        ])
        mocker.patch("asyncio.sleep", return_value=None)
        result = await _simulate_sqlmap_scan(url="http://test.com/page.php?id=1")
        assert result["status"] == "completed"
        assert "scan_id" in result
        assert "vulnerabilities" in result
        assert "mitre_mapping" in result
        assert result["is_vulnerable"] is True

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_simulate_scan_mitre_mapping(self, mocker):
        """La simulation doit inclure un mapping MITRE."""
        mocker.patch("random.randint", return_value=0)
        mocker.patch("random.sample", return_value=[])
        mocker.patch("asyncio.sleep", return_value=None)
        result = await _simulate_sqlmap_scan(url="http://test.com")
        assert len(result["mitre_mapping"]) > 0


class TestRunSqlmapScan:
    """Tests pour run_sqlmap_scan."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_run_sqlmap_simulation_fallback(self, mocker):
        """Si sqlmap n'est pas installé, la simulation doit être utilisée."""
        mocker.patch("app.scanners.sqlmap_scanner._check_sqlmap_available", return_value=False)
        mocker.patch("app.scanners.sqlmap_scanner._simulate_sqlmap_scan", return_value={
            "scan_id": "test-id", "url": "http://test.com", "status": "completed",
            "is_vulnerable": True, "vulnerabilities": [], "db_info": {}, "progress_logs": [],
            "mitre_mapping": [], "total_requests": 0, "duration_seconds": 0.0,
            "started_at": "", "completed_at": "",
        })
        result = await run_sqlmap_scan(url="http://test.com")
        assert result["status"] == "completed"
        assert result["scan_id"] == "test-id"


def _setup_scan_in_store(scan_id: str = "test-id") -> None:
    """Register a minimal scan in SqlmapProgressStore for tests."""
    SqlmapProgressStore._scans.clear()
    SqlmapProgressStore.set(scan_id, {
        "url": "http://test.com/page.php?id=1",
        "technique": "all",
        "risk": 1,
        "level": 1,
        "data": None,
        "cookie": None,
    })


class TestRunSqlmapTablesDump:
    """Tests pour run_sqlmap_tables_dump."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_dump_known_table(self, mocker):
        """L'extraction d'une table connue doit retourner des données (fallback simulation)."""
        _setup_scan_in_store()
        mocker.patch("app.scanners.sqlmap_scanner._check_sqlmap_available", return_value=False)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await run_sqlmap_tables_dump(
            scan_id="test-id",
            db_name="app_database",
            table_name="users",
        )
        assert result["status"] == "completed"
        assert "columns" in result
        assert "rows" in result
        assert result["rows_count"] > 0

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_dump_unknown_table(self, mocker):
        """L'extraction d'une table inconnue doit retourner une ligne par défaut."""
        _setup_scan_in_store()
        mocker.patch("app.scanners.sqlmap_scanner._check_sqlmap_available", return_value=False)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await run_sqlmap_tables_dump(
            scan_id="test-id",
            db_name="test_db",
            table_name="nonexistent",
        )
        assert result["status"] == "completed"
        assert result["rows_count"] >= 1

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_dump_no_scan(self):
        """Sans scan enregistré, doit lever ValueError."""
        SqlmapProgressStore._scans.clear()
        with pytest.raises(ValueError, match="not found"):
            await run_sqlmap_tables_dump(
                scan_id="nonexistent",
                db_name="test",
                table_name="users",
            )


class TestRunSqlmapQuery:
    """Tests pour run_sqlmap_query."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_select_query(self, mocker):
        """Une requête SELECT doit retourner des résultats (fallback simulation)."""
        _setup_scan_in_store()
        mocker.patch("app.scanners.sqlmap_scanner._check_sqlmap_available", return_value=False)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await run_sqlmap_query(
            scan_id="test-id",
            database="app_database",
            query="SELECT * FROM users",
        )
        assert result["status"] == "completed"
        assert result["query_type"] == "SELECT"
        assert "columns" in result

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_insert_query(self, mocker):
        """Une requête INSERT doit retourner rows_affected."""
        _setup_scan_in_store()
        mocker.patch("app.scanners.sqlmap_scanner._check_sqlmap_available", return_value=False)
        mocker.patch("random.randint", return_value=1)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await run_sqlmap_query(
            scan_id="test-id",
            database="app_database",
            query="INSERT INTO users VALUES (1)",
        )
        assert result["query_type"] == "INSERT"
        assert result["rows_affected"] >= 1

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_invalid_query_type(self, mocker):
        """Un type de requête invalide doit retourner une erreur."""
        _setup_scan_in_store()
        result = await run_sqlmap_query(
            scan_id="test-id",
            database="app_database",
            query="DROP TABLE users",
        )
        assert "error" in result


class TestRunSqlmapExport:
    """Tests pour run_sqlmap_export."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_export_json(self, mocker):
        """L'export au format JSON doit retourner un dictionnaire."""
        _setup_scan_in_store()
        mocker.patch("app.scanners.sqlmap_scanner._check_sqlmap_available", return_value=False)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await run_sqlmap_export(
            scan_id="test-id",
            database="app_database",
            table="users",
            export_format="json",
        )
        assert result["format"] == "json"
        assert "rows" in result


class TestRunSqlmapModify:
    """Tests pour run_sqlmap_modify."""

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_insert_action(self, mocker):
        """L'action insert doit retourner data_inserted et rows_affected."""
        _setup_scan_in_store()
        mocker.patch("app.scanners.sqlmap_scanner._check_sqlmap_available", return_value=False)
        mocker.patch("random.randint", return_value=101)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await run_sqlmap_modify(
            scan_id="test-id",
            database="app_database",
            table="users",
            action="insert",
            data={"username": "test"},
        )
        assert result["action"] == "insert"
        assert result["data_inserted"] == {"username": "test"}
        assert "rows_affected" in result

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_update_action(self, mocker):
        """L'action update doit retourner rows_affected."""
        _setup_scan_in_store()
        mocker.patch("app.scanners.sqlmap_scanner._check_sqlmap_available", return_value=False)
        mocker.patch("random.randint", return_value=2)
        mocker.patch("asyncio.sleep", return_value=None)
        result = await run_sqlmap_modify(
            scan_id="test-id",
            database="app_database",
            table="users",
            action="update",
            data={"role": "admin"},
            where="id=1",
        )
        assert result["action"] == "update"
        assert result["rows_affected"] >= 1

    @pytest.mark.unit
    @pytest.mark.asyncio
    async def test_invalid_action(self, mocker):
        """Une action invalide doit retourner une erreur."""
        _setup_scan_in_store()
        result = await run_sqlmap_modify(
            scan_id="test-id",
            database="app_database",
            table="users",
            action="drop",
            data={},
        )
        assert "error" in result


class TestSqlmapProgressStore:
    """Tests pour SqlmapProgressStore."""

    @pytest.mark.unit
    def test_set_and_get(self):
        """set puis get doit retourner les mêmes données."""
        SqlmapProgressStore._scans.clear()
        SqlmapProgressStore.set("test-id", {"status": "completed"})
        result = SqlmapProgressStore.get("test-id")
        assert result["status"] == "completed"

    @pytest.mark.unit
    def test_get_not_found(self):
        """get avec un ID inconnu doit retourner None."""
        SqlmapProgressStore._scans.clear()
        assert SqlmapProgressStore.get("nonexistent") is None
