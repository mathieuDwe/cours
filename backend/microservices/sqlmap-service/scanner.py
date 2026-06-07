"""
SQL Injection scanning engine — real sqlmap CLI only.
"""
import asyncio
import logging
import os
import re
import shutil
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

logger = logging.getLogger(__name__)


class SqlInjectionTechnique(str, Enum):
    BOOLEAN_BLIND = "boolean_blind"
    TIME_BLIND = "time_blind"
    ERROR_BASED = "error_based"
    UNION_QUERY = "union_query"
    STACKED_QUERIES = "stacked_queries"
    OUT_OF_BAND = "out_of_band"


class DatabaseType(str, Enum):
    MYSQL = "MySQL"
    POSTGRESQL = "PostgreSQL"
    MSSQL = "Microsoft SQL Server"
    ORACLE = "Oracle"
    SQLITE = "SQLite"
    MARIADB = "MariaDB"


TECHNIQUE_MAP_TO_SQLMAP = {
    SqlInjectionTechnique.BOOLEAN_BLIND: "B",
    SqlInjectionTechnique.TIME_BLIND: "T",
    SqlInjectionTechnique.ERROR_BASED: "E",
    SqlInjectionTechnique.UNION_QUERY: "U",
    SqlInjectionTechnique.STACKED_QUERIES: "S",
    SqlInjectionTechnique.OUT_OF_BAND: "O",
}

TECHNIQUE_MAP_FROM_SQLMAP = {
    "boolean-based blind": SqlInjectionTechnique.BOOLEAN_BLIND,
    "time-based blind": SqlInjectionTechnique.TIME_BLIND,
    "error-based": SqlInjectionTechnique.ERROR_BASED,
    "UNION query": SqlInjectionTechnique.UNION_QUERY,
    "stacked queries": SqlInjectionTechnique.STACKED_QUERIES,
    "out-of-band": SqlInjectionTechnique.OUT_OF_BAND,
}


class SqlmapProgressStore:
    _scans: dict = {}

    @classmethod
    def set(cls, scan_id: str, data: dict) -> None:
        cls._scans[scan_id] = data

    @classmethod
    def get(cls, scan_id: str) -> dict | None:
        return cls._scans.get(scan_id)


def _check_sqlmap_available() -> bool:
    return shutil.which("sqlmap") is not None


def _cleanup_old_sqlmap_dirs(max_age_seconds: int = 3600) -> None:
    base_dir = "/tmp/sqlmap"
    if not os.path.isdir(base_dir):
        return
    now = datetime.now(timezone.utc).timestamp()
    for entry_name in os.listdir(base_dir):
        entry_path = os.path.join(base_dir, entry_name)
        if os.path.isdir(entry_path):
            try:
                mtime = os.path.getmtime(entry_path)
                if now - mtime > max_age_seconds:
                    shutil.rmtree(entry_path, ignore_errors=True)
            except (OSError, PermissionError):
                pass


def _resolve_technique_enum(technique):
    if technique is None:
        return None
    if isinstance(technique, SqlInjectionTechnique):
        return technique
    try:
        return SqlInjectionTechnique(technique.lower())
    except (ValueError, AttributeError):
        return None


def _extract_db_type(output: str) -> str:
    match = re.search(r"back-end DBMS:\s*(.+?)(?:\s+\d|[\r\n])", output, re.IGNORECASE)
    if match:
        db_raw = match.group(1).strip().rstrip(".")
        for db_enum in DatabaseType:
            if db_enum.value.lower() in db_raw.lower():
                return db_enum.value
        return db_raw.split()[0].capitalize() if db_raw else "Unknown"
    match = re.search(r"the back-end DBMS is\s+(\w+)", output, re.IGNORECASE)
    if match:
        db_raw = match.group(1).strip().capitalize()
        for db_enum in DatabaseType:
            if db_enum.value.lower() == db_raw.lower():
                return db_enum.value
        return db_raw
    return "Unknown"


def _extract_db_version(output: str) -> str:
    match = re.search(r"back-end DBMS:\s*(?:\w+\s+)?(\d+[\d.]*(?:\s*\([^)]+\))?)", output, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    match = re.search(r"banner:\s*'([^']+)'", output, re.IGNORECASE)
    if match:
        banner = match.group(1)
        ver_match = re.search(r"\d+\.\d+(?:\.\d+)?", banner)
        return ver_match.group(0) if ver_match else banner[:50]
    return "Unknown"


def _extract_payload(output: str, param_name: str) -> str:
    idx = output.find(f"'{param_name}'")
    if idx >= 0:
        snippet = output[idx: idx + 500]
        match = re.search(r"Payload:\s*(.+)", snippet)
        if match:
            return match.group(1).strip()[:200]
    match = re.search(r"Payload:\s*(\S[^\n]*?)(?:\n|$)", output)
    if match:
        return match.group(1).strip()[:200]
    return f"{param_name}=1'"


def _extract_technique_from_line(line: str):
    for key, technique in TECHNIQUE_MAP_FROM_SQLMAP.items():
        if key.lower() in line.lower():
            return technique
    return None


def _parse_sqlmap_output(output: str) -> list[dict]:
    vulns = []
    seen_params = set()
    param_patterns = [
        r"(GET|POST|Cookie|User-Agent|Referer|Host)\s+parameter\s+'([^']+)'\s+(?:is|appears to be)\s+(.+?)(?:injectable|vulnerable)",
        r"parameter\s+'([^']+)'\s+(?:is|appears to be)\s+(.+?)(?:injectable|vulnerable)",
    ]
    for pattern in param_patterns:
        for match in re.finditer(pattern, output, re.IGNORECASE):
            groups = match.groups()
            if len(groups) >= 3:
                method = groups[0] if groups[0] in ("GET", "POST", "Cookie") else "GET"
                param_name = groups[1]
                technique_desc = groups[2].strip()
            elif len(groups) == 2:
                param_name = groups[0]
                technique_desc = groups[1].strip()
                method = "GET"
            else:
                continue
            if param_name in seen_params:
                continue
            seen_params.add(param_name)
            technique = _extract_technique_from_line(technique_desc) or SqlInjectionTechnique.ERROR_BASED
            confidence = 0.85 if "appears" in match.group(0).lower() else 0.92
            vulns.append({
                "id": str(uuid4()), "parameter": param_name, "method": method,
                "technique": technique.value,
                "payload": _extract_payload(output, param_name),
                "db_type": _extract_db_type(output),
                "db_version": _extract_db_version(output),
                "confidence": confidence,
                "description": f"{technique_desc.strip()} SQL injection détectée sur '{param_name}' ({method}).",
            })
    if not vulns:
        for match in re.finditer(r"\[INFO\]\s*(GET|POST)?\s*parameter\s+'([^']+)'\s+is\s+vulnerable", output, re.IGNORECASE):
            method = (match.group(1) or "GET").strip()
            param_name = match.group(2)
            if param_name in seen_params:
                continue
            seen_params.add(param_name)
            vulns.append({
                "id": str(uuid4()), "parameter": param_name, "method": method,
                "technique": SqlInjectionTechnique.ERROR_BASED.value,
                "payload": _extract_payload(output, param_name),
                "db_type": _extract_db_type(output),
                "db_version": _extract_db_version(output),
                "confidence": 0.9,
                "description": f"SQL injection détectée sur '{param_name}' ({method}).",
            })
    return vulns


def _parse_db_info(output: str, url: str) -> dict:
    host = url.split("//")[-1].split("/")[0] if "//" in url else url
    current_user = "unknown"
    m = re.search(r"current user:\s*'([^']+)'", output, re.IGNORECASE)
    if m:
        current_user = m.group(1).strip()
    current_db = "unknown"
    m = re.search(r"current database:\s*'([^']+)'", output, re.IGNORECASE)
    if m:
        current_db = m.group(1).strip()
    os_info = "unknown"
    m = re.search(r"back-end DBMS operating system:\s*(.+)", output, re.IGNORECASE)
    if m:
        os_info = m.group(1).strip()
    return {"host": host, "db_type": _extract_db_type(output),
            "db_version": _extract_db_version(output),
            "current_user": current_user, "current_database": current_db,
            "operating_system": os_info, "databases": []}


async def run_sqlmap_scan(url: str, technique=None, risk=1, level=1,
                            data=None, cookie=None, db_type=None) -> dict:
    """Run sqlmap scan — real CLI only, fails if unavailable."""
    if not _check_sqlmap_available():
        raise RuntimeError("sqlmap CLI not available in this container")

    scan_id = str(uuid4())
    start_time = datetime.now(timezone.utc)
    _cleanup_old_sqlmap_dirs()
    output_dir = f"/tmp/sqlmap/{scan_id}"
    os.makedirs(output_dir, exist_ok=True)

    cmd = ["sqlmap", "-u", url, "--batch", "--flush-session",
           f"--output-dir={output_dir}", "--random-agent", "--time-sec=2",
           "--retries=1", "--threads=1", "--timeout=10"]

    technique_enum = _resolve_technique_enum(technique)
    if technique_enum:
        sqlmap_tech = TECHNIQUE_MAP_TO_SQLMAP.get(technique_enum)
        if sqlmap_tech:
            cmd.extend(["--technique", sqlmap_tech])
    if risk > 1:
        cmd.extend(["--risk", str(risk)])
    if level > 1:
        cmd.extend(["--level", str(level)])
    if data:
        cmd.extend(["--data", data])
    if cookie:
        cmd.extend(["--cookie", cookie])
    if db_type:
        cmd.extend(["--dbms", db_type])

    logger.info("Lancement sqlmap: %s", " ".join(cmd))
    progress_logs = []
    stdout_lines = []
    timed_out = False

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        while True:
            try:
                line_bytes = await asyncio.wait_for(proc.stdout.readline(), timeout=300)
            except asyncio.TimeoutError:
                timed_out = True
                logger.warning("sqlmap timed out (scan_id=%s)", scan_id)
                proc.kill()
                break
            if not line_bytes:
                break
            line = line_bytes.decode("utf-8", errors="replace").rstrip()
            stdout_lines.append(line)
            log_match = re.match(r"^\[\d{2}:\d{2}:\d{2}\]\s+\[(\w+)\]\s+(.+)", line)
            if log_match:
                progress_logs.append({
                    "step": log_match.group(2),
                    "progress": min(len(progress_logs) * 4, 99),
                    "sqlmap_level": log_match.group(1).upper(),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
        if not timed_out:
            await proc.wait()
    except FileNotFoundError:
        raise RuntimeError("sqlmap executable not found")
    except Exception as e:
        raise RuntimeError(f"sqlmap error: {e}")

    try:
        completed_at = datetime.now(timezone.utc)
        duration = (completed_at - start_time).total_seconds()
        full_output = "\n".join(stdout_lines)
        vulnerabilities = _parse_sqlmap_output(full_output)
        db_info = _parse_db_info(full_output, url)

        # Store scan params for later dump/query/export/modify use
        scan_result = {
            "scan_id": scan_id, "url": url,
            "technique": technique_enum.value if technique_enum else "all",
            "risk": risk, "level": level, "data": data, "cookie": cookie,
            "output_dir": output_dir,
            "started_at": start_time.isoformat(),
            "completed_at": completed_at.isoformat(),
            "status": "completed", "total_requests": len(stdout_lines),
            "duration_seconds": round(duration, 2),
            "is_vulnerable": len(vulnerabilities) > 0,
            "vulnerabilities": vulnerabilities, "db_info": db_info,
            "progress_logs": progress_logs,
            "mitre_mapping": [
                {"tactic": "Initial Access", "technique": "T1190 - Exploit Public-Facing Application"},
                {"tactic": "Execution", "technique": "T1193 - Exploitation for Client Execution"},
                {"tactic": "Credential Access", "technique": "T1056.001 - Input Capture"},
                {"tactic": "Exfiltration", "technique": "T1048 - Exfiltration Over Alternative Protocol"},
            ],
        }
        SqlmapProgressStore.set(scan_id, scan_result)
        return scan_result
    finally:
        if os.path.isdir(output_dir):
            shutil.rmtree(output_dir, ignore_errors=True)


def _build_cmd_from_scan(scan: dict, extra_flags: list[str] | None = None) -> list[str]:
    """Reconstruct sqlmap CLI from stored scan parameters."""
    cmd = ["sqlmap", "-u", scan["url"], "--batch", "--flush-session",
           "--random-agent", "--time-sec=2", "--retries=1", "--threads=1", "--timeout=10"]
    tech = scan.get("technique")
    if tech and tech != "all":
        for enum_val, short in TECHNIQUE_MAP_TO_SQLMAP.items():
            if enum_val.value == tech:
                cmd.extend(["--technique", short])
                break
    risk = scan.get("risk", 1)
    if risk > 1:
        cmd.extend(["--risk", str(risk)])
    level = scan.get("level", 1)
    if level > 1:
        cmd.extend(["--level", str(level)])
    if scan.get("data"):
        cmd.extend(["--data", scan["data"]])
    if scan.get("cookie"):
        cmd.extend(["--cookie", scan["cookie"]])
    if extra_flags:
        cmd.extend(extra_flags)
    return cmd


async def run_sqlmap_tables_dump(scan_id: str, db_name: str, table_name: str) -> dict:
    """Real table data dump via sqlmap --dump."""
    scan = SqlmapProgressStore.get(scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")
    if not _check_sqlmap_available():
        raise RuntimeError("sqlmap CLI not available")
    if not scan.get("url"):
        raise ValueError("Target URL not available from scan data")

    stdout_lines = []
    cmd = _build_cmd_from_scan(scan, ["-D", db_name, "-T", table_name, "--dump"])
    logger.info("sqlmap dump: %s", " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        while True:
            line_bytes = await asyncio.wait_for(proc.stdout.readline(), timeout=300)
            if not line_bytes:
                break
            line = line_bytes.decode("utf-8", errors="replace").rstrip()
            stdout_lines.append(line)
        await proc.wait()
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError("sqlmap dump timed out")
    except FileNotFoundError:
        raise RuntimeError("sqlmap executable not found")

    output = "\n".join(stdout_lines)

    # Parse dumped rows from output
    columns: list[str] = []
    rows: list[list[str]] = []
    in_table = False
    sep_pattern = re.compile(r"^\+[-+]+\+$")
    header_pattern = re.compile(r"^\|\s+(.+)\s+\|$")
    for line in stdout_lines:
        if "Database:" in line and db_name in line:
            in_table = True
        if in_table and sep_pattern.match(line):
            continue
        if in_table and header_pattern.match(line):
            parts = [p.strip() for p in header_pattern.match(line).group(1).split("|")]
            if not columns:
                columns = parts
            else:
                rows.append(parts)

    return {
        "scan_id": scan_id,
        "database": db_name,
        "table": table_name,
        "columns": columns,
        "rows_count": len(rows),
        "rows": rows,
        "status": "completed",
    }


async def run_sqlmap_query(scan_id: str, database: str, query: str) -> dict:
    """Execute a SQL query via sqlmap --sql-query (real)."""
    scan = SqlmapProgressStore.get(scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")
    if not _check_sqlmap_available():
        raise RuntimeError("sqlmap CLI not available")

    query_upper = query.strip().upper()
    query_type = query_upper.split()[0] if query_upper else ""
    valid_types = {"SELECT", "INSERT", "UPDATE", "DELETE"}
    if query_type not in valid_types:
        return {"error": f"Type non supporté: '{query_type}'", "query": query, "database": database}

    stdout_lines = []
    cmd = _build_cmd_from_scan(scan, [f"--sql-query={query}"])
    logger.info("sqlmap query: %s", " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        while True:
            line_bytes = await asyncio.wait_for(proc.stdout.readline(), timeout=300)
            if not line_bytes:
                break
            line = line_bytes.decode("utf-8", errors="replace").rstrip()
            stdout_lines.append(line)
        await proc.wait()
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError("sqlmap query timed out")
    except FileNotFoundError:
        raise RuntimeError("sqlmap executable not found")

    output = "\n".join(stdout_lines)

    if query_type == "SELECT":
        columns: list[str] = []
        rows: list[list[str]] = []
        for line in stdout_lines:
            sep_match = re.match(r"^\+[-+]+\+$", line)
            if sep_match:
                continue
            header_match = re.match(r"^\|\s+(.+)\s+\|$", line)
            if header_match:
                parts = [p.strip() for p in header_match.group(1).split("|")]
                if not columns:
                    columns = parts
                else:
                    rows.append(parts)
        return {
            "scan_id": scan_id,
            "database": database,
            "query": query,
            "query_type": "SELECT",
            "columns": columns,
            "rows": rows,
            "rows_count": len(rows),
            "status": "completed",
        }
    else:
        affected_match = re.search(r"rows affected:\s*(\d+)", output, re.IGNORECASE)
        rows_affected = int(affected_match.group(1)) if affected_match else 1
        return {
            "scan_id": scan_id,
            "database": database,
            "query": query,
            "query_type": query_type,
            "rows_affected": rows_affected,
            "status": "completed",
        }


async def run_sqlmap_export(scan_id: str, database: str, table: str,
                             export_format: str, where: str | None = None):
    """Export table data via sqlmap dump, then format output."""
    from fastapi.responses import PlainTextResponse

    dump_result = await run_sqlmap_tables_dump(scan_id, database, table)
    columns = dump_result.get("columns", [])
    rows = dump_result.get("rows", [])

    if where:
        where_lower = where.lower()
        rows = [r for r in rows if any(where_lower in str(cell).lower() for cell in r)]

    if export_format == "json":
        return {
            "scan_id": scan_id,
            "database": database,
            "table": table,
            "format": "json",
            "columns": columns,
            "rows": [dict(zip(columns, row)) for row in rows],
            "rows_count": len(rows),
            "status": "completed",
        }
    elif export_format == "csv":
        import io
        import csv as csv_module
        output = io.StringIO()
        writer = csv_module.writer(output)
        writer.writerow(columns)
        writer.writerows(rows)
        return PlainTextResponse(
            output.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{table}.csv"'},
        )
    elif export_format == "sql":
        sql_lines = [
            f"-- Export: {database}.{table}",
            f"-- {len(rows)} enregistrement(s)",
            f"TRUNCATE TABLE {table};",
            "",
        ]
        for row in rows:
            values = ", ".join(
                f"'{v.replace(chr(39), chr(39)+chr(39))}'" if not v.isdigit() else v
                for v in row
            )
            sql_lines.append(f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({values});")
        return PlainTextResponse(
            "\n".join(sql_lines),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{table}.sql"'},
        )
    else:
        lines = []
        sep = f"+{'-' * 78}+"
        lines.append(sep)
        lines.append(f"|  EXPORT TABLE : {database}.{table}")
        lines.append(sep)
        if columns:
            header = " | ".join(f"{c:<20}" for c in columns)
            lines.append(f"|  {header}")
            lines.append(f"|  {'-' * len(header)}")
        for row in rows:
            formatted = " | ".join(f"{str(v):<20}" for v in row)
            lines.append(f"|  {formatted}")
        lines.append(sep)
        lines.append(f"|  {len(rows)} enregistrement(s)")
        lines.append(sep)
        return PlainTextResponse("\n".join(lines), media_type="text/plain; charset=utf-8")


async def run_sqlmap_modify(scan_id: str, database: str, table: str,
                             action: str, data: dict, where: str | None = None) -> dict:
    """Execute data modification (INSERT/UPDATE/DELETE) via sqlmap --sql-query."""
    scan = SqlmapProgressStore.get(scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")
    if not _check_sqlmap_available():
        raise RuntimeError("sqlmap CLI not available")

    if action == "insert":
        if not data:
            return {"error": "No data provided", "action": action, "table": table}
        cols = ", ".join(data.keys())
        vals = ", ".join(f"'{v}'" for v in data.values())
        query = f"INSERT INTO {table} ({cols}) VALUES ({vals})"
    elif action == "update":
        if not data:
            return {"error": "No data provided", "action": action, "table": table}
        sets = ", ".join(f"{k}='{v}'" for k, v in data.items())
        query = f"UPDATE {table} SET {sets}"
        if where:
            query += f" WHERE {where}"
    elif action == "delete":
        query = f"DELETE FROM {table}"
        if where:
            query += f" WHERE {where}"
    else:
        return {"error": f"Action non supportée: '{action}'", "action": action, "table": table}

    result = await run_sqlmap_query(scan_id, database, query)
    result["action"] = action
    if action == "insert":
        result["data_inserted"] = data
    elif action == "update":
        result["data_updated"] = data
    if where:
        result["where"] = where
    return result
