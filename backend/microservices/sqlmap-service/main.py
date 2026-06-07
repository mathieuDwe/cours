"""
sqlmap-service microservice
SQL Injection scanning via sqlmap CLI with simulation fallback.
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, status
from fastapi.responses import PlainTextResponse

from scanner import (
    run_sqlmap_scan,
    run_sqlmap_tables_dump,
    run_sqlmap_query,
    run_sqlmap_export,
    run_sqlmap_modify,
    SqlmapProgressStore,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield


app = FastAPI(
    title="SQLMap Service Microservice",
    description="SQL Injection scanning via sqlmap CLI with real + simulation modes",
    version="0.2.0",
    lifespan=lifespan,
)


@app.post("/api/sqlmap/scan", status_code=status.HTTP_201_CREATED)
async def sqlmap_scan(
    url: str = Query(min_length=5, max_length=2048),
    technique: str | None = Query(default=None, description="Injection technique"),
    risk: int = Query(default=1, ge=1, le=3),
    level: int = Query(default=1, ge=1, le=5),
    data: str | None = Query(default=None, description="POST data"),
    cookie: str | None = Query(default=None, description="HTTP Cookie"),
    db_type: str | None = Query(default=None, description="Database type filter"),
) -> dict:
    result = await run_sqlmap_scan(
        url=url, technique=technique, risk=risk, level=level,
        data=data, cookie=cookie, db_type=db_type,
    )
    SqlmapProgressStore.set(result["scan_id"], result)
    return result


@app.get("/api/sqlmap/scan/{scan_id}")
async def get_sqlmap_scan(scan_id: str) -> dict:
    result = SqlmapProgressStore.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@app.post("/api/sqlmap/dump")
async def sqlmap_dump(payload: dict) -> dict:
    """
    Dump table contents via sqlmap (--dump).
    Payload: { "scan_id": "...", "database": "...", "table": "...", "format": "text|null" }
    """
    scan_id = payload.get("scan_id")
    database = payload.get("database")
    table = payload.get("table")
    fmt = payload.get("format")

    result = await run_sqlmap_tables_dump(scan_id=scan_id, db_name=database, table_name=table)

    if fmt == "text":
        lines = []
        sep = f"+{'-' * 78}+"
        lines.append(sep)
        lines.append(f"|  EXTRACTION TABLE : {database}.{table}")
        lines.append(sep)
        cols = result.get("columns", [])
        rows = result.get("rows", [])
        if cols:
            header = " | ".join(f"{c:<20}" for c in cols)
            lines.append(f"|  {header}")
            lines.append(f"|  {'-' * len(header)}")
        for row in rows:
            formatted = " | ".join(f"{str(v):<20}" for v in row)
            lines.append(f"|  {formatted}")
        lines.append(sep)
        lines.append(f"|  {len(rows)} enregistrement(s) trouvé(s)")
        lines.append(sep)
        return PlainTextResponse("\n".join(lines), media_type="text/plain; charset=utf-8")

    return result


@app.post("/api/vulns/sqlmap/query")
async def sqlmap_query(payload: dict) -> dict:
    """
    Execute a custom SQL query via sqlmap (--sql-query).
    Payload: { "scan_id": "...", "database": "...", "query": "..." }
    """
    scan_id = payload.get("scan_id")
    database = payload.get("database")
    query = payload.get("query", "")

    scan = SqlmapProgressStore.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    result = await run_sqlmap_query(scan_id=scan_id, database=database, query=query)
    return result


@app.post("/api/vulns/sqlmap/export")
async def sqlmap_export(payload: dict):
    """
    Export table data (csv, json, sql, text).
    Payload: { "scan_id": "...", "database": "...", "table": "...", "format": "csv", "where": "..." }
    """
    scan_id = payload.get("scan_id")
    database = payload.get("database")
    table = payload.get("table")
    fmt = payload.get("format", "csv")
    where = payload.get("where")

    scan = SqlmapProgressStore.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    return await run_sqlmap_export(
        scan_id=scan_id, database=database, table=table,
        export_format=fmt, where=where,
    )


@app.post("/api/vulns/sqlmap/modify")
async def sqlmap_modify(payload: dict) -> dict:
    """
    Modify table data (INSERT/UPDATE/DELETE).
    Payload: { "scan_id": "...", "database": "...", "table": "...",
               "action": "insert|update|delete", "data": {...}, "where": "..." }
    """
    scan_id = payload.get("scan_id")
    database = payload.get("database")
    table = payload.get("table")
    action = payload.get("action")
    data = payload.get("data", {})
    where = payload.get("where")

    scan = SqlmapProgressStore.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    result = await run_sqlmap_modify(
        scan_id=scan_id, database=database, table=table,
        action=action, data=data, where=where,
    )
    return result


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
