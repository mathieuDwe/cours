"""
Module de simulation d'analyse SQL Injection (sqlmap-like).
Pour un usage réel, installer sqlmap et le chaîner via subprocess.
"""

import asyncio
import random
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4


class SqlInjectionTechnique(str, Enum):
    """Techniques d'injection SQL classifiées selon sqlmap."""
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


# Simulation de résultats d'analyse SQLi
SAMPLE_VULNERABILITIES = [
    {
        "parameter": "id",
        "method": "GET",
        "technique": SqlInjectionTechnique.ERROR_BASED,
        "payload": "1 AND 1=2 UNION SELECT 1,2,3,4,5--",
        "db_type": DatabaseType.MYSQL,
        "db_version": "8.0.35",
        "confidence": 0.95,
        "description": "Error-based SQL injection détectée sur le paramètre 'id'. La base répond avec des messages d'erreur MySQL détaillés.",
    },
    {
        "parameter": "search",
        "method": "GET",
        "technique": SqlInjectionTechnique.BOOLEAN_BLIND,
        "payload": "admin' AND '1'='1",
        "db_type": DatabaseType.POSTGRESQL,
        "db_version": "15.4",
        "confidence": 0.88,
        "description": "Blind SQL injection basée sur les réponses booléennes. Les requêtes vraies/fausses génèrent des pages distinctes.",
    },
    {
        "parameter": "username",
        "method": "POST",
        "technique": SqlInjectionTechnique.TIME_BLIND,
        "payload": "admin' OR SLEEP(5)--",
        "db_type": DatabaseType.MSSQL,
        "db_version": "2022",
        "confidence": 0.92,
        "description": "Time-based blind SQL injection. Le serveur répond avec un délai mesurable de 5 secondes.",
    },
    {
        "parameter": "category",
        "method": "GET",
        "technique": SqlInjectionTechnique.UNION_QUERY,
        "payload": "1 UNION SELECT 1,@@version,3,4,5--",
        "db_type": DatabaseType.MYSQL,
        "db_version": "8.0.35",
        "confidence": 0.97,
        "description": "UNION query SQL injection. Permet d'extraire des données de la base via l'opérateur UNION.",
    },
    {
        "parameter": "sort",
        "method": "GET",
        "technique": SqlInjectionTechnique.STACKED_QUERIES,
        "payload": "1; DROP TABLE users--",
        "db_type": DatabaseType.MARIADB,
        "db_version": "10.11.6",
        "confidence": 0.85,
        "description": "Stacked queries SQL injection. Permet l'exécution de requêtes multiples à la suite.",
    },
]


async def run_sqlmap_scan(
    url: str,
    technique: SqlInjectionTechnique | None = None,
    risk: int = 1,
    level: int = 1,
    data: str | None = None,
    cookie: str | None = None,
    db_type: str | None = None,
) -> dict:
    """
    Simule une analyse sqlmap complète.
    Dans un environnement de production, remplacer par un appel subprocess à sqlmap.
    """
    scan_id = str(uuid4())
    start_time = datetime.now(timezone.utc)

    # Simulation de progression (comme sqlmap)
    steps = [
        "Testing connection to the target URL",
        "Checking if the target is protected by WAF/IDS",
        "Testing for parameter: GET parameter 'id' is injectable",
        "Testing MySQL - error-based injection (GROUP BY clause)",
        "Testing MySQL - time-based blind injection",
        "Testing PostgreSQL - boolean-based blind",
        "Testing Microsoft SQL Server - stacked queries",
        "Fetching database management system banner",
        "Enumerating databases and tables",
        "Fetching database user and current database",
    ]

    progress_logs = []
    for i, step in enumerate(steps):
        await asyncio.sleep(0.3 + random.uniform(0, 0.2))
        progress = int((i + 1) / len(steps) * 100)
        progress_logs.append({
            "step": step,
            "progress": progress,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    # Générer les vulnérabilités trouvées
    found_vulns = random.sample(SAMPLE_VULNERABILITIES, k=random.randint(1, 3))

    # Filtrer par type de base de données si spécifié
    if db_type:
        found_vulns = [v for v in found_vulns if v["db_type"].value.lower() == db_type.lower()]

    # Informations sur la base de données extraites
    db_info = {
        "host": url.split("//")[-1].split("/")[0] if "//" in url else url,
        "db_type": found_vulns[0]["db_type"].value if found_vulns else "Unknown",
        "db_version": found_vulns[0]["db_version"] if found_vulns else "Unknown",
        "current_user": "db_admin@localhost",
        "current_database": "app_database",
        "databases": [
            {"name": "information_schema", "tables_count": 87},
            {"name": "app_database", "tables_count": 42},
            {"name": "mysql", "tables_count": 31},
            {"name": "performance_schema", "tables_count": 113},
        ],
    }

    # TODO: En environnement réel, exécuter:
    #   import subprocess
    #   result = subprocess.run(["sqlmap", "-u", url, "--batch", "--dump"], capture_output=True, text=True)
    #   return parse_sqlmap_output(result.stdout)

    return {
        "scan_id": scan_id,
        "url": url,
        "technique": technique.value if technique else "all",
        "risk": risk,
        "level": level,
        "data": data,
        "cookie": cookie,
        "started_at": start_time.isoformat(),
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "status": "completed",
        "total_requests": random.randint(250, 1500),
        "duration_seconds": round(random.uniform(8.0, 45.0), 2),
        "is_vulnerable": len(found_vulns) > 0,
        "vulnerabilities": [
            {
                "id": str(uuid4()),
                "parameter": v["parameter"],
                "method": v["method"],
                "technique": v["technique"].value,
                "payload": v["payload"],
                "db_type": v["db_type"].value,
                "db_version": v["db_version"],
                "confidence": v["confidence"],
                "description": v["description"],
            }
            for v in found_vulns
        ],
        "db_info": db_info,
        "progress_logs": progress_logs,
        "mitre_mapping": [
            {"tactic": "Initial Access", "technique": "T1190 - Exploit Public-Facing Application"},
            {"tactic": "Execution", "technique": "T1193 - Exploitation for Client Execution"},
            {"tactic": "Credential Access", "technique": "T1056.001 - Input Capture: Web Portal Capture"},
            {"tactic": "Exfiltration", "technique": "T1048 - Exfiltration Over Alternative Protocol"},
        ],
    }


async def run_sqlmap_tables_dump(
    scan_id: str,
    db_name: str,
    table_name: str,
) -> dict:
    """
    Simule l'extraction du contenu d'une table via sqlmap (--dump).
    """
    await asyncio.sleep(1.5 + random.uniform(0, 1.0))

    sample_data = {
        "users": {
            "columns": ["id", "username", "password_hash", "email", "role", "created_at"],
            "rows": [
                ["1", "admin", "5f4dcc3b5aa765d61d8327deb882cf99", "admin@localhost", "admin", "2024-01-15"],
                ["2", "user01", "e99a18c428cb38d5f260853678922e03", "user01@localhost", "user", "2024-02-20"],
                ["3", "backup", "482c811da5d5b4bc6d497ffa98491e38", "backup@localhost", "service", "2024-03-10"],
            ],
        },
        "config": {
            "columns": ["key", "value", "environment"],
            "rows": [
                ["DB_HOST", "localhost", "production"],
                ["DB_PASSWORD", "s3cr3t_p@ssw0rd", "production"],
                ["API_KEY", "sk-test-a1b2c3d4e5f6", "staging"],
            ],
        },
    }

    table_data = sample_data.get(table_name, {
        "columns": ["id", "data"],
        "rows": [["1", "sample_record"]],
    })

    return {
        "scan_id": scan_id,
        "database": db_name,
        "table": table_name,
        "columns": table_data["columns"],
        "rows_count": len(table_data["rows"]),
        "rows": table_data["rows"],
        "status": "completed",
    }
