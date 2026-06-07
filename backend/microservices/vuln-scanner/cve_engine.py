"""
CVE lookup engine with embedded cache and optional NVD API fallback.
"""
from typing import Any
from urllib.parse import quote

import httpx

from rate_limiter import NVD_LIMITER

# Embedded CVE database (fallback when NVD is unreachable)
EMBEDDED_CVE_DB: dict[str, dict[str, Any]] = {
    "OpenSSH": {
        "6.6.1p1": [
            {"id": "CVE-2016-6210", "score": 5.0, "severity": "Moyenne",
             "description": "SSHD allows remote attackers to cause a denial of service via large number of connections."},
            {"id": "CVE-2018-15473", "score": 5.3, "severity": "Moyenne",
             "description": "OpenSSH through 7.7 is prone to a user enumeration vulnerability."},
        ],
        "7.9p1": [
            {"id": "CVE-2023-38408", "score": 7.8, "severity": "Élevée",
             "description": "Remote code execution in SSH agent via forwarded agent socket."},
        ],
        "8.9p1": [
            {"id": "CVE-2023-48795", "score": 5.9, "severity": "Moyenne",
             "description": "Terrapin: SSH protocol prefix truncation attack."},
            {"id": "CVE-2024-6387", "score": 8.1, "severity": "Élevée",
             "description": "regreSSHion: race condition in sshd allows unauthenticated remote code execution."},
        ],
        "9.0": [
            {"id": "CVE-2023-48795", "score": 5.9, "severity": "Moyenne",
             "description": "Terrapin: SSH protocol prefix truncation attack."},
        ],
    },
    "Apache httpd": {
        "2.4.7": [
            {"id": "CVE-2021-23017", "score": 4.3, "severity": "Faible",
             "description": "DNS resolver vulnerability in Apache HTTP Server 2.4.7."},
            {"id": "CVE-2017-9798", "score": 6.8, "severity": "Moyenne",
             "description": "Apache httpd allows use of OPTIONS * to read memory."},
        ],
        "2.4.41": [
            {"id": "CVE-2021-41773", "score": 7.5, "severity": "Élevée",
             "description": "Path traversal and file disclosure in Apache HTTP Server 2.4.49."},
            {"id": "CVE-2021-42013", "score": 9.8, "severity": "Critique",
             "description": "Path traversal and remote code execution in Apache HTTP Server 2.4.50."},
        ],
        "2.4.51": [
            {"id": "CVE-2021-42013", "score": 9.8, "severity": "Critique",
             "description": "Path traversal and remote code execution in Apache HTTP Server 2.4.50."},
        ],
    },
    "nginx": {
        "1.18.0": [
            {"id": "CVE-2021-23017", "score": 4.3, "severity": "Faible",
             "description": "DNS resolver vulnerability in nginx."},
            {"id": "CVE-2021-3618", "score": 5.0, "severity": "Moyenne",
             "description": "ALPACA: Application Layer Protocol Confusion."},
        ],
        "1.20.0": [
            {"id": "CVE-2024-24989", "score": 7.5, "severity": "Élevée",
             "description": "HTTP/2 request smuggling vulnerability."},
        ],
    },
    "vsftpd": {
        "2.3.4": [
            {"id": "CVE-2011-2523", "score": 7.5, "severity": "Élevée",
             "description": "vsftpd 2.3.4 backdoor vulnerability."},
        ],
        "3.0.3": [
            {"id": "CVE-2015-1419", "score": 5.0, "severity": "Moyenne",
             "description": "Memory leak in vsftpd."},
        ],
    },
    "MySQL": {
        "8.0.35": [
            {"id": "CVE-2024-20994", "score": 4.9, "severity": "Moyenne",
             "description": "MySQL Server vulnerability allowing unauthorized access."},
            {"id": "CVE-2023-22102", "score": 6.5, "severity": "Moyenne",
             "description": "MySQL Connectors vulnerability."},
        ],
        "5.7.44": [
            {"id": "CVE-2023-21971", "score": 5.5, "severity": "Moyenne",
             "description": "MySQL Connector/J DDoS vulnerability."},
        ],
    },
    "PostgreSQL": {
        "15.4": [
            {"id": "CVE-2024-0985", "score": 7.5, "severity": "Élevée",
             "description": "PostgreSQL MERGE injection vulnerability."},
        ],
        "16.0": [
            {"id": "CVE-2024-0985", "score": 7.5, "severity": "Élevée",
             "description": "PostgreSQL MERGE injection vulnerability."},
        ],
    },
    "MongoDB": {
        "7.0": [
            {"id": "CVE-2024-26065", "score": 6.5, "severity": "Moyenne",
             "description": "MongoDB Server DoS via crafted BSON input."},
        ],
    },
    "ProFTPD": {
        "1.3.5": [
            {"id": "CVE-2015-3306", "score": 7.5, "severity": "Élevée",
             "description": "ProFTPD mod_copy allows remote command execution via CPFR/CPTO."},
        ],
        "1.3.6": [
            {"id": "CVE-2019-18217", "score": 7.5, "severity": "Élevée",
             "description": "ProFTPD 1.3.6 user authentication bypass."},
        ],
    },
}


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "Critique"
    if score >= 7.0:
        return "Élevée"
    if score >= 4.0:
        return "Moyenne"
    return "Faible"


def _parse_version(ver: str) -> float:
    try:
        parts = ver.split(".")
        return float(f"{parts[0]}.{parts[1][:3]}" if len(parts) > 1 else parts[0])
    except (ValueError, IndexError):
        return 0.0


async def lookup_cve_nvd(product: str, version: str) -> list[dict[str, Any]]:
    """Query the NVD API for CVEs matching product:version.
    Priority: 1. NVD API (official, up-to-date), 2. Embedded DB (fallback).
    """
    # 1. NVD API in PRIORITY (official source, always up-to-date)
    try:
        encoded_product = quote(product)
        encoded_version = quote(version)
        url = (f"https://services.nvd.nist.gov/rest/json/cves/2.0"
               f"?keywordSearch={encoded_product}%20{encoded_version}&resultsPerPage=10")
        async with NVD_LIMITER:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    cves = []
                    for vuln in data.get("vulnerabilities", []):
                        cve_data = vuln.get("cve", {})
                        cve_id = cve_data.get("id", "")
                        descriptions = cve_data.get("descriptions", [])
                        desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "")
                        metrics = cve_data.get("metrics", {})
                        cvss_score = 0.0
                        if "cvssMetricV31" in metrics:
                            cvss_score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
                        elif "cvssMetricV30" in metrics:
                            cvss_score = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
                        severity = _score_to_severity(cvss_score) if cvss_score else "Inconnu"
                        cves.append({
                            "id": cve_id, "score": cvss_score, "severity": severity,
                            "description": desc[:300] if desc else "No description available.",
                        })
                    if cves:
                        return cves
    except Exception:
        pass

    # 2. Embedded DB fallback (when NVD API is unreachable or returns no results)
    for prod_name, versions in EMBEDDED_CVE_DB.items():
        if prod_name.lower() == product.lower() or product.lower() in prod_name.lower():
            if version in versions:
                return versions[version]
            if versions:
                best_match = min(versions.keys(), key=lambda v: abs(_parse_version(v) - _parse_version(version)))
                return versions[best_match]
    return []


async def find_cves_for_services(services: list[dict[str, Any]], require_open: bool = True) -> list[dict[str, Any]]:
    """For a list of services return matched CVEs."""
    results = []
    for svc in services:
        product = svc.get("product", "") or svc.get("service", "")
        version = svc.get("version", "")
        port = svc.get("port", 0)
        state = svc.get("state", "open")

        if require_open and state != "open":
            results.append({"port": port, "product": product, "version": version,
                            "cves": [], "max_severity": "Inconnu"})
            continue
        if not product:
            continue

        cves = await lookup_cve_nvd(product.strip(), version.strip())
        severity_order = ["Faible", "Moyenne", "Élevée", "Critique", "Inconnu"]
        max_sev = "Inconnu"
        if cves:
            max_sev = max((c["severity"] for c in cves),
                          key=lambda s: severity_order.index(s) if s in severity_order else 4)
        results.append({"port": port, "product": product, "version": version,
                        "cves": cves, "max_severity": max_sev})
    return results
