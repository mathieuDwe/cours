"""
Moteur de recherche CVE avec cache MongoDB.
Utilise l'API NVD pour les recherches et maintient un cache local.
"""

from typing import Any
from urllib.parse import quote

import httpx

from app.db.mongo import get_database
from app.scanners.rate_limiter import NVD_LIMITER

# Cache embarqué pour les CVE courants (fallback si API NVD indisponible)
EMBEDDED_CVE_DB: dict[str, dict[str, Any]] = {
    "OpenSSH": {
        "6.6.1p1": [
            {"id": "CVE-2016-6210", "score": 5.0, "severity": "Moyenne", "description": "SSHD allows remote attackers to cause a denial of service via large number of connections."},
            {"id": "CVE-2018-15473", "score": 5.3, "severity": "Moyenne", "description": "OpenSSH through 7.7 is prone to a user enumeration vulnerability due to not delay bailout for invalid users."},
        ],
        "7.9p1": [
            {"id": "CVE-2023-38408", "score": 7.8, "severity": "Élevée", "description": "Remote code execution in SSH agent via forwarded agent socket."},
        ],
        "8.9p1": [
            {"id": "CVE-2023-48795", "score": 5.9, "severity": "Moyenne", "description": "Terrapin: SSH protocol prefix truncation attack."},
            {"id": "CVE-2024-6387", "score": 8.1, "severity": "Élevée", "description": "regreSSHion: race condition in sshd allows unauthenticated remote code execution."},
        ],
        "9.0": [
            {"id": "CVE-2023-48795", "score": 5.9, "severity": "Moyenne", "description": "Terrapin: SSH protocol prefix truncation attack."},
        ],
    },
    "Apache httpd": {
        "2.4.7": [
            {"id": "CVE-2021-23017", "score": 4.3, "severity": "Faible", "description": "DNS resolver vulnerability in Apache HTTP Server 2.4.7."},
            {"id": "CVE-2017-9798", "score": 6.8, "severity": "Moyenne", "description": "Apache httpd allows use of OPTIONS * to read memory."},
        ],
        "2.4.41": [
            {"id": "CVE-2021-41773", "score": 7.5, "severity": "Élevée", "description": "Path traversal and file disclosure in Apache HTTP Server 2.4.49."},
            {"id": "CVE-2021-42013", "score": 9.8, "severity": "Critique", "description": "Path traversal and remote code execution in Apache HTTP Server 2.4.50."},
        ],
        "2.4.51": [
            {"id": "CVE-2021-42013", "score": 9.8, "severity": "Critique", "description": "Path traversal and remote code execution in Apache HTTP Server 2.4.50."},
        ],
    },
    "nginx": {
        "1.18.0": [
            {"id": "CVE-2021-23017", "score": 4.3, "severity": "Faible", "description": "DNS resolver vulnerability in nginx."},
            {"id": "CVE-2021-3618", "score": 5.0, "severity": "Moyenne", "description": "ALPACA: Application Layer Protocol Confusion."},
        ],
        "1.20.0": [
            {"id": "CVE-2024-24989", "score": 7.5, "severity": "Élevée", "description": "HTTP/2 request smuggling vulnerability."},
        ],
    },
    "vsftpd": {
        "2.3.4": [
            {"id": "CVE-2011-2523", "score": 7.5, "severity": "Élevée", "description": "vsftpd 2.3.4 backdoor vulnerability."},
        ],
        "3.0.3": [
            {"id": "CVE-2015-1419", "score": 5.0, "severity": "Moyenne", "description": "Memory leak in vsftpd."},
        ],
    },
    "MySQL": {
        "8.0.35": [
            {"id": "CVE-2024-20994", "score": 4.9, "severity": "Moyenne", "description": "MySQL Server vulnerability allowing unauthorized access."},
            {"id": "CVE-2023-22102", "score": 6.5, "severity": "Moyenne", "description": "MySQL Connectors vulnerability."},
        ],
        "5.7.44": [
            {"id": "CVE-2023-21971", "score": 5.5, "severity": "Moyenne", "description": "MySQL Connector/J DDoS vulnerability."},
        ],
    },
    "PostgreSQL": {
        "15.4": [
            {"id": "CVE-2024-0985", "score": 7.5, "severity": "Élevée", "description": "PostgreSQL MERGE injection vulnerability."},
        ],
        "16.0": [
            {"id": "CVE-2024-0985", "score": 7.5, "severity": "Élevée", "description": "PostgreSQL MERGE injection vulnerability."},
        ],
    },
    "MongoDB": {
        "7.0": [
            {"id": "CVE-2024-26065", "score": 6.5, "severity": "Moyenne", "description": "MongoDB Server DoS via crafted BSON input."},
        ],
    },
    "ProFTPD": {
        "1.3.5": [
            {"id": "CVE-2015-3306", "score": 7.5, "severity": "Élevée", "description": "ProFTPD mod_copy allows remote command execution via CPFR/CPTO."},
        ],
        "1.3.6": [
            {"id": "CVE-2019-18217", "score": 7.5, "severity": "Élevée", "description": "ProFTPD 1.3.6 user authentication bypass."},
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


async def lookup_cve_nvd(product: str, version: str) -> list[dict[str, Any]]:
    """
    Interroge l'API NVD en priorité pour trouver les CVE d'un produit:version.
    Utilise le cache MongoDB si disponible, puis le cache embarqué en fallback ultime.
    Retourne une liste de CVE avec score CVSS et description.
    """
    # 1. Cache MongoDB (résultats précédents de l'API NVD)
    try:
        db = get_database()
        cache_key = f"{product}:{version}"
        cached = await db.cve_cache.find_one({"key": cache_key})
        if cached:
            return cached.get("cves", [])
    except Exception:
        pass

    # 2. API NVD en PRIORITÉ (source officielle et à jour)
    nvd_found_cves = None
    try:
        encoded_product = quote(product)
        encoded_version = quote(version)
        url = (
            f"https://services.nvd.nist.gov/rest/json/cves/2.0"
            f"?keywordSearch={encoded_product}%20{encoded_version}"
            f"&resultsPerPage=10"
        )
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
                            "id": cve_id,
                            "score": cvss_score,
                            "severity": severity,
                            "description": desc[:300] if desc else "No description available.",
                        })
                    # Ne retourner les CVE que si l'API en a trouvé
                    if cves:
                        # Sauvegarder en cache MongoDB pour les prochaines requêtes
                        try:
                            await db.cve_cache.update_one(
                                {"key": f"{product}:{version}"},
                                {"$set": {"cves": cves, "product": product, "version": version, "source": "nvd_api"}},
                                upsert=True,
                            )
                        except Exception:
                            pass
                        return cves
                    else:
                        # NVD a répondu 200 mais sans résultats → marquer pour fallback
                        nvd_found_cves = []
    except Exception:
        pass

    # 3. Cache embarqué (fallback si API NVD indisponible ou sans résultats)
    for prod_name, versions in EMBEDDED_CVE_DB.items():
        if prod_name.lower() == product.lower() or product.lower() in prod_name.lower():
            if version in versions:
                cves = versions[version]
                return cves
            # Chercher la version la plus proche
            if versions:
                best_match = min(versions.keys(), key=lambda v: abs(_parse_version(v) - _parse_version(version)))
                cves = versions[best_match]
                return cves

    return []


def _parse_version(ver: str) -> float:
    """Parse une version en float pour comparaison approximative."""
    try:
        parts = ver.split(".")
        return float(f"{parts[0]}.{parts[1][:3]}" if len(parts) > 1 else parts[0])
    except (ValueError, IndexError):
        return 0.0


async def find_cves_for_services(services: list[dict[str, Any]], require_open: bool = True) -> list[dict[str, Any]]:
    """
    Pour une liste de services (produit + version), retourne les CVE matchés.
    Chaque service: { "product": "OpenSSH", "version": "8.9p1", "port": 22, "state": "open" }
    Si require_open est True, ignore les services dont l'état n'est pas 'open'.
    """
    results = []
    for svc in services:
        product = svc.get("product", "") or svc.get("service", "")
        version = svc.get("version", "")
        port = svc.get("port", 0)
        state = svc.get("state", "open")

        # Ne cherche les CVE que pour les ports ouverts
        if require_open and state != "open":
            results.append({
                "port": port,
                "product": product,
                "version": version,
                "cves": [],
                "max_severity": "Inconnu",
            })
            continue

        if not product:
            continue

        cves = await lookup_cve_nvd(product.strip(), version.strip())
        if cves:
            results.append({
                "port": port,
                "product": product,
                "version": version,
                "cves": cves,
                "max_severity": max((c["severity"] for c in cves), key=lambda s: ["Faible", "Moyenne", "Élevée", "Critique", "Inconnu"].index(s)) if cves else "Inconnu",
            })
        else:
            results.append({
                "port": port,
                "product": product,
                "version": version,
                "cves": [],
                "max_severity": "Inconnu",
            })

    return results
