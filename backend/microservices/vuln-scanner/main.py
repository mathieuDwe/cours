"""
vuln-scanner microservice
CVE vulnerability lookup and MITRE ATT&CK mapping for services and tools.
"""
from contextlib import asynccontextmanager

from fastapi import FastAPI, Query

from cve_engine import find_cves_for_services, EMBEDDED_CVE_DB
from mitre_engine import get_mitre_for_service, get_mitre_for_tool, TOOL_TO_MITRE, SERVICE_TO_MITRE


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield


app = FastAPI(
    title="Vulnerability Scanner Microservice",
    description="CVE lookup, MITRE ATT&CK mapping, scan enrichment",
    version="0.2.0",
    lifespan=lifespan,
)


# ======================== CVE Lookup ========================


@app.post("/api/vulns/lookup")
async def cve_lookup(payload: dict) -> dict:
    """
    Lookup CVEs for a list of services.
    Payload: { "services": [{"product": "...", "version": "...", "port": N, "state": "open"}] }
    """
    services_raw = payload.get("services", [])
    services = []
    for s in services_raw:
        services.append({
            "product": s.get("product", s.get("service", "")),
            "version": s.get("version", ""),
            "port": s.get("port", 0),
            "state": s.get("state", "open"),
        })
    cve_results = await find_cves_for_services(services, require_open=True)
    enriched = []
    for r in cve_results:
        cve_ids = [c["id"] for c in r.get("cves", [])]
        mitre = get_mitre_for_service(service_name=r.get("product", ""),
                                       port=r.get("port", 0), cve_ids=cve_ids)
        enriched.append({**r, "mitre_techniques": mitre})
    return {"results": enriched, "total": len(enriched)}


@app.get("/api/vulns/cve/{cve_id}")
async def get_cve_detail(cve_id: str) -> dict:
    """Get details for a specific CVE ID. Queries NVD API if not in local database."""
    cve_id_upper = cve_id.upper()

    # 1. Check embedded database first
    for product, versions in EMBEDDED_CVE_DB.items():
        for version, cves in versions.items():
            for cve in cves:
                if cve["id"].upper() == cve_id_upper:
                    return {**cve, "product": product, "version": version, "source": "embedded_db"}

    # 2. Query NVD API for real CVE data
    try:
        from urllib.parse import quote
        import httpx
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={quote(cve_id_upper)}"
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                vulns = data.get("vulnerabilities", [])
                if vulns:
                    cve_data = vulns[0].get("cve", {})
                    descriptions = cve_data.get("descriptions", [])
                    desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description available.")
                    metrics = cve_data.get("metrics", {})
                    cvss_score = 0.0
                    if "cvssMetricV31" in metrics:
                        cvss_score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
                    elif "cvssMetricV30" in metrics:
                        cvss_score = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
                    severity = "Inconnu"
                    if cvss_score >= 9.0: severity = "Critique"
                    elif cvss_score >= 7.0: severity = "Élevée"
                    elif cvss_score >= 4.0: severity = "Moyenne"
                    elif cvss_score > 0: severity = "Faible"
                    return {
                        "id": cve_id_upper, "score": cvss_score, "severity": severity,
                        "description": desc[:500], "source": "nvd_api",
                    }
    except Exception:
        pass

    return {"id": cve_id, "detail": "CVE not found in local database or NVD API.", "source": "unknown"}


# ======================== MITRE ATT&CK ========================


@app.get("/api/vulns/mitre/tools")
async def get_mitre_tools_mapping() -> dict:
    """Return MITRE ATT&CK mapping for all application tools."""
    tools = list(TOOL_TO_MITRE.keys())
    mapping = []
    for tool_name in tools:
        techniques = get_mitre_for_tool(tool_name)
        mapping.append({"tool": tool_name, "techniques": techniques})
    return {"total_tools": len(tools), "tools": tools, "mapping": mapping}


@app.get("/api/vulns/mitre/{technique_id}")
async def get_mitre_technique(technique_id: str) -> dict:
    """Get information about a MITRE ATT&CK technique."""
    tid = technique_id.upper()
    for service, techniques in SERVICE_TO_MITRE.items():
        for t in techniques:
            if t["id"] == tid:
                return {
                    "id": t["id"], "name": t["name"], "tactic": t["tactic"],
                    "related_services": [service],
                    "description": f"Technique {t['id']}: {t['name']} — {t['tactic']}",
                }
    # Return a useful response even for unknown techniques
    return {
        "id": tid,
        "name": f"Technique {tid}",
        "tactic": "Unknown",
        "description": f"MITRE ATT&CK technique {tid}. No local mapping available.",
        "related_services": [],
    }


# ======================== Scan Enrichment ========================


@app.post("/api/vulns/scan-enrich")
async def enrich_scan_results(payload: dict) -> dict:
    """
    Enrich network scan results with CVEs and MITRE mapping.
    Payload: { "hosts": [ { "ip": "...", "ports": [...] } ] }
    """
    hosts = payload.get("hosts", [])
    enriched_hosts = []

    for host in hosts:
        ports = host.get("ports", [])
        services = []
        for p in ports:
            product = p.get("product", "") or p.get("service", "")
            version = p.get("version", "")
            state = p.get("state", "open")
            if product:
                services.append({
                    "product": product, "version": version,
                    "port": p.get("port", 0), "state": state,
                })

        cve_results = await find_cves_for_services(services, require_open=True)
        enriched_ports = []
        for p in ports:
            port_num = p.get("port", 0)
            product = p.get("product", "") or p.get("service", "")
            cve_for_port = next((r for r in cve_results if r["port"] == port_num), None)
            cve_ids = [c["id"] for c in (cve_for_port.get("cves", []) if cve_for_port else [])]
            mitre = get_mitre_for_service(product, port_num, cve_ids)
            enriched_ports.append({
                **p,
                "cves": cve_for_port.get("cves", []) if cve_for_port else [],
                "max_severity": cve_for_port.get("max_severity", "Inconnu") if cve_for_port else "Inconnu",
                "mitre_techniques": mitre,
            })
        enriched_hosts.append({**host, "ports": enriched_ports})

    all_mitre = set()
    for h in enriched_hosts:
        for p in h.get("ports", []):
            for m in p.get("mitre_techniques", []):
                all_mitre.add((m["id"], m["name"], m["tactic"]))

    mitre_summary = [{"id": m[0], "name": m[1], "tactic": m[2]} for m in sorted(all_mitre)]

    return {
        "hosts": enriched_hosts,
        "total_hosts": len(enriched_hosts),
        "mitre_summary": mitre_summary,
        "total_vulnerabilities": sum(
            1 for h in enriched_hosts for p in h.get("ports", []) if p.get("cves")
        ),
    }


# ======================== Health ========================


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
