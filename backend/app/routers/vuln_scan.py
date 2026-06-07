"""
Routeur pour les vulnérabilités CVE et le mapping MITRE ATT&CK.
Fournit les endpoints de lookup et d'analyse.
"""

from fastapi import APIRouter

from app.models.schemas import CveLookupRequest, CveLookupResponse, EnrichScanRequest
from app.scanners.cve_engine import find_cves_for_services, lookup_cve_nvd
from app.scanners.mitre_engine import get_mitre_for_service, get_mitre_for_tool, TOOL_TO_MITRE
from app.scanners.rate_limiter import NVD_LIMITER

router = APIRouter(prefix="/api/vulns", tags=["Vulnerabilities"])


@router.post("/lookup", response_model=CveLookupResponse)
async def cve_lookup(payload: CveLookupRequest) -> dict:
    """
    Recherche des CVE pour des produits/services à partir des résultats de scan.
    """
    services = []
    for s in payload.services:
        services.append({
            "product": s.get("product", s.get("service", "")),
            "version": s.get("version", ""),
            "port": s.get("port", 0),
            "state": s.get("state", "open"),
        })

    cve_results = await find_cves_for_services(services, require_open=True)

    # Ajouter le mapping MITRE pour chaque service avec CVEs
    enriched = []
    for r in cve_results:
        cve_ids = [c["id"] for c in r.get("cves", [])]
        mitre = get_mitre_for_service(
            service_name=r.get("product", ""),
            port=r.get("port", 0),
            cve_ids=cve_ids,
        )
        enriched.append({
            **r,
            "mitre_techniques": mitre,
        })

    return {"results": enriched, "total": len(enriched)}


@router.get("/cve/{cve_id}")
async def get_cve_detail(cve_id: str) -> dict:
    """
    Récupère les détails d'un CVE spécifique.
    Cherche d'abord dans la base embarquée, puis interroge l'API NVD.
    """
    cve_id_upper = cve_id.upper()

    # 1. Cherche dans le cache embarqué
    for product, versions in __import__("app.scanners.cve_engine", fromlist=["EMBEDDED_CVE_DB"]).EMBEDDED_CVE_DB.items():
        for version, cves in versions.items():
            for cve in cves:
                if cve["id"].upper() == cve_id_upper:
                    return {
                        **cve,
                        "product": product,
                        "version": version,
                        "source": "embedded_db",
                    }

    # 2. Interroge l'API NVD
    try:
        from urllib.parse import quote
        import httpx
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={quote(cve_id_upper)}"
        async with NVD_LIMITER:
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

    return {"id": cve_id, "detail": "CVE non trouvé dans la base locale ou API NVD.", "source": "unknown"}


@router.get("/mitre/tools")
async def get_mitre_tools_mapping() -> dict:
    """
    Retourne le mapping MITRE ATT&CK pour tous les outils de l'application.
    Chaque outil est associé à ses techniques MITRE avec description.
    """
    tools = list(TOOL_TO_MITRE.keys())
    mapping = []
    for tool_name in tools:
        techniques = get_mitre_for_tool(tool_name)
        mapping.append({
            "tool": tool_name,
            "techniques": techniques,
        })
    return {
        "total_tools": len(tools),
        "tools": tools,
        "mapping": mapping,
    }


@router.get("/mitre/{technique_id}")
async def get_mitre_technique(technique_id: str) -> dict:
    """
    Récupère les informations sur une technique MITRE ATT&CK.
    """
    from app.scanners.mitre_engine import SERVICE_TO_MITRE

    tid = technique_id.upper()
    for service, techniques in SERVICE_TO_MITRE.items():
        for t in techniques:
            if t["id"] == tid:
                return {
                    "id": t["id"],
                    "name": t["name"],
                    "tactic": t["tactic"],
                    "related_services": [service],
                    "description": f"Technique {t['id']}: {t['name']} — {t['tactic']}",
                }

    return {"id": tid, "detail": "Technique non trouvée dans la base locale."}


@router.post("/scan-enrich", response_model=dict)
async def enrich_scan_results(payload: EnrichScanRequest) -> dict:
    """
    Enrichit les résultats d'un scan réseau avec les CVE et MITRE.
    Prend en entrée les hosts d'un scan nmap.
    """
    hosts = payload.hosts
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
                    "product": product,
                    "version": version,
                    "port": p.get("port", 0),
                    "state": state,
                })

        cve_results = await find_cves_for_services(services, require_open=True)

        # Enrichir chaque port avec ses CVE et MITRE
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

    # Agrégation des MITRE techniques utilisées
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
