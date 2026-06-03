# opencode/skills/network_scanning.py

def get_scan_templates():
    """Renvoie les structures types pour l'analyse réseau (FastAPI + Nmap/Scapy conceptuel)"""
    return {
        "scan_model": {
            "target": "str",
            "ports": "list",
            "detected_services": "list",
            "cve_matches": "list",
            "mitre_attck_mappings": "list"
        }
    }