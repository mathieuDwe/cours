"""
Moteur de mapping MITRE ATT&CK.
Associe des services, ports et vulnérabilités à des techniques MITRE.
"""

# Mapping service → technique MITRE ATT&CK
SERVICE_TO_MITRE: dict[str, list[dict[str, str]]] = {
    "ssh": [
        {"id": "T1021.004", "name": "Remote Services: SSH", "tactic": "Lateral Movement"},
        {"id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access"},
    ],
    "http": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
        {"id": "T1595", "name": "Active Scanning", "tactic": "Reconnaissance"},
    ],
    "https": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    ],
    "ftp": [
        {"id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access"},
        {"id": "T1210", "name": "Exploitation of Remote Services", "tactic": "Initial Access"},
    ],
    "mysql": [
        {"id": "T1213", "name": "Data from Information Repositories", "tactic": "Collection"},
    ],
    "postgresql": [
        {"id": "T1213", "name": "Data from Information Repositories", "tactic": "Collection"},
    ],
    "mongodb": [
        {"id": "T1213", "name": "Data from Information Repositories", "tactic": "Collection"},
    ],
    "rdp": [
        {"id": "T1021.001", "name": "Remote Desktop Protocol", "tactic": "Lateral Movement"},
        {"id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access"},
    ],
    "smtp": [
        {"id": "T1071.003", "name": "Mail Protocols", "tactic": "Command and Control"},
    ],
    "dns": [
        {"id": "T1071.004", "name": "DNS", "tactic": "Command and Control"},
    ],
    "samba": [
        {"id": "T1021.002", "name": "SMB/Windows Admin Shares", "tactic": "Lateral Movement"},
    ],
    "ms-wbt-server": [
        {"id": "T1021.001", "name": "Remote Desktop Protocol", "tactic": "Lateral Movement"},
    ],
    "telnet": [
        {"id": "T1021.005", "name": "Remote Services: Telnet", "tactic": "Lateral Movement"},
    ],
    "redis": [
        {"id": "T1210", "name": "Exploitation of Remote Services", "tactic": "Initial Access"},
    ],
}

CVE_TO_MITRE: dict[str, list[dict[str, str]]] = {
    "CVE-2023-48795": [
        {"id": "T1557.001", "name": "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay", "tactic": "Credential Access"},
    ],
    "CVE-2021-23017": [
        {"id": "T1589", "name": "Gather Victim Identity Information", "tactic": "Reconnaissance"},
    ],
    "CVE-2024-6387": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    ],
    "CVE-2021-41773": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    ],
    "CVE-2021-42013": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    ],
}

PORT_TO_MITRE: dict[int, list[dict[str, str]]] = {
    22: [{"id": "T1046", "name": "Network Service Scanning", "tactic": "Reconnaissance"}],
    80: [{"id": "T1046", "name": "Network Service Scanning", "tactic": "Reconnaissance"}],
    443: [{"id": "T1046", "name": "Network Service Scanning", "tactic": "Reconnaissance"}],
}


def get_mitre_for_service(service_name: str, port: int = 0, cve_ids: list[str] | None = None) -> list[dict[str, str]]:
    """
    Retourne les techniques MITRE associées à un service.
    Combine le mapping par nom de service, par port, et par CVE.
    """
    techniques: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    # Par nom de service
    svc_lower = service_name.lower()
    if svc_lower in SERVICE_TO_MITRE:
        for t in SERVICE_TO_MITRE[svc_lower]:
            if t["id"] not in seen_ids:
                techniques.append(t)
                seen_ids.add(t["id"])

    # Par port
    if port in PORT_TO_MITRE:
        for t in PORT_TO_MITRE[port]:
            if t["id"] not in seen_ids:
                techniques.append(t)
                seen_ids.add(t["id"])

    # Par CVE
    if cve_ids:
        for cve_id in cve_ids:
            if cve_id in CVE_TO_MITRE:
                for t in CVE_TO_MITRE[cve_id]:
                    if t["id"] not in seen_ids:
                        techniques.append(t)
                        seen_ids.add(t["id"])

    # Technique par défaut si aucun mapping
    if not techniques:
        techniques.append({"id": "T1046", "name": "Network Service Scanning", "tactic": "Reconnaissance"})

    return techniques


# Mapping outil applicatif → techniques MITRE ATT&CK
TOOL_TO_MITRE: dict[str, list[dict[str, str]]] = {
    "network_scan": [
        {"id": "T1046", "name": "Network Service Scanning", "tactic": "Reconnaissance", "description": "Scan de ports et services réseau pour découvrir les services exposés."},
        {"id": "T1040", "name": "Network Sniffing", "tactic": "Reconnaissance", "description": "Capture et analyse du trafic réseau pour découvrir des informations."},
    ],
    "wifi_scan": [
        {"id": "T1040", "name": "Network Sniffing", "tactic": "Reconnaissance", "description": "Scan des réseaux Wi-Fi pour identifier les points d'accès et leurs configurations."},
        {"id": "T1422", "name": "System Network Configuration Discovery", "tactic": "Discovery", "description": "Découverte des configurations réseau système (interfaces Wi-Fi, SSID)."},
    ],
    "ip_recon": [
        {"id": "T1049", "name": "System Network Connections Discovery", "tactic": "Discovery", "description": "Découverte des connexions réseau et des routes."},
        {"id": "T1590", "name": "Gather Victim Network Information", "tactic": "Reconnaissance", "description": "Collecte d'informations réseau sur la cible (DNS, WHOIS, IP)."},
        {"id": "T1595", "name": "Active Scanning", "tactic": "Reconnaissance", "description": "Scan actif des systèmes cibles pour découvrir des informations."},
    ],
    "bruteforce": [
        {"id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access", "description": "Tentatives de connexion avec des mots de passe courants."},
        {"id": "T1110.003", "name": "Password Spraying", "tactic": "Credential Access", "description": "Test d'un petit nombre de mots de passe sur plusieurs comptes."},
        {"id": "T1110.004", "name": "Credential Stuffing", "tactic": "Credential Access", "description": "Réutilisation d'identifiants compromis sur d'autres services."},
    ],
    "sqlmap": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "description": "Exploitation d'injection SQL dans des applications web exposées."},
        {"id": "T1193", "name": "Exploitation for Client Execution", "tactic": "Execution", "description": "Exploitation côté client via des paramètres SQL injectables."},
    ],
    "metasploit": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "description": "Exploitation de vulnérabilités dans des services exposés (Struts, SMB, Tomcat)."},
        {"id": "T1203", "name": "Exploitation for Client Execution", "tactic": "Execution", "description": "Exécution de code via des modules d'exploit Metasploit."},
        {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution", "description": "Interpréteur de commandes via Meterpreter/shell."},
        {"id": "T1021.004", "name": "Remote Services: SSH", "tactic": "Lateral Movement", "description": "Mouvement latéral via SSH avec modules d'exploit et post-exploitation."},
        {"id": "T1552.001", "name": "Credentials In Files", "tactic": "Credential Access", "description": "Extraction d'identifiants stockés dans des fichiers (SSH creds, env vars)."},
    ],
}


def get_mitre_for_tool(tool_name: str, service: str = "", port: int = 0) -> list[dict[str, str]]:
    """
    Retourne les techniques MITRE ATT&CK associées à un outil de l'application.

    Args:
        tool_name: Nom de l'outil ('network_scan', 'wifi_scan', 'ip_recon', 'bruteforce', 'sqlmap', 'metasploit')
        service: Nom du service (optionnel, pour enrichir le mapping)
        port: Port du service (optionnel)

    Returns:
        Liste des techniques MITRE avec id, name, tactic, description
    """
    techniques: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    # Mapping par outil
    if tool_name in TOOL_TO_MITRE:
        for t in TOOL_TO_MITRE[tool_name]:
            if t["id"] not in seen_ids:
                techniques.append(t)
                seen_ids.add(t["id"])

    # Enrichir avec le mapping service si fourni
    if service:
        svc_lower = service.lower()
        if svc_lower in SERVICE_TO_MITRE:
            for t in SERVICE_TO_MITRE[svc_lower]:
                if t["id"] not in seen_ids:
                    techniques.append({**t, "description": f"Technique {t['id']}: {t['name']} pour service {service}"})
                    seen_ids.add(t["id"])

    # Enrichir avec le mapping port si fourni
    if port and port in PORT_TO_MITRE:
        for t in PORT_TO_MITRE[port]:
            if t["id"] not in seen_ids:
                techniques.append({**t, "description": f"Technique {t['id']}: {t['name']} sur port {port}"})
                seen_ids.add(t["id"])

    if not techniques:
        techniques.append({
            "id": "T1046",
            "name": "Network Service Scanning",
            "tactic": "Reconnaissance",
            "description": "Scan réseau générique pour découverte de services.",
        })

    return techniques
