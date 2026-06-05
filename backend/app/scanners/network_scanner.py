"""
Moteur de scan réseau utilisant nmap en sous-processus.
Parse les résultats XML en structures Python.
"""

import asyncio
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


def _parse_nmap_xml(xml_text: str) -> dict[str, Any]:
    """Parse le XML de sortie nmap en dictionnaire structuré."""
    root = ET.fromstring(xml_text)
    scan_info = root.find("scaninfo")
    scanner_info = {
        "type": scan_info.get("type", "") if scan_info is not None else "",
        "protocol": scan_info.get("protocol", "") if scan_info is not None else "",
        "num_services": scan_info.get("numservices", "0") if scan_info is not None else "0",
    }

    hosts: list[dict] = []

    for host_elem in root.findall("host"):
        host_data: dict[str, Any] = {"ip": "", "hostname": "", "mac": "", "os": {}, "status": "down", "ports": []}

        # Status
        status = host_elem.find("status")
        if status is not None:
            host_data["status"] = status.get("state", "down")

        # Addresses
        for addr in host_elem.findall("address"):
            addr_type = addr.get("addrtype", "")
            if addr_type == "ipv4":
                host_data["ip"] = addr.get("addr", "")
            elif addr_type == "ipv6":
                host_data.setdefault("ipv6", addr.get("addr", ""))
            elif addr_type == "mac":
                host_data["mac"] = addr.get("addr", "")

        # Hostnames
        hostnames = host_elem.find("hostnames")
        if hostnames is not None:
            hn_list = []
            for hn in hostnames.findall("hostname"):
                name = hn.get("name", "")
                hn_list.append(name)
            host_data["hostname"] = hn_list[0] if hn_list else ""

        # OS detection
        os_elem = host_elem.find("os")
        if os_elem is not None:
            osmatch = os_elem.find("osmatch")
            if osmatch is not None:
                host_data["os"] = {
                    "name": osmatch.get("name", ""),
                    "accuracy": int(osmatch.get("accuracy", "0")),
                }

        # Ports
        ports = host_elem.find("ports")
        if ports is not None:
            for port_elem in ports.findall("port"):
                port_data: dict[str, Any] = {}
                port_data["port"] = int(port_elem.get("portid", "0"))
                port_data["protocol"] = port_elem.get("protocol", "tcp")

                state = port_elem.find("state")
                port_data["state"] = state.get("state", "unknown") if state is not None else "unknown"

                service = port_elem.find("service")
                if service is not None:
                    port_data["service"] = service.get("name", "")
                    port_data["version"] = service.get("version", "")
                    port_data["product"] = service.get("product", "")
                    port_data["extrainfo"] = service.get("extrainfo", "")
                    port_data["tunnel"] = service.get("tunnel", "")

                host_data["ports"].append(port_data)

        hosts.append(host_data)

    total_hosts = len(hosts)
    total_open = sum(1 for h in hosts for p in h["ports"] if p["state"] == "open")

    return {
        "scanner": scanner_info,
        "hosts": hosts,
        "total_hosts": total_hosts,
        "total_open_ports": total_open,
    }


async def run_nmap_scan(
    target: str,
    ports: str | None = None,
    arguments: str | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    """
    Exécute nmap sur une cible et retourne les résultats parsés.
    
    Args:
        target: Cible (IP, range CIDR, hostname)
        ports: Ports à scanner (ex: "22,80,443" ou "1-1000")
        arguments: Arguments nmap supplémentaires
        timeout: Timeout en secondes pour le scan
    
    Returns:
        Dictionnaire structuré des résultats
    """
    scan_id = str(uuid4())
    started_at = datetime.now(timezone.utc).isoformat()

    # Construction de la commande nmap
    cmd = ["nmap", "-oX", "-"]  # Sortie XML sur stdout

    if ports:
        cmd.extend(["-p", ports])
    else:
        cmd.extend(["-p", "22,80,443,8080,3306,5432,3389,445,139,21,25,53,110,143,993,995,8443,5900,6379,27017,5000,9090,3000,8000,9200,5601,389,636,88,464,161,162"])
    
    if arguments:
        cmd.extend(arguments.split())
    else:
        # Scan rapide : SYN scan, détection OS, version, hostname
        cmd.extend(["-sS", "-sV", "--osscan-guess", "--traceroute", "-T4", "--max-retries", "2", "--min-rate", "100"])

    cmd.append(target)

    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            process.communicate(), timeout=timeout
        )

        completed_at = datetime.now(timezone.utc).isoformat()
        duration = (datetime.fromisoformat(completed_at) - datetime.fromisoformat(started_at)).total_seconds()

        stdout = stdout_bytes.decode("utf-8", errors="replace")
        stderr = stderr_bytes.decode("utf-8", errors="replace")

        if process.returncode != 0:
            return {
                "scan_id": scan_id,
                "target": target,
                "status": "error",
                "error": stderr,
                "started_at": started_at,
                "completed_at": completed_at,
                "duration_seconds": duration,
                "hosts": [],
                "total_hosts": 0,
                "total_open_ports": 0,
            }

        parsed = _parse_nmap_xml(stdout)
        parsed["scan_id"] = scan_id
        parsed["target"] = target
        parsed["status"] = "completed"
        parsed["started_at"] = started_at
        parsed["completed_at"] = completed_at
        parsed["duration_seconds"] = duration
        if stderr:
            parsed["warning"] = stderr

        return parsed

    except asyncio.TimeoutError:
        return {
            "scan_id": scan_id,
            "target": target,
            "status": "timeout",
            "error": f"Scan timed out after {timeout}s",
            "started_at": started_at,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": timeout,
            "hosts": [],
            "total_hosts": 0,
            "total_open_ports": 0,
        }
    except Exception as exc:
        return {
            "scan_id": scan_id,
            "target": target,
            "status": "error",
            "error": str(exc),
            "started_at": started_at,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": 0,
            "hosts": [],
            "total_hosts": 0,
            "total_open_ports": 0,
        }
