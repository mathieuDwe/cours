"""Target authorization guard. Supports IP addresses and hostnames."""
import socket
from ipaddress import ip_address, ip_network


def _resolve_target(target: str) -> str | None:
    """Tente de résoudre un hostname en IP. Retourne l'IP ou None."""
    try:
        # Si c'est déjà une IP, la retourner
        ip_address(target)
        return target
    except ValueError:
        pass
    # Sinon, tenter une résolution DNS
    try:
        ip = socket.gethostbyname(target)
        return ip
    except (socket.gaierror, OSError):
        return None


def target_in_cidrs(target: str, cidrs: list[str]) -> bool:
    ip_str = _resolve_target(target)
    if ip_str is None:
        return False
    try:
        ip = ip_address(ip_str)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if ip in ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def all_targets_authorized(targets: list[str], cidrs: list[str]) -> bool:
    return all(target_in_cidrs(target, cidrs) for target in targets)
