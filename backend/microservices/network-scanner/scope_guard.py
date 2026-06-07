"""Target authorization guard — verify targets are within allowed CIDR ranges."""
from ipaddress import ip_address, ip_network


def target_in_cidrs(target: str, cidrs: list[str]) -> bool:
    try:
        ip = ip_address(target)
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
