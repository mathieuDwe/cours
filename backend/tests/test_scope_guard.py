from app.security.scope_guard import all_targets_authorized, target_in_cidrs


def test_target_authorized_in_cidr() -> None:
    assert target_in_cidrs("192.168.1.10", ["192.168.0.0/16"])


def test_target_blocked_outside_cidr() -> None:
    assert not target_in_cidrs("8.8.8.8", ["192.168.0.0/16"])


def test_all_targets_authorized() -> None:
    assert all_targets_authorized(["10.0.0.1", "10.0.0.2"], ["10.0.0.0/24"])
