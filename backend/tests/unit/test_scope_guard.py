"""
Tests unitaires supplémentaires pour le scope_guard (security/scope_guard.py).
Étend les tests existants avec des cas paramétrés et limites.
"""

import pytest
from app.security.scope_guard import target_in_cidrs, all_targets_authorized


class TestTargetInCidrs:
    """Tests pour target_in_cidrs : vérification IP dans CIDR."""

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "target, cidrs, expected",
        [
            ("192.168.1.10", ["192.168.0.0/16"], True),
            ("10.0.0.5", ["10.0.0.0/8"], True),
            ("8.8.8.8", ["192.168.0.0/16"], False),
            ("172.16.0.1", ["172.16.0.0/12"], True),
            ("172.31.255.255", ["172.16.0.0/12"], True),
            ("172.32.0.1", ["172.16.0.0/12"], False),
            ("127.0.0.1", ["127.0.0.0/8"], True),
            ("192.168.1.1", ["10.0.0.0/8", "192.168.0.0/16"], True),
        ],
    )
    def test_target_in_cidrs(self, target, cidrs, expected):
        """Vérifie si une IP est dans un ou plusieurs CIDRs."""
        assert target_in_cidrs(target, cidrs) == expected

    @pytest.mark.unit
    def test_invalid_ip_returns_false(self):
        """Une IP invalide doit retourner False."""
        assert target_in_cidrs("not-an-ip", ["10.0.0.0/8"]) is False

    @pytest.mark.unit
    def test_empty_cidrs_returns_false(self):
        """Une liste vide de CIDRs doit retourner False."""
        assert target_in_cidrs("10.0.0.1", []) is False

    @pytest.mark.unit
    def test_invalid_cidr_ignored(self):
        """Un CIDR invalide doit être ignoré."""
        assert target_in_cidrs("10.0.0.1", ["invalid-cidr", "10.0.0.0/8"]) is True

    @pytest.mark.unit
    def test_ipv6_support(self):
        """Les adresses IPv6 doivent être supportées."""
        assert target_in_cidrs("::1", ["::1/128"]) is True
        assert target_in_cidrs("::2", ["::1/128"]) is False
        assert target_in_cidrs("fe80::1", ["fe80::/10"]) is True


class TestAllTargetsAuthorized:
    """Tests pour all_targets_authorized : validation de liste de cibles."""

    @pytest.mark.unit
    def test_all_authorized(self):
        """Toutes les cibles dans le scope doivent retourner True."""
        assert all_targets_authorized(
            ["192.168.1.1", "192.168.1.2"],
            ["192.168.0.0/16"],
        ) is True

    @pytest.mark.unit
    def test_one_not_authorized(self):
        """Si une cible est hors scope, retourner False."""
        assert all_targets_authorized(
            ["192.168.1.1", "8.8.8.8"],
            ["192.168.0.0/16"],
        ) is False

    @pytest.mark.unit
    def test_empty_targets(self):
        """Une liste vide de cibles doit retourner True."""
        assert all_targets_authorized([], ["10.0.0.0/8"]) is True

    @pytest.mark.unit
    def test_multiple_cidrs(self):
        """Plusieurs CIDRs doivent être supportés."""
        assert all_targets_authorized(
            ["10.0.0.1", "192.168.1.1"],
            ["10.0.0.0/8", "192.168.0.0/16"],
        ) is True
