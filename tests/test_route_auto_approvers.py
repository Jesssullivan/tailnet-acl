"""192.168 route auto-approval stays exact (Linear TIN-5125, Jess 3b0a2687 row 3).

On 2026-12-07 sting advertised 192.168.70.12/32. The old 192.168.0.0/16 key
auto-approved it, honey routed sting's LAN address into tailscale0 and etcd
lost its leader (TIN-5125 ef553466). A key also approves every smaller prefix
inside it, so these tests refuse any key that would let a voter LAN address
be approved on its own.
"""

import ipaddress
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from policy_source import compile_revision, head_revision


LAN = ipaddress.ip_network("192.168.0.0/16")
VOTER_LAN = ipaddress.ip_network("192.168.70.0/24")
VOTER_ADDRESSES = ("192.168.70.10", "192.168.70.11", "192.168.70.12")

# The 192.168 routes Tailscale had approved, read 2026-12-09T03:27:15Z:
# crs310 holds all five, honey holds 30, 40 and 70.
EXPECTED_LAN_KEYS = {
    "192.168.10.0/24": ["tag:subnet-router"],
    "192.168.30.0/24": ["tag:subnet-router"],
    "192.168.40.0/24": ["tag:subnet-router"],
    "192.168.50.0/24": ["tag:subnet-router"],
    "192.168.70.0/24": ["tag:subnet-router"],
}

# Voter LAN addresses: honey .10, bumble .11, sting .12. Tags the etcd
# voters carry that are not subnet routers: sting holds
# tag:dollhouse and tag:k8s; bumble holds tag:dollhouse.
VOTER_ONLY_TAGS = ("tag:dollhouse", "tag:k8s")

# The only 10.x keys (TIN-5125, Jess 246534f3 row 7). honey-cluster holds
# both routes, read 2026-12-09T19:53:26Z. The old 10.0.0.0/8 key is gone.
TEN = ipaddress.ip_network("10.0.0.0/8")
EXPECTED_TEN_KEYS = {
    "10.244.0.0/16": ["tag:k8s-operator"],
    "10.245.0.0/16": ["tag:k8s-operator"],
}


class RouteAutoApproverTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.routes = compile_revision(head_revision())["autoApprovers"]["routes"]

    def _lan_keys(self):
        out = {}
        for key, approvers in self.routes.items():
            net = ipaddress.ip_network(key)
            if net.version == 4 and net.overlaps(LAN):
                out[key] = approvers
        return out

    def test_no_route_key_is_a_host_route(self) -> None:
        for key in self.routes:
            net = ipaddress.ip_network(key)
            self.assertLess(net.prefixlen, net.max_prefixlen, key)

    def test_lan_keys_are_exactly_the_approved_slash_24s(self) -> None:
        self.assertEqual(self._lan_keys(), EXPECTED_LAN_KEYS)

    def test_no_lan_key_is_wider_than_a_slash_24(self) -> None:
        for key in self._lan_keys():
            self.assertEqual(ipaddress.ip_network(key).prefixlen, 24, key)

    def test_voter_lan_has_only_the_slash_24_key(self) -> None:
        inside = [
            key for key in self.routes
            if ipaddress.ip_network(key).version == 4
            and ipaddress.ip_network(key).overlaps(VOTER_LAN)
        ]
        self.assertEqual(inside, ["192.168.70.0/24"])

    def test_voter_tags_approve_no_lan_route(self) -> None:
        for key, approvers in self._lan_keys().items():
            for tag in VOTER_ONLY_TAGS:
                self.assertNotIn(tag, approvers, key)

    def test_no_key_names_a_voter_address_alone(self) -> None:
        for address in VOTER_ADDRESSES:
            ip = ipaddress.ip_address(address)
            for key in self.routes:
                net = ipaddress.ip_network(key)
                if net.version == 4 and ip in net:
                    self.assertEqual(key, "192.168.70.0/24", (address, key))

    def test_ten_keys_are_exactly_the_cluster_ranges(self) -> None:
        ten = {key: approvers for key, approvers in self.routes.items()
               if ipaddress.ip_network(key).version == 4 and ipaddress.ip_network(key).overlaps(TEN)}
        self.assertEqual(ten, EXPECTED_TEN_KEYS)

    def test_voter_tags_approve_no_route_at_all(self) -> None:
        for key, approvers in self.routes.items():
            for tag in VOTER_ONLY_TAGS:
                self.assertNotIn(tag, approvers, key)

    def test_no_route_key_is_wider_than_a_slash_16(self) -> None:
        for key in self.routes:
            self.assertGreaterEqual(ipaddress.ip_network(key).prefixlen, 16, key)


if __name__ == "__main__":
    unittest.main()
