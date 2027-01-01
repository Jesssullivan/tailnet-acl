"""Founders role contract (TIN-8604).

tag:founder marks a founder's own device. autogroup:admin alone owns it.
The default is no access: the tag is a source only in FOUNDER_GRANTS, and
it is never a destination, owner, node attribute target, auto approver or
host alias. The repository is public, so no founder address appears here
or in the policy.

Founder rows sit after every operator row. The compiled policy with every
founder row removed is pinned by digest, so a change to any operator row
fails here until the same diff updates OPERATOR_BASELINE_SHA256.
"""

import ipaddress
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from policy_source import canonical_digest, compile_revision, head_revision

FOUNDER = "tag:founder"

# Each resource a founder device may reach, and its tcp ports. A row here
# and a grant in fragments/founders.dhall are the only way to widen it.
FOUNDER_RESOURCES: dict = {}

# The exact compiled founder grants, in policy order.
FOUNDER_GRANTS: list = []

# The exact founder rows in the policy tests list, in policy order.
# tests/test_policy_contract.py splices this list into its whole-list pin.
FOUNDER_POLICY_TESTS: list = []

# Operator SSH rows that name a founder resource as a destination only, to
# manage its host. Empty until a founder resource exists.
FOUNDER_OPERATOR_SSH: list = []

# sha256 of the canonical compiled policy with every founder row removed.
# Computed from main at e43b2adeab01a7c61c21227176fb17c29eeb0d93, where no
# founder row exists, and recomputed for the two TIN-5125 failover rows
# (relay-1 to tinyland-blahaj-dr-mail on 10024, tag:gcp-cold to honey on 25),
# and again for the TIN-5125 row from honey and bumble to tag:gf-developer
# on 443, for the two TIN-5125 witness rows from relay-1 to the database tags
# on 5432, for the two TIN-5125 rows from those tags to tag:gcp-cold on
# 5432, and for staff sign-in and the three databases on tag:pg-apps
# (TIN-5125), with:
#   python3 -c 'import sys; sys.path.insert(0, "scripts");
#     from policy_source import canonical_digest, compile_revision;
#     print(canonical_digest(compile_revision("<revision>")))'
# A pull request that changes an operator row updates this value in the
# same diff, so the change is in view.
OPERATOR_BASELINE_SHA256 = "6adf6bddf9c25b4c468988a1e664372302ab3960d25d8fe1e93d886fc677b88d"

# Sources that would match a founder device without naming the tag.
WIDE_SOURCES = {
    "*", "autogroup:member", "autogroup:members", "autogroup:shared",
    "autogroup:tagged", "autogroup:self", "autogroup:danger-all",
}
TAILNET_RANGES = tuple(
    ipaddress.ip_network(n) for n in ("100.64.0.0/10", "fd7a:115c:a1e0::/48")
)


def _base(entry: str) -> str:
    return entry.rsplit(":", 1)[0] if entry.count(":") > 1 else entry


def _is_wide(src: str) -> bool:
    if src in WIDE_SOURCES or "*" in src:
        return True
    if "/" not in src:
        return False
    try:
        net = ipaddress.ip_network(src, strict=False)
    except ValueError:
        return False
    if net.num_addresses == 1:
        return False
    return any(net.version == t.version and net.overlaps(t) for t in TAILNET_RANGES)


def _names_founder(entry: str) -> bool:
    return _base(entry) == FOUNDER or _base(entry).startswith("tag:founder-")


def _strip(policy: dict) -> dict:
    stripped = dict(policy)
    stripped["tagOwners"] = {
        tag: owners for tag, owners in policy["tagOwners"].items() if not _names_founder(tag)
    }
    stripped["grants"] = [row for row in policy["grants"] if row not in FOUNDER_GRANTS]
    stripped["ssh"] = [row for row in policy["ssh"] if row not in FOUNDER_OPERATOR_SSH]
    stripped["tests"] = [row for row in policy["tests"] if row not in FOUNDER_POLICY_TESTS]
    return stripped


def _tail(rows: list, n: int) -> list:
    return rows[len(rows) - n:]


class FoundersContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = compile_revision(head_revision())

    def test_operator_rows_match_the_pinned_baseline(self) -> None:
        self.assertEqual(canonical_digest(_strip(self.policy)), OPERATOR_BASELINE_SHA256)

    def test_founder_rows_sit_last(self) -> None:
        self.assertEqual(_tail(self.policy["grants"], len(FOUNDER_GRANTS)), FOUNDER_GRANTS)
        self.assertEqual(_tail(self.policy["tests"], len(FOUNDER_POLICY_TESTS)), FOUNDER_POLICY_TESTS)

    def test_founder_tag_is_owned_by_admins_alone_and_owns_nothing(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(owners[FOUNDER], ["autogroup:admin"])
        for tag, who in owners.items():
            self.assertFalse(any(_names_founder(w) for w in who), tag)
        for tag in FOUNDER_RESOURCES:
            self.assertEqual(owners[tag], ["autogroup:admin"], tag)

    def test_a_founder_device_matches_only_the_founder_grants(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            matched = [
                row for row in self.policy[surface]
                if FOUNDER in row["src"] or any(_is_wide(s) for s in row["src"])
            ]
            expected = FOUNDER_GRANTS if surface == "grants" else []
            self.assertEqual(matched, expected, surface)

    def test_founder_grants_reach_only_named_resources_on_named_ports(self) -> None:
        for row in FOUNDER_GRANTS:
            self.assertEqual(row["src"], [FOUNDER], row)
            self.assertNotIn("app", row)
            for dst in row["dst"]:
                self.assertIn(dst, FOUNDER_RESOURCES, row)
            for ip in row["ip"]:
                self.assertTrue(ip.startswith("tcp:"), row)
                self.assertNotIn("*", ip, row)
                for dst in row["dst"]:
                    self.assertIn(ip[len("tcp:"):], FOUNDER_RESOURCES[dst], row)

    def test_founder_resources_are_founder_tags_only(self) -> None:
        for tag in FOUNDER_RESOURCES:
            self.assertTrue(tag.startswith("tag:founder-"), tag)
            self.assertNotIn(tag, self.policy["hosts"])
            self.assertNotIn("/", tag)

    def test_founder_tag_is_never_a_destination_or_target(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for row in self.policy[surface]:
                self.assertNotIn(FOUNDER, {_base(d) for d in row["dst"]}, (surface, row))
        for row in self.policy["nodeAttrs"]:
            self.assertFalse(any(_names_founder(t) for t in row["target"]), row)
        approvers = self.policy["autoApprovers"]
        self.assertFalse(any(_names_founder(t) for t in approvers["exitNode"]))
        for section in ("routes", "services"):
            for tags in approvers.get(section, {}).values():
                self.assertFalse(any(_names_founder(t) for t in tags), section)
        self.assertFalse(any(_names_founder(h) for h in self.policy["hosts"]))

    def test_no_node_attr_targets_a_wide_set(self) -> None:
        # A node attribute such as funnel on a wide target would also apply
        # to a founder device without naming the tag.
        for row in self.policy["nodeAttrs"]:
            self.assertFalse(any(_is_wide(t) for t in row["target"]), row)

    def test_founder_names_appear_only_in_founder_rows(self) -> None:
        rows = [
            row for surface in ("acls", "grants", "ssh") for row in self.policy[surface]
            if any(_names_founder(e) for e in list(row["src"]) + list(row["dst"]))
        ]
        self.assertEqual(rows, FOUNDER_GRANTS + FOUNDER_OPERATOR_SSH)
        for group, members in self.policy["groups"].items():
            self.assertFalse(any(_names_founder(m) for m in members), group)

    def test_policy_tests_name_a_founder_only_in_founder_rows(self) -> None:
        founder_tests = [
            row for row in self.policy["tests"]
            if _names_founder(row["src"])
            or any(_names_founder(e) for e in row["accept"] + row["deny"])
        ]
        self.assertEqual(founder_tests, FOUNDER_POLICY_TESTS)
        for row in self.policy["sshTests"]:
            self.assertFalse(_names_founder(row["src"]), row)

    def test_no_founder_group_exists(self) -> None:
        self.assertFalse([g for g in self.policy["groups"] if "founder" in g])

    def test_founder_fragment_holds_no_address(self) -> None:
        # The repository is public. A founder is never named by address.
        self.assertNotIn("@", (ROOT / "fragments" / "founders.dhall").read_text())


if __name__ == "__main__":
    unittest.main()
