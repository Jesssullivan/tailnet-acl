"""Route audit refuses voter-LAN sub-prefixes and unlisted routes (Linear TIN-5125).

Tailscale auto-approvers have no exact-match form, so scripts/route_audit.py
reads approved routes live. These tests pin its rules offline.
"""

import io
import ipaddress
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import policy_ci  # noqa: E402
import route_audit  # noqa: E402
from policy_source import PolicyError  # noqa: E402

ALLOWED, VOTER_LAN = route_audit.load_allowlist()


def device(host, routes, tags=("tag:subnet-router",)):
    return {"hostname": host, "tags": list(tags), "advertisedRoutes": list(routes), "enabledRoutes": list(routes)}


LIVE = [
    device("crs310", ["192.168.10.0/24", "192.168.30.0/24", "192.168.40.0/24", "192.168.50.0/24", "192.168.70.0/24"]),
    device("honey", ["192.168.30.0/24", "192.168.40.0/24", "192.168.70.0/24"]),
    device("honey-cluster", ["10.244.0.0/16", "10.245.0.0/16"], ("tag:k8s-operator",)),
    device("tinyland-civo-dev", [], ("tag:k8s-operator",)),
    device("mbp-13", []),
]


def rules(findings):
    return sorted((f["host"], f["prefix"], f["rule"]) for f in findings)


class AllowlistTest(unittest.TestCase):
    def test_allowlist_is_the_live_read_of_2026_12_09(self):
        self.assertEqual(ALLOWED, {
            "crs310": {"192.168.10.0/24", "192.168.30.0/24", "192.168.40.0/24", "192.168.50.0/24", "192.168.70.0/24"},
            "honey": {"192.168.30.0/24", "192.168.40.0/24", "192.168.70.0/24"},
            "honey-cluster": {"10.244.0.0/16", "10.245.0.0/16"},
        })
        self.assertEqual(VOTER_LAN, ipaddress.ip_network("192.168.70.0/24"))

    def test_allowlist_holds_no_host_route_and_only_the_voter_slash_24(self):
        for host, prefixes in ALLOWED.items():
            for prefix in prefixes:
                net = ipaddress.ip_network(prefix)
                self.assertLess(net.prefixlen, net.max_prefixlen, (host, prefix))
                if net.overlaps(VOTER_LAN):
                    self.assertEqual(net, VOTER_LAN, (host, prefix))


class AuditRuleTest(unittest.TestCase):
    def test_live_shape_passes(self):
        self.assertEqual(route_audit.audit(LIVE, ALLOWED, VOTER_LAN), [])

    def test_voter_slash_32_on_a_listed_router_fails(self):
        devices = LIVE[:1] + [device("honey", ["192.168.30.0/24", "192.168.40.0/24", "192.168.70.0/24", "192.168.70.12/32"])] + LIVE[2:]
        self.assertEqual(rules(route_audit.audit(devices, ALLOWED, VOTER_LAN)), [
            ("honey", "192.168.70.12/32", "host route approved"),
            ("honey", "192.168.70.12/32", "route inside the voter LAN"),
            ("honey", "192.168.70.12/32", "route not in approved-routes.json"),
        ])

    def test_voter_slash_25_fails(self):
        devices = LIVE + [device("glinet-be9300-01", ["192.168.70.0/25"])]
        found = rules(route_audit.audit(devices, ALLOWED, VOTER_LAN))
        self.assertIn(("glinet-be9300-01", "192.168.70.0/25", "route inside the voter LAN"), found)

    def test_voter_slash_24_on_an_unlisted_host_fails(self):
        devices = LIVE + [device("sting", ["192.168.70.0/24"], ("tag:dollhouse", "tag:k8s"))]
        found = rules(route_audit.audit(devices, ALLOWED, VOTER_LAN))
        self.assertIn(("sting", "192.168.70.0/24", "route inside the voter LAN"), found)
        self.assertIn(("sting", "192.168.70.0/24", "route not in approved-routes.json"), found)

    def test_pod_range_sub_prefix_fails(self):
        devices = LIVE + [device("github-runner", ["10.244.3.0/24"], ("tag:k8s-operator",))]
        self.assertEqual(rules(route_audit.audit(devices, ALLOWED, VOTER_LAN)),
                         [("github-runner", "10.244.3.0/24", "route not in approved-routes.json")])

    def test_ipv6_host_route_fails(self):
        devices = LIVE + [device("crs310", ["fd00::1/128"])]
        found = rules(route_audit.audit(devices, ALLOWED, VOTER_LAN))
        self.assertIn(("crs310", "fd00::1/128", "host route approved"), found)

    def test_duplicate_hostname_holding_routes_fails(self):
        devices = LIVE + [device("honey", ["192.168.30.0/24"])]
        found = rules(route_audit.audit(devices, ALLOWED, VOTER_LAN))
        self.assertIn(("honey", "", "hostname holds routes on more than one device"), found)

    def test_exit_route_needs_the_exit_tag(self):
        ok = LIVE + [device("exit-1", ["0.0.0.0/0", "::/0"], ("tag:exit-node",))]
        self.assertEqual(route_audit.audit(ok, ALLOWED, VOTER_LAN), [])
        bad = LIVE + [device("laptop", ["0.0.0.0/0"], ("tag:dollhouse",))]
        self.assertEqual(rules(route_audit.audit(bad, ALLOWED, VOTER_LAN)),
                         [("laptop", "0.0.0.0/0", "exit route without tag:exit-node")])

    def test_advertised_but_unapproved_routes_pass(self):
        devices = LIVE + [{"hostname": "blahaj-doks-router", "tags": ["tag:tsidp"],
                           "advertisedRoutes": ["10.43.0.0/16", "10.244.0.0/16"], "enabledRoutes": []}]
        self.assertEqual(route_audit.audit(devices, ALLOWED, VOTER_LAN), [])


class RunTest(unittest.TestCase):
    def test_run_raises_on_findings_and_reports_them(self):
        devices = LIVE + [device("honey", ["192.168.70.11/32"])]
        out = io.StringIO()
        with mock.patch.object(route_audit, "fetch_devices", return_value=devices):
            with self.assertRaises(PolicyError):
                route_audit.run("fixture-token", out=out)
        summary = json.loads(out.getvalue().splitlines()[0])
        self.assertTrue(summary["findings"])
        self.assertNotIn("fixture-token", out.getvalue())

    def test_run_passes_on_live_shape(self):
        out = io.StringIO()
        with mock.patch.object(route_audit, "fetch_devices", return_value=LIVE):
            route_audit.run("fixture-token", out=out)
        self.assertIn("Route audit passed", out.getvalue())

    def test_oauth_stdin_requests_only_core_read(self):
        sent = {}
        def fake(request, **_kwargs):
            sent["data"] = request.data.decode()
            return 200, b'{"access_token":"fixture"}', ""
        with mock.patch.object(route_audit, "request_bytes", side_effect=fake):
            token = route_audit.oauth_read_token(io.StringIO('{"client_id":"id-1","client_secret":"s-1"}'))
        self.assertEqual(token, "fixture")
        self.assertIn("scope=devices%3Acore%3Aread", sent["data"])


class DriverTest(unittest.TestCase):
    def test_writer_audits_routes_after_promote(self):
        order = []
        with mock.patch.object(policy_ci, "trusted_context", return_value=("a" * 40, "b" * 40)), \
                mock.patch.object(policy_ci, "_run"), \
                mock.patch.object(policy_ci, "compile_revision", side_effect=[{"acls": []}, {"acls": [1]}]), \
                mock.patch.object(policy_ci, "resolve_oidc", return_value="w"), \
                mock.patch.object(policy_ci, "promote", side_effect=lambda *a: order.append("promote")), \
                mock.patch.object(policy_ci, "audit_routes", side_effect=lambda b: order.append("audit:" + b)):
            policy_ci.run("writer")
        self.assertEqual(order, ["promote", "audit:w"])

    def test_auditor_never_compiles_reads_policy_or_promotes(self):
        with mock.patch.object(policy_ci, "trusted_context", return_value=("a" * 40, "a" * 40)), \
                mock.patch.object(policy_ci, "_run") as fetch, \
                mock.patch.object(policy_ci, "compile_revision") as compile_, \
                mock.patch.object(policy_ci, "resolve_oidc", return_value="r") as auth, \
                mock.patch.object(policy_ci, "fetch_live_acl") as acl, \
                mock.patch.object(policy_ci, "promote") as promote, \
                mock.patch.object(policy_ci, "audit_routes") as audit:
            policy_ci.run("auditor")
        auth.assert_called_once_with("auditor")
        audit.assert_called_once_with("r")
        for unused in (fetch, compile_, acl, promote):
            unused.assert_not_called()


class WorkflowTest(unittest.TestCase):
    def test_route_audit_workflow_is_scheduled_read_only_and_pinned(self):
        text = (ROOT / ".github/workflows/route-audit.yml").read_text()
        self.assertIn("schedule:", text)
        self.assertNotIn("pull_request", text)
        self.assertIn("scripts/policy_ci.py auditor", text)
        self.assertIn("vars.TS_POLICY_AUDITOR_CLIENT_ID", text)
        for forbidden in ("secrets.", "policy_file", "upload-artifact", "contents: write"):
            self.assertNotIn(forbidden, text)
        self.assertLess(text.index("    if:"), text.index("      id-token: write"))

    def test_auditor_identity_is_core_read_only_on_schedule(self):
        from oidc_identity import load_manifest
        identities, _digest = load_manifest()
        auditor = identities["auditor"]
        self.assertEqual(auditor["scopes"], ["devices:core:read"])
        self.assertEqual(auditor["customClaimRules"]["event_name"], "schedule")
        self.assertTrue(auditor["customClaimRules"]["workflow_ref"].endswith("/route-audit.yml@refs/heads/main"))


if __name__ == "__main__":
    unittest.main()
