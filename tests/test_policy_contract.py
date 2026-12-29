import ipaddress
import json
import unittest
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
from policy_source import compile_revision, head_revision
from test_founders_contract import FOUNDER_POLICY_TESTS


class PolicyContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = compile_revision(head_revision())

    def test_anonymous_gateway_is_a_separate_internet_only_identity(self) -> None:
        tag = "tag:anon-gateway"
        self.assertEqual(self.policy["tagOwners"][tag], ["autogroup:admin"])
        self.assertEqual(
            [row for row in self.policy["nodeAttrs"] if "mullvad" in row["attr"]],
            [{"target": [tag], "attr": ["mullvad"]}],
        )
        self.assertEqual(
            [row for row in self.policy["acls"] if tag in row["src"]],
            [{"action": "accept", "src": [tag], "dst": ["autogroup:internet:*"]}],
        )
        self.assertFalse(any(tag in row["src"] for row in self.policy["grants"]))
        self.assertFalse(any(tag in row["src"] or tag in row["dst"] for row in self.policy["ssh"]))
        self.assertNotIn(tag, self.policy["autoApprovers"]["exitNode"])
        self.assertFalse(any(tag in tags for tags in self.policy["autoApprovers"]["routes"].values()))
        # Additive policy has no deny override. Universal source rules would
        # silently grant this newly tagged node access beyond its explicit ACL.
        universal = {"*", "autogroup:tagged", "0.0.0.0/0", "::/0", "100.64.0.0/10"}
        for row in self.policy["acls"] + self.policy["grants"]:
            self.assertFalse(universal.intersection(row["src"]))

    # RemoteJuggler teardown (TIN-6890, SSOT ruling J70, Jess 2026-10-22).
    # rj-gateway and setec are retired: no tag, rule, grant or capability may
    # name them, and nothing may hold the tailscale.com/cap/secrets grant they
    # used. tag:ci-agent stays (the Aperture ai:* row and observability grants
    # still list it), but its RemoteJuggler-era reach is gone: no dev/k8s reach
    # and no autogroup:internet egress.
    RJ_TAGS = ("tag:rj-gateway", "tag:setec")

    def test_remotejuggler_tags_are_gone(self) -> None:
        for tag in self.RJ_TAGS:
            self.assertNotIn(tag, self.policy["tagOwners"])
            self.assertNotIn(tag, json.dumps(self.policy))

    def test_remotejuggler_caps_are_gone(self) -> None:
        for row in self.policy["grants"]:
            app = row.get("app", {})
            self.assertNotIn("tinyland.dev/cap/rj-gateway", app)
            self.assertNotIn("tailscale.com/cap/secrets", app)

    def test_ci_agent_has_no_acl_reach_or_internet_egress(self) -> None:
        tag = "tag:ci-agent"
        self.assertEqual(
            self.policy["tagOwners"][tag], ["autogroup:admin", "group:dollhouse-admins"]
        )
        for row in self.policy["acls"]:
            if tag in row["src"]:
                self.assertEqual(row["dst"], ["ai:*"])
        for row in self.policy["grants"]:
            if tag in row["src"]:
                self.assertNotIn("autogroup:internet", row["dst"])
                self.assertNotIn("app", row)

    # gftb-probe (operator rulings 2026-10-03; lab design
    # docs/operations/TAILNET_MEMBERSHIP_DETECTION_DESIGN_2026-10-03.md, 3.5):
    # the public greatfallstoolbus.org bundle image-probes this node to learn
    # "is this browser in the GFTB QA group". Ruling, verbatim: "this is the
    # intent; I can add users to the qa tag as needed." So the yes set is one
    # group, group:gftb-qa, and the node stays inbound-only on tcp:443 with no
    # Funnel. (A Funnelled probe would still answer no, since Funnel requests
    # carry no user login; Funnel would make the node internet-reachable.)
    PROBE = "tag:gftb-probe"
    PROBE_CAP = "greatfallstoolbus.org/cap/gftb-probe"
    QA = "group:gftb-qa"

    def test_gftb_qa_group_starts_with_the_operator_only(self) -> None:
        self.assertEqual(
            self.policy["groups"][self.QA], ["jsullivan2@gmail.com", "jess@sulliwood.org"]
        )

    NEO = "tinyland-neo"
    NEO_LOGIN = "jess@sulliwood.org"

    def test_gftb_probe_is_inbound_only_on_443_for_the_qa_group_and_neo(self) -> None:
        # Operator ruling 2026-10-05 (TIN-5371): the primary identity machine
        # carries the QA identity in policy, as a capability parameter, because
        # a tagged device has no user for Serve to forward.
        tag = self.PROBE
        mentions = [
            row for row in self.policy["acls"] + self.policy["grants"]
            if any(tag in entry for entry in row["src"] + row["dst"])
        ]
        self.assertEqual(
            mentions,
            [
                {
                    "src": [self.QA],
                    "dst": [tag],
                    "ip": ["tcp:443"],
                    "app": {self.PROBE_CAP: [{"gftb_qa": True}]},
                },
                {
                    "src": [self.NEO],
                    "dst": [tag],
                    "ip": ["tcp:443"],
                    "app": {self.PROBE_CAP: [{"gftb_qa": True, "user": self.NEO_LOGIN}]},
                },
            ],
        )
        # The probe capability has exactly two holders: the group and neo.
        holders = [row for row in self.policy["grants"] if self.PROBE_CAP in row.get("app", {})]
        self.assertEqual(holders, mentions)
        self.assertEqual(self.policy["hosts"][self.NEO], "100.67.93.34")
        params = holders[1]["app"][self.PROBE_CAP]
        self.assertEqual(len(params), 1)
        self.assertIsInstance(params[0]["user"], str)
        self.assertEqual(len(params[0]["user"].split()), 1)
        self.assertEqual(self.policy["groups"][self.QA].count(params[0]["user"]), 1)
        self.assertNotIn("tag:qa", [s for row in holders for s in row["src"]])
        self.assertFalse(any(tag in row["target"] for row in self.policy["nodeAttrs"]))
        self.assertFalse(any(tag in row["src"] or tag in row["dst"] for row in self.policy["ssh"]))
        self.assertNotIn(tag, self.policy["autoApprovers"]["exitNode"])
        self.assertFalse(any(tag in tags for tags in self.policy["autoApprovers"]["routes"].values()))

    def test_gftb_probe_owners_and_no_second_tag(self) -> None:
        """A tag:gftb-probe node must never also carry a Funnel or broad tag.

        Policy cannot forbid a device from holding two tags. It can make that
        hard: (1) only autogroup:admin owns tag:gftb-probe, so no non-admin
        user and no tagged device (tag:tag-authority included) can mint it,
        alone or next to another tag; (2) tag:gftb-probe owns no tag, so the
        probe node itself cannot advertise a second one; (3) the tag is never
        a Funnel target, a source, an SSH party or an auto-approver. An admin
        could still add a tag by hand in the console; the host-side guard in
        xoxd-ai/lab (backend.py node_state, serve.sh) refuses to answer yes
        and resets serve unless Self.Tags is exactly ["tag:gftb-probe"].
        """
        tag = self.PROBE
        owners = self.policy["tagOwners"]
        self.assertEqual(owners[tag], ["autogroup:admin"])
        self.assertFalse(
            [other for other, who in owners.items() if tag in who],
            "tag:gftb-probe must own no tag, or the probe node could advertise it",
        )
        funnel = {t for row in self.policy["nodeAttrs"] if "funnel" in row["attr"] for t in row["target"]}
        sources = {
            s for row in self.policy["acls"] + self.policy["grants"] for s in row["src"] if s.startswith("tag:")
        }
        ssh_parties = {
            p for row in self.policy["ssh"] for p in row["src"] + row["dst"] if p.startswith("tag:")
        }
        risky = funnel | sources | ssh_parties
        self.assertIn("tag:dollhouse", risky)
        self.assertNotIn(tag, risky)
        for other in sorted(risky):
            self.assertNotIn(tag, owners.get(other, []), other)

    def test_nothing_wider_than_the_one_grant_reaches_gftb_probe(self) -> None:
        tag = self.PROBE
        universal = {"*", "autogroup:tagged", "0.0.0.0/0", "::/0", "100.64.0.0/10"}
        for row in self.policy["acls"]:
            self.assertFalse(universal.intersection(dst.rsplit(":", 1)[0] for dst in row["dst"]))
        for row in self.policy["grants"]:
            self.assertFalse(universal.intersection(row["dst"]))
        # A narrower CGNAT CIDR or a hosts alias could still reach the probe
        # node's address. Every tailnet-range destination must be exactly one
        # named host address from the hosts map.
        hosts = self.policy["hosts"]
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        named = set()
        for name, value in hosts.items():
            net = ipaddress.ip_network(value, strict=False)
            if net.version == 4 and net.overlaps(cgnat):
                self.assertEqual(net.prefixlen, 32, name)
                named.add(net)
        dsts = [dst.rsplit(":", 1)[0] for row in self.policy["acls"] for dst in row["dst"]]
        dsts += [dst for row in self.policy["grants"] for dst in row["dst"]]
        for dst in dsts:
            target = hosts.get(dst, dst)
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                continue  # a tag, group, autogroup or service name
            if net.version == 4 and net.overlaps(cgnat):
                self.assertIn(net, named, dst)
        self.assertNotIn(tag, hosts)

    def test_kubernetes_operator_owns_mcp_proxy_tag(self) -> None:
        owners = self.policy["tagOwners"]["tag:mcp-proxy"]
        self.assertIn("tag:k8s-operator", owners)

    def test_honey_and_bumble_mcp_access_is_tcp_only_and_tag_scoped(self) -> None:
        # Operator ruling 2026-10-28 (TIN-4655): bumble joins honey on the
        # switchboard broker proxy, tag:mcp-proxy tcp:8080. bumble carries
        # tag:dollhouse only, so it is named by alias. sting is not added.
        self.assertEqual(self.policy["grants"].count(self.MCP_PROXY_8080_GRANT), 1)
        self.assertNotIn("tinyland-sting", self.MCP_PROXY_8080_GRANT["src"])

    def test_honey_interim_mcp_proxy_host_grant_is_exact(self) -> None:
        # lab TIN-4415 (2026-09-19): the five mcp-services proxies carry
        # tag:k8s only (blahaj never applied tag:mcp-proxy), so the tag-scoped
        # grant above matches nothing live. This host-alias grant is the
        # interim; it names exactly the five proxies and tcp/8080, nothing
        # wider, and is retired with them once the tag is applied.
        aliases = [
            "tinyland-mcp-arxiv",
            "tinyland-mcp-duckduckgo",
            "tinyland-mcp-fetch",
            "tinyland-mcp-paper-search",
            "tinyland-mcp-wikipedia",
        ]
        for alias in aliases:
            self.assertIn(alias, self.policy["hosts"])
        expected = {"src": ["tinyland-honey"], "dst": aliases, "ip": ["tcp:8080"]}
        self.assertEqual(self.policy["grants"].count(expected), 1)

    def test_honey_does_not_receive_broad_kubernetes_acl_access(self) -> None:
        broad_rule = {
            "action": "accept",
            "src": ["tinyland-honey"],
            "dst": ["tag:k8s:8080"],
        }
        self.assertNotIn(broad_rule, self.policy["acls"])

    def test_dollhouse_reaches_k8s_https_443_only_for_loki_push_r_w52(self) -> None:
        # R-W52 (TIN-5694, TIN-5150, blahaj #2088): tag:dollhouse nodes (honey)
        # reach HTTPS services on tag:k8s, e.g. loki-push.taila4c78d.ts.net.
        rule = {"action": "accept", "src": ["tag:dollhouse"], "dst": ["tag:k8s:443"]}
        self.assertEqual(self.policy["acls"].count(rule), 1)

    # TIN-7503: an edge Service on tailscale.com/expose has no status address
    # for kube-proxy to capture, so node hosts and pods cross the tailnet to it.
    # The exact-list test below keeps these four rows in the policy. The deny
    # lists repeat tag:sip-relay flows, because every row needs a non-empty deny.
    NODE_EDGE_POLICY_TESTS = [
        {"src": "tag:k8s", "proto": "tcp", "accept": ["tag:k8s:443"],
         "deny": ["tag:sip-relay:22", "tag:sip-relay:9100"]},
        {"src": "tag:dollhouse", "proto": "tcp", "accept": ["tag:k8s:443"],
         "deny": ["tag:sip-relay:22", "tag:sip-relay:9100"]},
        {"src": "tinyland-sting", "proto": "tcp", "accept": ["tag:k8s:443"],
         "deny": ["tag:sip-relay:9100", "tag:sip-relay:80", "tag:sip-relay:443",
                  "tag:sip-relay:5060", "tag:sip-relay:5061"]},
        {"src": "tinyland-honey", "proto": "tcp", "accept": ["tag:k8s:443"],
         "deny": ["tag:sip-relay:22", "tag:sip-relay:9100"]},
    ]

    # LiveKit media from honey (Linear TIN-7394). One grant, honey alone to
    # tag:k8s on tcp:7881 and udp:50000-50031. The denials name
    # tinyland-loki-push, a tag:k8s device outside tag:dollhouse, because
    # sting carries both tags and the dollhouse mesh admits every port on it.
    LIVEKIT_MEDIA_GRANT = {
        "src": ["tinyland-honey"],
        "dst": ["tag:k8s"],
        "ip": ["tcp:7881", "udp:50000-50031"],
    }
    LIVEKIT_MEDIA_POLICY_TESTS = [
        {"src": "tinyland-honey", "proto": "tcp", "accept": ["tag:k8s:7881"],
         "deny": ["tinyland-loki-push:22", "tinyland-loki-push:7880", "tinyland-loki-push:8080",
                  "tinyland-loki-push:50000", "tinyland-loki-push:50032"]},
        {"src": "tinyland-honey", "proto": "udp", "accept": ["tag:k8s:50000", "tag:k8s:50031"],
         "deny": ["tinyland-loki-push:7881", "tinyland-loki-push:49999", "tinyland-loki-push:50032"]},
        {"src": "tinyland-bumble", "proto": "tcp", "accept": ["tag:k8s:443"],
         "deny": ["tinyland-loki-push:7881"]},
        {"src": "tinyland-bumble", "proto": "udp", "accept": ["tag:k8s:443"],
         "deny": ["tinyland-loki-push:50000", "tinyland-loki-push:50031"]},
        {"src": "tag:dollhouse", "proto": "tcp", "accept": ["tag:k8s:443"],
         "deny": ["tinyland-loki-push:7881"]},
        {"src": "tag:dollhouse", "proto": "udp", "accept": ["tag:k8s:443"],
         "deny": ["tinyland-loki-push:50000", "tinyland-loki-push:50031"]},
    ]
    # The names each device answers to, from the tags this repository states:
    # policy.dhall gives honey tag:subnet-router, and bumble carries
    # tag:dollhouse only.
    LIVEKIT_MEDIA_NAMES = {
        "tinyland-honey": {"tinyland-honey", "tag:dollhouse", "tag:subnet-router"},
        "tinyland-bumble": {"tinyland-bumble", "tag:dollhouse"},
        "tag:dollhouse": {"tag:dollhouse"},
        "tinyland-loki-push": {"tinyland-loki-push", "tag:k8s"},
        "tag:k8s": {"tag:k8s"},
    }

    def _livekit_selects(self, selector: str, device: str) -> bool:
        """True when a rule's src or dst selector, with no port, covers the device."""
        names = self.LIVEKIT_MEDIA_NAMES[device]
        if selector in names or selector in ("*", "autogroup:tagged", "autogroup:danger-all"):
            return True
        hosts = self.policy["hosts"]
        try:
            net = ipaddress.ip_network(hosts.get(selector, selector), strict=False)
        except ValueError:
            return False  # another tag, group, autogroup, user or service
        return any(ipaddress.ip_address(hosts[n]) in net for n in names if n in hosts)

    def _livekit_open(self, src: str, dst: str) -> set:
        """Every (protocol, first port, last port) the rules open from src to dst."""
        def span(ports: str) -> tuple:
            if ports == "*":
                return 0, 65535
            first, _, last = ports.partition("-")
            return int(first), int(last or first)

        opened = set()
        for row in self.policy["acls"]:
            if any(self._livekit_selects(s, src) for s in row["src"]):
                for entry in row["dst"]:
                    host, _, ports = entry.rpartition(":")
                    if self._livekit_selects(host, dst):
                        for proto in [row["proto"]] if "proto" in row else ["tcp", "udp"]:
                            for part in ports.split(","):
                                opened.add((proto, *span(part)))
        for row in self.policy["grants"]:
            if any(self._livekit_selects(s, src) for s in row["src"]) and any(
                self._livekit_selects(d, dst) for d in row["dst"]
            ):
                for entry in row.get("ip", []):
                    proto, _, ports = entry.rpartition(":")
                    for name in [proto] if proto else ["tcp", "udp"]:
                        opened.add((name, *span(ports)))
        return opened

    def test_livekit_media_is_the_only_grant_to_tag_k8s(self) -> None:
        self.assertEqual(
            [r for r in self.policy["grants"] if any(self._names_tag("tag:k8s", d) for d in r["dst"])],
            [self.LIVEKIT_MEDIA_GRANT],
        )

    def test_livekit_media_opens_two_port_sets_and_for_honey_alone(self) -> None:
        # On a device that carries tag:k8s alone, honey has what every
        # tag:dollhouse device has, plus the media ports. Bumble has no more
        # than tag:dollhouse, which reaches none of them.
        mesh = self._livekit_open("tag:dollhouse", "tag:k8s")
        self.assertIn(("tcp", 443, 443), mesh)
        self.assertEqual(
            self._livekit_open("tinyland-honey", "tag:k8s") - mesh,
            {("tcp", 7881, 7881), ("udp", 50000, 50031)},
        )
        self.assertEqual(self._livekit_open("tinyland-bumble", "tag:k8s"), mesh)
        for _, first, last in mesh:
            self.assertFalse(first <= 7881 <= last or (first <= 50031 and last >= 50000))

    def test_livekit_media_policy_tests_hold_on_a_device_outside_the_mesh(self) -> None:
        # Tailscale runs the policy tests against the live devices. This runs
        # the same rows over the compiled rules, each protocol on its own.
        for entry in self.LIVEKIT_MEDIA_POLICY_TESTS:
            self.assertIn(entry, self.policy["tests"])
            for verdict in ("accept", "deny"):
                for target in entry[verdict]:
                    host, _, port = target.rpartition(":")
                    reached = any(
                        proto == entry["proto"] and first <= int(port) <= last
                        for proto, first, last in self._livekit_open(entry["src"], host)
                    )
                    self.assertEqual(reached, verdict == "accept", (entry["src"], entry["proto"], target))

    # tag:cade-memory-writer (Linear TIN-7697): the Tailscale Ingress device of
    # the Cade memory writer. The honey operator mints it with this tag alone.
    # One grant on tcp:443 names the four sender hosts by alias. The writer
    # checks each host's own key, so the ACL is the network gate only.
    CADE_MEMORY_WRITER = "tag:cade-memory-writer"
    CADE_MEMORY_WRITER_SENDERS = ["tinyland-sting", "tinyland-neo", "tinyland-yoga", "tinyland-honey"]
    CADE_MEMORY_WRITER_GRANT = {
        "src": CADE_MEMORY_WRITER_SENDERS,
        "dst": ["tag:cade-memory-writer"],
        "ip": ["tcp:443"],
    }
    CADE_MEMORY_WRITER_SENDER_DENY = [
        "tag:cade-memory-writer:80", "tag:cade-memory-writer:22", "tag:cade-memory-writer:8080",
    ]
    CADE_MEMORY_WRITER_OTHER_DENY = ["tag:cade-memory-writer:443"]
    CADE_MEMORY_WRITER_POLICY_TESTS = [
        {"src": "tinyland-sting", "proto": "tcp", "accept": ["tag:cade-memory-writer:443"],
         "deny": CADE_MEMORY_WRITER_SENDER_DENY},
        {"src": "tinyland-neo", "proto": "tcp", "accept": ["tag:cade-memory-writer:443"],
         "deny": CADE_MEMORY_WRITER_SENDER_DENY},
        {"src": "tinyland-yoga", "proto": "tcp", "accept": ["tag:cade-memory-writer:443"],
         "deny": CADE_MEMORY_WRITER_SENDER_DENY},
        {"src": "tinyland-honey", "proto": "tcp", "accept": ["tag:cade-memory-writer:443"],
         "deny": CADE_MEMORY_WRITER_SENDER_DENY},
        {"src": "jess@sulliwood.org", "proto": "tcp", "accept": ["tag:dev:22"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "jsullivan2@gmail.com", "proto": "tcp", "accept": ["tag:dev:22"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "tag:dev", "proto": "tcp", "accept": ["tag:dev:22"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "tag:dollhouse", "proto": "tcp", "accept": ["tag:dollhouse:22"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "tag:k8s", "proto": "tcp", "accept": ["tag:k8s:443"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "tag:k8s-operator", "proto": "tcp", "accept": ["tag:k8s:443"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "tag:ci-agent", "proto": "tcp", "accept": ["ai:443"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "tag:tinyland-lab-ci-ephemeral", "proto": "tcp", "accept": ["tag:k8s-operator:443"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "tag:mcp-proxy", "proto": "tcp", "accept": ["tag:mcp-proxy:3100"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "tinyland-petting-zoo-mini", "proto": "tcp", "accept": ["tag:softproxy-edge:443"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
        {"src": "tinyland-bumble", "proto": "tcp", "accept": ["tinyland-loki-observability:3100"],
         "deny": CADE_MEMORY_WRITER_OTHER_DENY},
    ]

    def test_cade_memory_writer_is_owned_by_the_operator_and_admins_only(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(owners[self.CADE_MEMORY_WRITER], ["tag:k8s-operator", "autogroup:admin"])
        # No member device can advertise it, and it owns no tag.
        self.assertNotIn("group:dollhouse-admins", owners[self.CADE_MEMORY_WRITER])
        self.assertFalse([t for t, o in owners.items() if self.CADE_MEMORY_WRITER in o])
        # tag:k8s-operator ownership is not broadened by this change.
        self.assertEqual(
            owners["tag:k8s-operator"],
            ["tag:tag-authority", "tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertNotIn(self.CADE_MEMORY_WRITER, self.policy["hosts"])

    def test_cade_memory_writer_has_one_tcp_443_grant_from_the_four_senders(self) -> None:
        tag = self.CADE_MEMORY_WRITER
        references = [
            (surface, rule)
            for surface in ("acls", "grants", "ssh")
            for rule in self.policy[surface]
            if any(
                endpoint == tag or endpoint.startswith(f"{tag}:")
                for key in ("src", "dst")
                for endpoint in rule.get(key, [])
            )
        ]
        self.assertEqual(references, [("grants", self.CADE_MEMORY_WRITER_GRANT)])
        # Each source is one host alias: no group, tag or autogroup, so no
        # other device that shares a tag with a sender reaches the writer.
        for source in self.CADE_MEMORY_WRITER_GRANT["src"]:
            self.assertTrue(source.startswith("tinyland-"), source)
        hosts = self.policy["hosts"]
        self.assertEqual(
            {name: hosts[name] for name in self.CADE_MEMORY_WRITER_SENDERS},
            {
                "tinyland-sting": "100.85.46.118",
                "tinyland-neo": "100.67.93.34",
                "tinyland-yoga": "100.104.152.110",
                "tinyland-honey": "100.113.89.12",
            },
        )

    def test_cade_memory_writer_has_no_node_attr_ssh_or_auto_approver(self) -> None:
        tag = self.CADE_MEMORY_WRITER
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(tag, row["target"], row)
        for row in self.policy["ssh"]:
            self.assertNotIn(tag, row["src"] + row["dst"], row)
        for tags in self.policy["autoApprovers"]["routes"].values():
            self.assertNotIn(tag, tags)
        self.assertNotIn(tag, self.policy["autoApprovers"]["exitNode"])
        for tags in self.policy["autoApprovers"]["services"].values():
            self.assertNotIn(tag, tags)

    # R-C1011 (TIN-5770 comment 86411716; exploration blahaj #2328): the
    # public MX relay-1 moves alone from tag:dollhouse to tag:mx-relay, which
    # leaves the dollhouse mesh (tag:dollhouse:*, every voter port) and the
    # dollhouse root Tailscale SSH rule. The change is additive: these six
    # grants are the tag's only rules and tag:dollhouse is unchanged. The
    # loki-push row supersedes tailnet-acl#55 (R-C964).
    MX_RELAY = "tag:mx-relay"
    RELAY_ALIAS = "tinyland-relay-1"
    RELAY_IP = "100.102.229.122"
    MX_RELAY_GRANTS = [
        {"src": ["tinyland-honey"], "dst": ["tag:mx-relay"],
         "ip": ["tcp:22", "tcp:25", "tcp:9100", "tcp:9154"]},
        {"src": ["tinyland-neo"], "dst": ["tag:mx-relay"], "ip": ["tcp:22"]},
        # Linear TIN-6665 (Jess, TIN-3692 afddaccb): sting by host alias, 22 only.
        {"src": ["tinyland-sting"], "dst": ["tag:mx-relay"], "ip": ["tcp:22"]},
        {"src": ["group:dollhouse-admins"], "dst": ["tag:mx-relay"], "ip": ["tcp:22"]},
        {"src": ["tag:mx-relay"], "dst": ["tinyland-honey"], "ip": ["tcp:25", "tcp:465"]},
        # Linear TIN-2632 (Jess, December 5, 2026, "Yes, tailnet sidecar"):
        # relay-1 passes IMAP and submission to honey, with the blahaj-dr
        # mail standby as the backup, and the standby relays out through it.
        {"src": ["tag:mx-relay"], "dst": ["tinyland-honey"], "ip": ["tcp:993", "tcp:587"]},
        {"src": ["tag:mx-relay"], "dst": ["tag:gcp-cold"], "ip": ["tcp:993", "tcp:587"]},
        {"src": ["tag:gcp-cold"], "dst": ["tag:mx-relay"], "ip": ["tcp:25"]},
        # Linear TIN-2632 (Jess, TIN-5125 5a91030a row 4): relay-1 falls back
        # to the second inbound Postfix on tcp 25 when honey does not answer.
        {"src": ["tag:mx-relay"], "dst": ["tag:mail-standby-mx"], "ip": ["tcp:25"]},
        # Linear TIN-5125 (offsite LMTP trial, TIN-9358): relay-1 reaches the
        # mail standby's one tailnet address on tcp 10024 only.
        {"src": ["tag:mx-relay"], "dst": ["tinyland-blahaj-dr-mail"], "ip": ["tcp:10024"]},
        # Linear TIN-5125: the promotion witness on relay-1 asks each database
        # for an SSLRequest answer, with no credentials.
        {"src": ["tag:mx-relay"], "dst": ["tag:mi-portal-db"], "ip": ["tcp:5432"]},
        {"src": ["tag:mx-relay"], "dst": ["tag:gftb-db"], "ip": ["tcp:5432"]},
        {"src": ["tag:mx-relay"], "dst": ["tinyland-loki-push"], "ip": ["tcp:443"]},
    ]
    EXPORTER_EGRESS_GRANT = {
        "src": ["tag:k8s-egress-nodeexporter"],
        "dst": ["tinyland-relay-1", "tinyland-petting-zoo-mini", "tinyland-neo"],
        "ip": ["tcp:9100"],
    }
    MX_RELAY_POLICY_TEST = {
        "src": "tag:mx-relay",
        "proto": "tcp",
        "accept": [
            "tinyland-honey:25", "tinyland-honey:465", "tinyland-honey:587",
            "tinyland-honey:993", "tinyland-loki-push:443",
        ],
        "deny": [
            "tinyland-honey:22", "tinyland-honey:80", "tinyland-honey:443",
            "tinyland-honey:2379", "tinyland-honey:6443",
            "tinyland-honey:9100", "tinyland-honey:9345", "tinyland-honey:10250",
            "tinyland-bumble:22", "tinyland-bumble:25", "tinyland-bumble:443",
            "tinyland-bumble:465", "tinyland-bumble:6443", "tinyland-bumble:9345",
            "tinyland-bumble:10250",
            "tinyland-sting:22", "tinyland-sting:25", "tinyland-sting:443",
            "tinyland-sting:465", "tinyland-sting:6443", "tinyland-sting:9345",
            "tinyland-sting:10250",
            "tinyland-neo:22", "tinyland-petting-zoo-mini:22",
            "tinyland-loki-push:3100", "tinyland-loki-observability:3100",
            "tag:dollhouse:22", "tag:dollhouse:6443",
            # The wider reach the retag removes. No tag:k8s:443 deny:
            # loki-push is tag:k8s and granted on 443, so named tag:k8s hosts
            # stand in for it.
            "tag:k8s:6443", "tag:k8s-operator:443",
            "tinyland-mcp-arxiv:443", "tinyland-neo:443",
            "ai:443", "192.168.30.105:22",
        ],
    }
    HONEY_TO_RELAY_POLICY_TEST = {
        "src": "tinyland-honey",
        "proto": "tcp",
        "accept": [
            "tinyland-relay-1:22", "tinyland-relay-1:25",
            "tinyland-relay-1:9100", "tinyland-relay-1:9154",
        ],
        "deny": ["tinyland-loki-push:3100"],
    }
    # The operator :22 paths, before the retag (dollhouse mesh) and after it
    # (the neo and group:dollhouse-admins rows). A user source is an untagged
    # device of that user, which is the break-glass path.
    NEO_TO_RELAY_POLICY_TEST = {
        "src": "tinyland-neo",
        "proto": "tcp",
        "accept": ["tinyland-relay-1:22"],
        "deny": ["tinyland-loki-observability:22"],
    }
    ADMIN_USER_TO_RELAY_POLICY_TEST = {
        "src": "jess@sulliwood.org",
        "proto": "tcp",
        "accept": ["tinyland-relay-1:22"],
        "deny": ["tinyland-loki-observability:22"],
    }
    # Kept on purpose, outside R-C1011's list (flagged for the operator): the
    # observability node-exporter scrape through the egress proxy.
    EXPORTER_EGRESS_POLICY_TEST = {
        "src": "tag:k8s-egress-nodeexporter",
        "proto": "tcp",
        "accept": ["tinyland-relay-1:9100"],
        "deny": ["tinyland-relay-1:22", "tinyland-relay-1:25", "tinyland-relay-1:9154"],
    }

    def _names_relay(self, entry: str) -> bool:
        """True when a src or dst entry (no port) covers relay-1 once retagged."""
        if entry in {
            self.MX_RELAY, self.RELAY_ALIAS, "*", "autogroup:tagged", "autogroup:danger-all",
        }:
            return True
        target = self.policy["hosts"].get(entry, entry)
        try:
            return ipaddress.ip_address(self.RELAY_IP) in ipaddress.ip_network(target, strict=False)
        except ValueError:
            return False  # another tag, group, autogroup, user or service

    def test_mx_relay_is_owned_by_admins_only_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(owners[self.MX_RELAY], ["autogroup:admin", "group:dollhouse-admins"])
        self.assertNotIn("tag:tag-authority", owners[self.MX_RELAY])
        self.assertFalse(
            [tag for tag, who in owners.items() if self.MX_RELAY in who],
            "tag:mx-relay must own no tag, or the relay could advertise a second one",
        )
        # tag:dollhouse itself is unchanged: same owners, same mesh, same SSH.
        self.assertEqual(
            owners["tag:dollhouse"],
            ["tag:tag-authority", "autogroup:admin", "group:dollhouse-admins"],
        )
        mesh = {"action": "accept", "src": ["tag:dollhouse"], "dst": ["tag:dollhouse:*"]}
        self.assertEqual(self.policy["acls"].count(mesh), 1)

    def test_mx_relay_rules_are_exactly_the_six_ruled_grants(self) -> None:
        tag = self.MX_RELAY
        self.assertEqual(
            [row for row in self.policy["grants"] if tag in row["src"] + row["dst"]],
            self.MX_RELAY_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(
                any(e == tag or e.startswith(tag + ":") for e in row["src"] + row["dst"]), row
            )
        hosts = self.policy["hosts"]
        self.assertEqual(hosts[self.RELAY_ALIAS], self.RELAY_IP)
        self.assertEqual(hosts["tinyland-honey"], "100.113.89.12")
        self.assertEqual(hosts["tinyland-neo"], "100.67.93.34")
        self.assertEqual(hosts["tinyland-loki-push"], "100.85.50.69")
        # The loki-push alias is reached only by the relay shipper row.
        self.assertEqual(
            [row for row in self.policy["grants"] if "tinyland-loki-push" in row["dst"]],
            [self.MX_RELAY_GRANTS[-1]],
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(d.startswith("tinyland-loki-push:") for d in row["dst"]), row)

    def test_mx_relay_reaches_only_honey_25_465_and_loki_push_443(self) -> None:
        # Every rule that would apply to relay-1 as a source after the retag:
        # its tag, its alias, an address range holding it, or a universal
        # source. Policy is additive, so this set is its whole reach.
        reach = set()
        for row in self.policy["acls"]:
            if any(self._names_relay(src) for src in row["src"]):
                reach.update(("acl", d) for d in row["dst"])
        for row in self.policy["grants"]:
            if any(self._names_relay(src) for src in row["src"]):
                self.assertNotIn("app", row)
                reach.update((d, ip) for d in row["dst"] for ip in row.get("ip", ["*"]))
        self.assertEqual(
            reach,
            {
                ("tinyland-honey", "tcp:25"),
                ("tinyland-honey", "tcp:465"),
                ("tinyland-honey", "tcp:993"),
                ("tinyland-honey", "tcp:587"),
                ("tag:gcp-cold", "tcp:993"),
                ("tag:gcp-cold", "tcp:587"),
                ("tag:mail-standby-mx", "tcp:25"),
                ("tinyland-blahaj-dr-mail", "tcp:10024"),
                ("tag:mi-portal-db", "tcp:5432"),
                ("tag:gftb-db", "tcp:5432"),
                ("tinyland-loki-push", "tcp:443"),
            },
        )
        # So no other honey port (22, 6443, 9345, 10250, ...), and nothing on
        # bumble or sting by alias, address or a tag they carry.
        voters = {
            "tinyland-bumble", "tinyland-sting", "100.88.101.107", "100.85.46.118",
            "tag:dollhouse", "tag:k8s",
        }
        self.assertFalse({host for host, _ in reach} & voters)

    def test_mx_relay_has_no_ssh_rule_node_attr_or_auto_approver(self) -> None:
        for rule in self.policy["ssh"]:
            for party in rule["src"] + rule["dst"]:
                self.assertFalse(self._names_relay(party), rule)
        for row in self.policy["nodeAttrs"]:
            self.assertFalse(any(self._names_relay(t) for t in row["target"]), row)
        approvers = self.policy["autoApprovers"]
        self.assertNotIn(self.MX_RELAY, approvers["exitNode"])
        for section in ("routes", "services"):
            for owners in approvers.get(section, {}).values():
                self.assertNotIn(self.MX_RELAY, owners)

    def test_relay_inbound_is_exact_and_only_honey_reaches_smtp(self) -> None:
        # After the retag, these are the only rules with relay-1 as a
        # destination. Tailnet SMTP probes from neo, sting and bumble to
        # relay:25 are retired (R-C1011); honey is the one tailnet SMTP client.
        self.assertEqual(
            [row for row in self.policy["grants"] if any(self._names_relay(d) for d in row["dst"])],
            [self.EXPORTER_EGRESS_GRANT] + self.MX_RELAY_GRANTS[:4] + [self.MX_RELAY_GRANTS[7]],
        )
        for row in self.policy["acls"]:
            self.assertFalse(
                any(self._names_relay(d.rpartition(":")[0]) for d in row["dst"]), row
            )
        smtp_sources = {
            src
            for row in self.policy["grants"]
            if any(self._names_relay(d) for d in row["dst"])
            and {"tcp:25", "*"} & set(row.get("ip", ["*"]))
            for src in row["src"]
        }
        # The blahaj-dr mail standby is the second smarthost client (TIN-2632).
        self.assertEqual(smtp_sources, {"tinyland-honey", "tag:gcp-cold"})

    def test_exporter_egress_scrape_of_relay_is_an_intentional_keep(self) -> None:
        # Outside R-C1011's enumerated list, kept on purpose: the existing
        # observability Prometheus node-exporter scrape (TIN-4324). It keys on
        # the relay alias, survives the retag unchanged, and is the only
        # non-R-C1011 row that reaches the relay. Port 9100 only.
        rows = [
            row for row in self.policy["grants"]
            if any(self._names_relay(d) for d in row["dst"]) and self.MX_RELAY not in row["dst"]
        ]
        self.assertEqual(rows, [self.EXPORTER_EGRESS_GRANT])
        self.assertEqual(self.EXPORTER_EGRESS_GRANT["ip"], ["tcp:9100"])
        self.assertNotIn("app", self.EXPORTER_EGRESS_GRANT)
        self.assertIn(self.EXPORTER_EGRESS_POLICY_TEST, self.policy["tests"])

    def test_break_glass_is_the_dollhouse_admins_row_for_untagged_devices(self) -> None:
        # R-C1011 names dollhouse-admins and untagged break-glass separately;
        # a group source matches only its members' untagged devices, so one
        # row is both. Its members are exactly the operator's two identities.
        self.assertIn(self.MX_RELAY_GRANTS[3], self.policy["grants"])
        self.assertEqual(self.MX_RELAY_GRANTS[3]["src"], ["group:dollhouse-admins"])
        self.assertEqual(
            self.policy["groups"]["group:dollhouse-admins"],
            ["jsullivan2@gmail.com", "jess@sulliwood.org"],
        )
        self.assertIn(self.ADMIN_USER_TO_RELAY_POLICY_TEST, self.policy["tests"])
        self.assertIn(self.NEO_TO_RELAY_POLICY_TEST, self.policy["tests"])

    def test_sting_reaches_the_relay_on_22_only_by_host_alias(self) -> None:
        # Linear TIN-6665 (Jess, TIN-3692 afddaccb, "Grant sting
        # (Recommended)"): sting reaches the relay on tcp 22 and no other port.
        # It is named by its host alias, never by a tag it shares.
        sting_rows = [
            row for row in self.policy["grants"]
            if "tinyland-sting" in row["src"] and any(self._names_relay(d) for d in row["dst"])
        ]
        self.assertEqual(sting_rows, [self.MX_RELAY_GRANTS[2]])
        self.assertEqual(sting_rows[0]["src"], ["tinyland-sting"])
        self.assertEqual(sting_rows[0]["ip"], ["tcp:22"])
        self.assertIn(self.POST_RETAG_RATCHET_TESTS[2], self.policy["tests"])

    # R-C1011 closeout step 3 (R-C1033; T0 2026-10-21T05:52:46Z, receipt
    # TIN-5770 8c460876). Tests that name the relay by its alias, which
    # Tailscale resolves against the live device. They pass only while relay-1
    # is tag:mx-relay alone, so every validate re-reads the retag server-side.
    POST_RETAG_RATCHET_TESTS = [
        {
            "src": "tinyland-relay-1",
            "proto": "tcp",
            "accept": ["tinyland-honey:25", "tinyland-honey:465"],
            "deny": [
                "tinyland-honey:22", "tinyland-honey:6443", "tinyland-honey:9345",
                "tinyland-honey:10250",
                "tinyland-bumble:22", "tinyland-bumble:6443", "tinyland-bumble:10250",
                "tinyland-sting:22", "tinyland-sting:6443", "tinyland-sting:10250",
            ],
        },
        {
            "src": "tinyland-neo",
            "proto": "tcp",
            "accept": ["tinyland-relay-1:22"],
            "deny": ["tinyland-relay-1:25"],
        },
        {
            "src": "tinyland-sting",
            "proto": "tcp",
            "accept": ["tinyland-loki-observability:3100", "tinyland-relay-1:22"],
            "deny": ["tinyland-relay-1:25", "tinyland-relay-1:9100", "tinyland-relay-1:9154"],
        },
        {
            "src": "tinyland-bumble",
            "proto": "tcp",
            "accept": ["tinyland-loki-observability:3100"],
            "deny": ["tinyland-relay-1:25", "tinyland-relay-1:22"],
        },
    ]
    RELAY_ALIAS_SSH_RATCHET = {
        "src": "tinyland-relay-1",
        "dst": ["tinyland-honey", "tinyland-bumble", "tinyland-sting"],
        "deny": ["root"],
    }

    def test_post_retag_ratchet_names_the_relay_by_alias(self) -> None:
        # The ratchet must key on the relay's alias, the live device, and not
        # on the tag; a tag-sourced test would pass whatever the relay's tags.
        for entry in self.POST_RETAG_RATCHET_TESTS:
            self.assertIn(entry, self.policy["tests"])
        self.assertEqual(self.policy["hosts"][self.RELAY_ALIAS], self.RELAY_IP)
        relay_src = [t for t in self.policy["tests"] if t["src"] == self.RELAY_ALIAS]
        self.assertEqual(relay_src, [self.POST_RETAG_RATCHET_TESTS[0]])
        # The tailnet SMTP probe retirement: no neo, sting or bumble source
        # reaches relay-1:25 in policy, and every one is denied it in a test.
        for src in ("tinyland-neo", "tinyland-sting", "tinyland-bumble"):
            denies = [d for t in self.policy["tests"] if t["src"] == src for d in t["deny"]]
            self.assertIn("tinyland-relay-1:25", denies, src)
        self.assertIn(self.RELAY_ALIAS_SSH_RATCHET, self.policy["sshTests"])

    def test_ssh_tests_pin_that_mx_relay_has_no_tailscale_ssh(self) -> None:
        # Tailscale runs sshTests on every validate and write, so a rule that
        # gave tag:mx-relay SSH as any of these users would be refused
        # server-side, not only here.
        self.assertEqual(
            self.policy["sshTests"],
            [{
                "src": self.MX_RELAY,
                "dst": [
                    "tinyland-honey", "tinyland-bumble", "tinyland-sting",
                    "tinyland-petting-zoo-mini", "tag:dollhouse", "tag:dev", "tag:switch",
                ],
                "deny": ["root", "jess", "jsullivan2", "admin"],
            }, self.RELAY_ALIAS_SSH_RATCHET, {
                "src": "tag:sip-relay",
                "dst": [
                    "tinyland-honey", "tinyland-bumble", "tinyland-sting",
                    "tinyland-petting-zoo-mini", "tag:dollhouse", "tag:dev", "tag:switch",
                ],
                "deny": ["root", "jess", "jsullivan2", "admin"],
            }, *self.APP_EDGE_SSH_TESTS, *self.MURMUR_API_SSH_TESTS, *self.MURMUR_TAGS_SSH_TESTS, *self.PENGUINCAM_SSH_TESTS,
               *self.GF_DEVELOPER_SSH_TESTS, *self.STAGE_EDGE_SSH_TESTS, *self.MURMUR_RECEIVER_SSH_TESTS],
        )
        for entry in self.policy["sshTests"]:
            self.assertTrue(all(entry[key] for key in entry), entry)
        hosts = self.policy["hosts"]
        for name in ("tinyland-honey", "tinyland-bumble", "tinyland-sting", "tinyland-petting-zoo-mini"):
            self.assertIn(name, hosts)

    # TIN-4670: raw Loki (3100) and Tempo (3200) on the observability proxies
    # are read only by group:dollhouse-admins and tag:mcp-proxy; Grafana stays
    # the human surface. The proxies carry tag:mcp-proxy alone (operator-side
    # retag), so no tag:k8s:* rule matches them. Policy is additive, so these
    # tests pin every rule that can reach tag:mcp-proxy.
    OBSERVABILITY_READ_GRANT = {
        "src": ["group:dollhouse-admins", "tag:mcp-proxy"],
        "dst": ["tag:mcp-proxy"],
        "ip": ["tcp:3100", "tcp:3200"],
    }
    # TIN-4686 Phase 2: petting-zoo-mini's Darwin Loki shipper joins the
    # writers (lab#1945). Tailscale has no write-only port: tcp:3100 is also
    # Loki's read API, so every writer here can read raw logs too.
    LOKI_WRITERS = [
        "tinyland-honey", "tinyland-bumble", "tinyland-sting",
        "tinyland-petting-zoo-mini",
    ]
    LOKI_WRITER_GRANT = {
        "src": LOKI_WRITERS,
        "dst": ["tag:mcp-proxy"],
        "ip": ["tcp:3100"],
    }
    # Operator ruling 2026-10-28 (TIN-4655): honey and bumble reach the
    # switchboard broker proxy (agents.xoxd.ai, mcp-agents) on tcp:8080.
    MCP_PROXY_8080_GRANT = {
        "src": ["tinyland-honey", "tinyland-bumble"],
        "dst": ["tag:mcp-proxy"],
        "ip": ["tcp:8080"],
    }
    # TIN-4686: a client only receives the o11y Service host peer (and so
    # reaches the VIP) when it also holds a device-level grant to the hosts'
    # tag, tag:mcp-proxy, on the service port. The neo probe proved it. Every
    # svc:o11y-* grant therefore has a device "twin" to tag:mcp-proxy with
    # the same sources and ports. Loki/Tempo readers and Loki writers are
    # twinned by the tailnet-acl#29 grants above; these four twin the rest.
    MIMIR_DEVICE_TWIN = {
        "src": ["group:dollhouse-admins", "tag:mcp-proxy"],
        "dst": ["tag:mcp-proxy"],
        "ip": ["tcp:9009"],
    }
    PYROSCOPE_DEVICE_TWIN = {
        "src": ["group:dollhouse-admins", "tag:mcp-proxy"],
        "dst": ["tag:mcp-proxy"],
        "ip": ["tcp:4040"],
    }
    OTLP_DEVICE_TWIN = {
        "src": [
            "group:dollhouse-admins", "group:dollhouse-users", "tag:k8s",
            "tag:k8s-operator", "tag:dev", "tag:ci-agent",
        ],
        "dst": ["tag:mcp-proxy"],
        "ip": ["tcp:4318"],
    }
    GRAFANA_DEVICE_TWIN = {
        "src": [
            "group:dollhouse-admins", "group:dollhouse-users", "tag:k8s",
            "tag:k8s-operator", "tag:dev", "tag:ci-agent", "tinyland-honey",
        ],
        "dst": ["tag:mcp-proxy"],
        "ip": ["tcp:3000"],
    }
    # Retired: the neo probe, now covered by the OTLP and Grafana twins via
    # neo's tags (tag:k8s, tag:k8s-operator, tag:dev).
    NEO_O11Y_PROBE_GRANT = {
        "src": ["tinyland-neo"],
        "dst": ["tag:mcp-proxy"],
        "ip": ["tcp:3000", "tcp:4318"],
    }
    MCP_PROXY_GRANTS = [
        MCP_PROXY_8080_GRANT,
        OBSERVABILITY_READ_GRANT,
        LOKI_WRITER_GRANT,
        MIMIR_DEVICE_TWIN,
        PYROSCOPE_DEVICE_TWIN,
        OTLP_DEVICE_TWIN,
        GRAFANA_DEVICE_TWIN,
    ]

    def test_o11y_device_twin_grants_are_exact(self) -> None:
        for grant in (
            self.MIMIR_DEVICE_TWIN, self.PYROSCOPE_DEVICE_TWIN,
            self.OTLP_DEVICE_TWIN, self.GRAFANA_DEVICE_TWIN,
        ):
            self.assertEqual(self.policy["grants"].count(grant), 1, grant)

    def test_neo_o11y_probe_grant_is_retired(self) -> None:
        self.assertNotIn(self.NEO_O11Y_PROBE_GRANT, self.policy["grants"])
        self.assertFalse(any(
            "tinyland-neo" in grant["src"] and "tag:mcp-proxy" in grant["dst"]
            for grant in self.policy["grants"]
        ))
        # neo's tags are device state, not policy; the twins cover them.
        for tag in ("tag:k8s", "tag:k8s-operator", "tag:dev"):
            self.assertIn(tag, self.OTLP_DEVICE_TWIN["src"])
            self.assertIn(tag, self.GRAFANA_DEVICE_TWIN["src"])

    def test_every_o11y_service_grant_has_a_device_twin(self) -> None:
        # For each grant naming a svc:o11y-* destination, some single grant
        # to exactly tag:mcp-proxy covers a superset of its sources and ports.
        service_grants = [
            grant for grant in self.policy["grants"]
            if any(dst.startswith("svc:o11y-") for dst in grant["dst"])
        ]
        self.assertEqual(len(service_grants), 7)
        device_grants = [
            grant for grant in self.policy["grants"]
            if grant["dst"] == ["tag:mcp-proxy"]
        ]
        for service_grant in service_grants:
            self.assertTrue(
                any(
                    set(service_grant["src"]) <= set(twin["src"])
                    and set(service_grant["ip"]) <= set(twin.get("ip", []))
                    for twin in device_grants
                ),
                service_grant,
            )

    def test_observability_read_and_loki_writer_grants_are_exact(self) -> None:
        self.assertEqual(self.policy["grants"].count(self.OBSERVABILITY_READ_GRANT), 1)
        self.assertEqual(self.policy["grants"].count(self.LOKI_WRITER_GRANT), 1)
        for alias in self.LOKI_WRITERS:
            self.assertIn(alias, self.policy["hosts"])

    def test_petting_zoo_mini_is_a_loki_writer_metrics_target_and_pool_worker(self) -> None:
        alias = "tinyland-petting-zoo-mini"
        loki_writer_service_grant = {
            "src": self.LOKI_WRITERS, "dst": ["svc:o11y-loki"], "ip": ["tcp:3100"],
        }
        # R-GOLIVE-20261020-c (TIN-6787) adds one source row: petting-zoo-mini
        # is an agent seat and reaches the printstack Ingress proxies on
        # tcp:443 only.
        printstack_seat_grant = {
            "src": ["group:dollhouse-admins"] + self.PRINTSTACK_SEATS,
            "dst": [self.PRINTSTACK],
            "ip": ["tcp:443"],
        }
        self.assertEqual(
            [grant for grant in self.policy["grants"] if alias in grant["src"]],
            # SPR-337 (TIN-7765 84053e0c) adds the softproxy source row, and
            # the cade-infra#139 gate seat route adds the edge row (TIN-7125).
            # TIN-8469 adds the tag:gf-developer row on the same sources.
            # TIN-8604 adds the tag:stage-edge row on the same sources.
            [
                self.LOKI_WRITER_GRANT,
                loki_writer_service_grant,
                printstack_seat_grant,
                self.SOFTPROXY_GRANT,
                self.SOFTPROXY_EDGE_GRANT,
                self.GF_DEVELOPER_GRANTS[0],
                *self.STAGE_EDGE_GRANTS,
            ],
        )
        # TIN-8468 (R816, R819) adds one destination row: the pool cell's
        # egress proxy reaches the Darwin worker on tcp:8981 only.
        self.assertEqual(
            [grant for grant in self.policy["grants"] if alias in grant["dst"]],
            [
                {
                    "src": ["tag:k8s-egress-nodeexporter"],
                    "dst": ["tinyland-relay-1", alias, "tinyland-neo"],
                    "ip": ["tcp:9100"],
                },
                self.GF_POOL_CELL_EGRESS_GRANT,
            ],
        )
        # The retiring alias-scoped ACL writer rule is not widened.
        for rule in self.policy["acls"]:
            self.assertNotIn(alias, rule["src"], rule)

    def test_nothing_else_reaches_mcp_proxy(self) -> None:
        tag = "tag:mcp-proxy"
        self.assertEqual(
            [grant for grant in self.policy["grants"] if tag in grant["dst"]],
            self.MCP_PROXY_GRANTS,
        )
        for grant in self.policy["grants"]:
            if tag in grant["dst"]:
                self.assertTrue(grant.get("ip"))
                self.assertNotIn("*", grant["ip"])
                self.assertNotIn("app", grant)
        for rule in self.policy["acls"]:
            for destination in rule["dst"]:
                host = destination.rpartition(":")[0]
                self.assertNotIn(host, {tag, "*"}, rule)
        for rule in self.policy["ssh"]:
            self.assertNotIn(tag, rule["dst"])

    def test_observability_read_acl_adds_no_tag_or_owner(self) -> None:
        self.assertEqual(
            self.policy["tagOwners"]["tag:mcp-proxy"],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertEqual(
            set(self.policy["tagOwners"]),
            {
                "tag:dollhouse", "tag:services", "tag:k8s", "tag:k8s-operator",
                "tag:mcp-proxy", "tag:k8s-egress-nodeexporter", "tag:tsidp",
                "tag:gftb-probe", "tag:dev", "tag:staging", "tag:qa", "tag:anon-gateway",
                "tag:exit-node", "tag:switch", "tag:subnet-router",
                "tag:tinyland-lab-common", "tag:tinyland-lab-sunshine",
                "tag:tinyland-lab-moonlight", "tag:tinyland-lab-crush",
                "tag:tinyland-lab-runner", "tag:tinyland-lab-deploy",
                "tag:tinyland-lab-ci-ephemeral", "tag:tinyland-lab-nix-target",
                "tag:ci-agent", "tag:kvm-proxy",
                "tag:tag-authority", "tag:gftb-idp", "tag:tofu-state", "tag:infra-idp",
                "tag:interim-build", "tag:honey-relay", "tag:mx-relay", "tag:sip-relay", "tag:gcp-cold",
                "tag:mi-portal-db", "tag:gftb-db", "tag:etcd-voter", "tag:mail-standby-mx",
                "tag:app-edge", "tag:murmur-api", "tag:murmur-prober", "tag:murmur-console",
                "tag:murmur-receiver",
                "tag:penguincam-dev", "tag:penguincam-prod",
                "tag:gf-reapi-cell-egress", "tag:gf-reapi-linux-worker",
                "tag:gf-reapi-rocm-worker", "tag:gf-pool-cell-egress", "tag:gf-developer",
                "tag:stage-edge",
                "tag:printstack", "tag:softproxy",
                "tag:softproxy-edge", "tag:softproxy-upstream",
                "tag:cade-hermes-front", "tag:cade-hermes-upstream", "tag:cade-memory-writer",
                "tag:annotate", "tag:annotate-edge", "tag:annotate-upstream",
                "tag:icebox-dev", "tag:icebox-prod", "tag:icebox-prober",
                "tag:icebox-console", "tag:icebox-member",
                "tag:pg-apps",
                "tag:founder",
            },
        )
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn("tag:mcp-proxy", row["target"])

    def test_interim_build_trial_grants_are_narrow(self) -> None:
        # TIN-5694 R-W5-20261008: DreamCompute trial nodes get operator SSH in
        # and iperf3 out to tag:dollhouse only, until GF leaf/runner stacks land.
        rows = [
            row for row in self.policy["acls"]
            if "tag:interim-build" in row["src"]
            or any(dst.startswith("tag:interim-build:") for dst in row["dst"])
        ]
        self.assertEqual(
            sorted((tuple(r["src"]), tuple(r["dst"])) for r in rows),
            sorted([
                (("jsullivan2@gmail.com", "100.67.93.34"), ("tag:interim-build:22",)),
                (("tag:interim-build",), ("tag:dollhouse:5201",)),
            ]),
        )

    RELAY_CAP = "tailscale.com/cap/relay"

    def test_honey_relay_tag_is_owned_like_dollhouse(self) -> None:
        # TIN-5694 R-W13-20261008: honey is the peer relay for DreamCompute
        # trial nodes; the tag is owned exactly like tag:dollhouse.
        self.assertEqual(
            self.policy["tagOwners"]["tag:honey-relay"],
            self.policy["tagOwners"]["tag:dollhouse"],
        )

    def test_relay_grants_are_exactly_the_dollhouse_mesh_and_interim_to_honey(self) -> None:
        # Peer relay is allocated by the client (src) on the relay server
        # (dst). tag:interim-build may use only tag:honey-relay, and that
        # grant carries the relay cap alone: no ip and no other app cap.
        relay_rows = [
            row for row in self.policy["grants"] if self.RELAY_CAP in row.get("app", {})
        ]
        self.assertEqual(
            sorted((tuple(r["src"]), tuple(r["dst"])) for r in relay_rows),
            sorted([
                (("tag:dollhouse",), ("tag:dollhouse",)),
                (("tag:interim-build",), ("tag:honey-relay",)),
            ]),
        )
        self.assertEqual(
            self.policy["grants"].count(
                {"src": ["tag:interim-build"], "dst": ["tag:honey-relay"], "app": {self.RELAY_CAP: [{}]}}
            ),
            1,
        )

    def test_honey_relay_tag_appears_only_in_the_relay_grant(self) -> None:
        tag = "tag:honey-relay"
        rows = [
            row for row in self.policy["acls"] + self.policy["grants"]
            if tag in row["src"] or any(d == tag or d.startswith(tag + ":") for d in row["dst"])
        ]
        self.assertEqual(
            rows,
            [{"src": ["tag:interim-build"], "dst": [tag], "app": {self.RELAY_CAP: [{}]}}],
        )
        for rule in self.policy["ssh"]:
            self.assertNotIn(tag, rule["src"] + rule["dst"])
        self.assertFalse(any(tag in tags for tags in self.policy["autoApprovers"]["routes"].values()))
        self.assertNotIn(tag, self.policy["autoApprovers"].get("exitNode", []))

    def test_gf_reapi_linux_leaf_route_is_single_port_and_tag_scoped(self) -> None:
        # TIN-5694 R-W5-20261008: the gf-rbe cell's operator egress proxy
        # dials off-prem REAPI WorkerLeaves on 8981 only. Leaf keys are minted
        # per instance by the tag authority, never by the k8s operator.
        self.assertEqual(
            self.policy["tagOwners"]["tag:gf-reapi-cell-egress"],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertEqual(
            self.policy["tagOwners"]["tag:gf-reapi-linux-worker"],
            ["tag:tag-authority", "autogroup:admin", "group:dollhouse-admins"],
        )
        route_tags = ("tag:gf-reapi-cell-egress", "tag:gf-reapi-linux-worker")
        references = [
            (surface, rule)
            for surface in ("acls", "grants", "ssh")
            for rule in self.policy[surface]
            if any(
                endpoint == tag or endpoint.startswith(f"{tag}:")
                for key in ("src", "dst")
                for endpoint in rule.get(key, [])
                for tag in route_tags
            )
        ]
        # The cell egress tag also fronts the ROCm worker (TIN-5861); that
        # second row is pinned by the rocm-worker test below.
        self.assertEqual(
            references,
            [
                ("grants", {
                    "src": ["tag:gf-reapi-cell-egress"],
                    "dst": ["tag:gf-reapi-linux-worker"],
                    "ip": ["tcp:8981"],
                }),
                ("grants", {
                    "src": ["tag:gf-reapi-cell-egress"],
                    "dst": ["tag:gf-reapi-rocm-worker"],
                    "ip": ["tcp:8981"],
                }),
            ],
        )

    def test_gf_reapi_rocm_worker_route_is_single_port_and_tag_scoped(self) -> None:
        # TIN-5861 R-W23-20261009: the cell egress proxy may reach the ROCm
        # worker on 8981 only; no ssh, no other port, no reverse direction.
        tag = "tag:gf-reapi-rocm-worker"
        self.assertEqual(
            self.policy["tagOwners"][tag],
            ["tag:tag-authority", "autogroup:admin", "group:dollhouse-admins"],
        )
        references = [
            (surface, rule)
            for surface in ("acls", "grants", "ssh")
            for rule in self.policy[surface]
            if any(
                endpoint == tag or endpoint.startswith(f"{tag}:")
                for key in ("src", "dst")
                for endpoint in rule.get(key, [])
            )
        ]
        self.assertEqual(
            references,
            [("grants", {
                "src": ["tag:gf-reapi-cell-egress"],
                "dst": [tag],
                "ip": ["tcp:8981"],
            })],
        )
        # tcp:22 (and anything but 8981) from cell egress to the worker is
        # not granted by any rule.
        allowed = {
            ip
            for row in self.policy["grants"]
            if "tag:gf-reapi-cell-egress" in row["src"] and tag in row["dst"]
            for ip in row.get("ip", [])
        }
        self.assertEqual(allowed, {"tcp:8981"})
        self.assertNotIn("tcp:22", allowed)
        self.assertNotIn("*", allowed)
        for row in self.policy["acls"]:
            self.assertFalse(
                "tag:gf-reapi-cell-egress" in row["src"]
                and any(d.startswith(tag) for d in row["dst"])
            )
        for rule in self.policy["ssh"]:
            self.assertNotIn(tag, rule["src"] + rule["dst"])

    # tag:gf-pool-cell-egress (Linear TIN-8468; rulings R816 and R819,
    # comments 2de8bcb4 and 496f4843). The honey operator's egress proxy for
    # the GloriousFlywheel pool cell in namespace gf-pool dials the Darwin
    # worker on petting-zoo-mini on 8981 only. It is a tag of its own, apart
    # from the gf-rbe cell's tag:gf-reapi-cell-egress, because the pool runs
    # other organizations' build actions.
    GF_POOL_CELL_EGRESS = "tag:gf-pool-cell-egress"
    GF_POOL_CELL_EGRESS_GRANT = {
        "src": ["tag:gf-pool-cell-egress"],
        "dst": ["tinyland-petting-zoo-mini"],
        "ip": ["tcp:8981"],
    }
    GF_POOL_CELL_EGRESS_POLICY_TEST = {
        "src": "tag:gf-pool-cell-egress",
        "proto": "tcp",
        "accept": ["tinyland-petting-zoo-mini:8981"],
        "deny": [
            "tinyland-petting-zoo-mini:22",
            "tinyland-petting-zoo-mini:443",
            "tinyland-petting-zoo-mini:9100",
            "tag:gf-reapi-linux-worker:8981",
            "tag:gf-reapi-rocm-worker:8981",
        ],
    }

    def test_gf_pool_cell_egress_is_owned_like_the_gf_rbe_cell_egress(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(
            owners[self.GF_POOL_CELL_EGRESS],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertEqual(owners[self.GF_POOL_CELL_EGRESS], owners["tag:gf-reapi-cell-egress"])
        self.assertFalse([t for t, o in owners.items() if self.GF_POOL_CELL_EGRESS in o])
        # tag:k8s-operator ownership is not broadened by this change.
        self.assertEqual(
            owners["tag:k8s-operator"],
            ["tag:tag-authority", "tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertNotIn(self.GF_POOL_CELL_EGRESS, self.policy["hosts"])

    def test_gf_pool_cell_egress_has_one_grant_to_pzm_on_tcp_8981(self) -> None:
        tag = self.GF_POOL_CELL_EGRESS
        references = [
            (surface, rule)
            for surface in ("acls", "grants", "ssh")
            for rule in self.policy[surface]
            if any(
                endpoint == tag or endpoint.startswith(f"{tag}:")
                for key in ("src", "dst")
                for endpoint in rule.get(key, [])
            )
        ]
        self.assertEqual(references, [("grants", self.GF_POOL_CELL_EGRESS_GRANT)])
        # The destination is PZM's one tailnet address, the worker's dial target.
        self.assertEqual(self.policy["hosts"]["tinyland-petting-zoo-mini"], "100.111.5.80")
        address = ipaddress.ip_network(self.policy["hosts"]["tinyland-petting-zoo-mini"], strict=False)
        self.assertEqual(address.num_addresses, 1)

    def test_gf_rbe_cell_egress_does_not_reach_pzm(self) -> None:
        for row in self.policy["acls"] + self.policy["grants"]:
            if "tag:gf-reapi-cell-egress" in row["src"]:
                self.assertNotIn("tinyland-petting-zoo-mini", row["dst"])
                self.assertFalse(
                    [d for d in row["dst"] if d.startswith("tinyland-petting-zoo-mini:")]
                )

    def test_gf_pool_cell_egress_has_no_node_attr_ssh_or_auto_approver(self) -> None:
        tag = self.GF_POOL_CELL_EGRESS
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(tag, row["target"], row)
        for row in self.policy["ssh"]:
            self.assertNotIn(tag, row["src"] + row["dst"], row)
        for tags in self.policy["autoApprovers"]["routes"].values():
            self.assertNotIn(tag, tags)
        self.assertNotIn(tag, self.policy["autoApprovers"]["exitNode"])
        for tags in self.policy["autoApprovers"]["services"].values():
            self.assertNotIn(tag, tags)

    def test_existing_loki_alias_writer_rule_is_kept_for_now(self) -> None:
        # Retired only after the tag-scoped writer grant is confirmed live.
        rule = {
            "action": "accept",
            "src": ["tinyland-honey", "tinyland-bumble", "tinyland-sting"],
            "dst": ["tinyland-loki-observability:3100"],
        }
        self.assertEqual(self.policy["acls"].count(rule), 1)

    # TIN-4686 Phase 0: Tailscale Services for stable o11y names. The
    # operator ProxyGroup carries tag:mcp-proxy (no new tag) and advertises
    # the six svc:o11y-* Services; autoApprovers.services names each Service
    # exactly. Grants below are the only rules that name any svc:o11y-*.
    O11Y_SERVICES = (
        "svc:o11y-loki", "svc:o11y-tempo", "svc:o11y-mimir",
        "svc:o11y-pyroscope", "svc:o11y-otlp", "svc:o11y-grafana",
    )
    O11Y_READERS = ["group:dollhouse-admins", "tag:mcp-proxy"]
    O11Y_SERVICE_GRANTS = [
        {"src": O11Y_READERS, "dst": ["svc:o11y-loki"], "ip": ["tcp:3100"]},
        {"src": O11Y_READERS, "dst": ["svc:o11y-tempo"], "ip": ["tcp:3200"]},
        {"src": O11Y_READERS, "dst": ["svc:o11y-mimir"], "ip": ["tcp:9009"]},
        {"src": O11Y_READERS, "dst": ["svc:o11y-pyroscope"], "ip": ["tcp:4040"]},
        {"src": LOKI_WRITERS, "dst": ["svc:o11y-loki"], "ip": ["tcp:3100"]},
        # Same principals that reach the current tag:k8s OTLP proxy on 4318 today.
        {
            "src": [
                "group:dollhouse-admins", "group:dollhouse-users", "tag:k8s",
                "tag:k8s-operator", "tag:dev", "tag:ci-agent",
            ],
            "dst": ["svc:o11y-otlp"],
            "ip": ["tcp:4318"],
        },
        # Same principals that reach tinyland-grafana-observability:3000 today.
        {
            "src": [
                "group:dollhouse-admins", "group:dollhouse-users", "tag:k8s",
                "tag:k8s-operator", "tag:dev", "tag:ci-agent", "tinyland-honey",
            ],
            "dst": ["svc:o11y-grafana"],
            "ip": ["tcp:3000"],
        },
    ]

    def test_o11y_service_grants_are_exact(self) -> None:
        for grant in self.O11Y_SERVICE_GRANTS:
            self.assertEqual(self.policy["grants"].count(grant), 1, grant)

    def test_nothing_else_reaches_o11y_services(self) -> None:
        def names_o11y(values):
            return any(value.startswith("svc:o11y-") for value in values)

        self.assertEqual(
            [grant for grant in self.policy["grants"] if names_o11y(grant["dst"])],
            self.O11Y_SERVICE_GRANTS,
        )
        for grant in self.O11Y_SERVICE_GRANTS:
            self.assertEqual(len(grant["dst"]), 1)
            self.assertIn(grant["dst"][0], self.O11Y_SERVICES)
            self.assertEqual(len(grant["ip"]), 1)
            self.assertTrue(grant["ip"][0].startswith("tcp:"))
            self.assertNotIn("app", grant)
        self.assertFalse(any(names_o11y(grant["src"]) for grant in self.policy["grants"]))
        for rule in self.policy["acls"]:
            self.assertFalse(names_o11y(rule["src"] + rule["dst"]), rule)
        for rule in self.policy["ssh"]:
            self.assertFalse(names_o11y(rule["src"] + rule["dst"]), rule)

    def test_o11y_services_auto_approved_for_mcp_proxy_only(self) -> None:
        approvers = self.policy["autoApprovers"]
        self.assertEqual(
            {
                service: owners
                for service, owners in approvers["services"].items()
                if service.startswith("svc:o11y-")
            },
            {service: ["tag:mcp-proxy"] for service in self.O11Y_SERVICES},
        )
        for service, owners in approvers["services"].items():
            if service not in self.O11Y_SERVICES:
                self.assertNotIn("tag:mcp-proxy", owners, service)
        self.assertEqual(
            set(approvers),
            {"routes", "exitNode", "services"},
        )
        self.assertNotIn("tag:mcp-proxy", approvers["exitNode"])
        self.assertFalse(any("tag:mcp-proxy" in tags for tags in approvers["routes"].values()))

    # TIN-5125 R-HA-20261210B (cf9bb418) row 8: ProxyGroup `apps` in blahaj
    # (deploy/tailscale/proxygroup-apps.yaml). Its devices carry tag:pg-apps,
    # which only the operator may mint. tag:pg-apps may advertise only the
    # Services named here, starting with the svc:tubebrain-preview pilot.
    # Each svc grant has a device twin to tag:pg-apps on the same port with
    # the same sources (the TIN-4686 neo probe, see the o11y twins above).
    PG_APPS_SERVICES = ("svc:tubebrain-preview",)
    PG_APPS_READERS = [
        "group:dollhouse-admins", "group:dollhouse-users", "tag:dev",
        "tag:dollhouse", "tag:k8s", "tag:k8s-operator",
    ]
    PG_APPS_GRANTS = [
        {"src": PG_APPS_READERS, "dst": ["svc:tubebrain-preview"], "ip": ["tcp:443"]},
        {"src": PG_APPS_READERS, "dst": ["tag:pg-apps"], "ip": ["tcp:443"]},
    ]

    def test_pg_apps_tag_is_minted_by_the_operator_only(self) -> None:
        self.assertEqual(
            self.policy["tagOwners"]["tag:pg-apps"],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        for owners in self.policy["tagOwners"].values():
            self.assertNotIn("tag:pg-apps", owners)

    def test_pg_apps_may_advertise_only_its_named_services(self) -> None:
        approvers = self.policy["autoApprovers"]
        self.assertEqual(
            sorted(
                service for service, owners in approvers["services"].items()
                if "tag:pg-apps" in owners
            ),
            sorted(self.PG_APPS_SERVICES),
        )
        for service in self.PG_APPS_SERVICES:
            self.assertEqual(approvers["services"][service], ["tag:pg-apps"])
        # Never a route, exit node or voter-subnet approver.
        self.assertNotIn("tag:pg-apps", approvers["exitNode"])
        self.assertFalse(any("tag:pg-apps" in tags for tags in approvers["routes"].values()))

    def test_pg_apps_grants_are_exact_and_twinned(self) -> None:
        self.assertEqual(
            [
                grant for grant in self.policy["grants"]
                if "tag:pg-apps" in grant["dst"]
                or any(dst in self.PG_APPS_SERVICES for dst in grant["dst"])
            ],
            self.PG_APPS_GRANTS,
        )
        self.assertFalse(any("tag:pg-apps" in grant["src"] for grant in self.policy["grants"]))
        for rule in self.policy["acls"]:
            self.assertFalse(
                any(party.startswith("tag:pg-apps") for party in rule["src"] + rule["dst"]),
                rule,
            )
        for rule in self.policy["ssh"]:
            self.assertNotIn("tag:pg-apps", rule["src"] + rule["dst"])
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn("tag:pg-apps", row["target"])

    def test_pg_apps_readers_match_todays_tag_k8s_443_reach(self) -> None:
        # The pilot keeps who may reach the app: every reader already reaches
        # a tag:k8s proxy on tcp:443 through an ACL today.
        reach = set()
        for rule in self.policy["acls"]:
            if any(dst in ("tag:k8s:*", "tag:k8s:443") for dst in rule["dst"]):
                reach.update(rule["src"])
        self.assertLessEqual(set(self.PG_APPS_READERS), reach)

    def test_o11y_services_change_leaves_tag_mcp_proxy_grants_untouched(self) -> None:
        # The tailnet-acl#29 grants, the TIN-4686 device twins and the honey
        # and bumble tcp:8080 grant (TIN-4655) are the only grants whose
        # destination is tag:mcp-proxy.
        self.assertEqual(
            [grant for grant in self.policy["grants"] if "tag:mcp-proxy" in grant["dst"]],
            self.MCP_PROXY_GRANTS,
        )

    def test_exporter_egress_identity_has_only_the_tcp_metrics_targets(self) -> None:
        tag = "tag:k8s-egress-nodeexporter"
        self.assertEqual(
            self.policy["tagOwners"][tag],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertEqual(
            [grant for grant in self.policy["grants"] if tag in grant["src"]],
            [
                {"src": [tag], "dst": ["tinyland-relay-1", "tinyland-petting-zoo-mini", "tinyland-neo"], "ip": ["tcp:9100"]},
                {"src": [tag], "dst": ["tag:sip-relay"], "ip": ["tcp:9100"]},
            ],
        )
        self.assertFalse(any(tag in rule["src"] for rule in self.policy["acls"]))
        for name, address in {
            "tinyland-relay-1": "100.102.229.122",
            "tinyland-petting-zoo-mini": "100.111.5.80",
            "tinyland-neo": "100.67.93.34",
        }.items():
            self.assertEqual(self.policy["hosts"][name], address)


    # GFTB tsidp, the Cloudflare Access IdP for the members gate (operator
    # rulings 2026-10-03: "lets design and implement both in ultracode";
    # "this is the intent; I can add users to the qa tag as needed"; "Fix
    # both, then I review"). Lab design
    # docs/operations/TAILNET_MEMBERSHIP_DETECTION_DESIGN_2026-10-03.md 4.3.
    #
    # Merging applies, so the change is safe by construction: the IdP node
    # gets a NEW tag, tag:gftb-idp, that no device holds, and every rule that
    # admits people keys on the one QA group, group:gftb-qa. tag:tsidp is
    # held by several existing devices (neo's netmap 2026-10-03: neo,
    # rj-gateway, setec-1, tsidp, tsidp-1, blahaj-doks-router), so its legacy
    # rules are left exactly as on main and pinned below.
    IDP = "tag:gftb-idp"
    QA_GROUP = "group:gftb-qa"
    TSIDP_CAP = "tailscale.com/cap/tsidp"
    IDP_GRANTS = [
        {
            "src": ["group:dollhouse-admins"],
            "dst": ["tag:gftb-idp"],
            "app": {"tailscale.com/cap/tsidp": [{"allow_admin_ui": True}]},
        },
        {
            "src": ["group:gftb-qa"],
            "dst": ["tag:gftb-idp"],
            "app": {"tailscale.com/cap/tsidp": [{
                "extraClaims": {"gftb_member": "true"},
                "includeInUserInfo": True,
            }]},
        },
        {
            "src": ["group:gftb-qa"],
            "dst": ["tag:gftb-idp"],
            "ip": ["tcp:443"],
        },
        # TIN-5371: neo reaches the IdP and may use its admin endpoints; no
        # member capability, no allow_dcr, no extraClaims.
        {
            "src": ["tinyland-neo"],
            "dst": ["tag:gftb-idp"],
            "ip": ["tcp:443"],
        },
        {
            "src": ["tinyland-neo"],
            "dst": ["tag:gftb-idp"],
            "app": {"tailscale.com/cap/tsidp": [{"allow_admin_ui": True}]},
        },
        # Tagged identity for the neo host (TIN-5371): the claim and the
        # identity come from policy; the patched tsidp reads taggedIdentity.
        {
            "src": ["tinyland-neo"],
            "dst": ["tag:gftb-idp"],
            "app": {"tailscale.com/cap/tsidp": [{
                "extraClaims": {"gftb_member": "true"},
                "includeInUserInfo": True,
                "taggedIdentity": {
                    "email": "jess@sulliwood.org",
                    "name": "Jess Sullivan",
                    "subject": "16908883666124",
                },
            }]},
        },
        # IB-5 (Linear TIN-7812 comment b0d7c34e): a scoped exception to
        # TIN-5748. group:icebox-prod reaches the IdP on tcp:443 only, with
        # no tsidp capability: no member claim, admin UI or tagged identity.
        {
            "src": ["group:icebox-prod"],
            "dst": ["tag:gftb-idp"],
            "ip": ["tcp:443"],
        },
    ]
    # Every rule naming tag:tsidp, exactly as on main (1342ef0). Retiring
    # them is a separate change after those devices are retagged.
    LEGACY_TSIDP_ACLS = [
        {
            "action": "accept",
            "src": ["tag:dev"],
            "dst": ["tag:dollhouse:*", "tag:services:*", "tag:k8s:*", "tag:tsidp:*", "autogroup:internet:*"],
        },
        {"action": "accept", "src": ["group:dollhouse-admins", "tag:k8s"], "dst": ["tag:tsidp:*"]},
    ]
    LEGACY_TSIDP_GRANTS = [
        {
            "src": ["tag:tsidp"],
            "dst": ["group:dollhouse-admins"],
            "app": {"tailscale.com/cap/tsidp": [{"admin": ["group:dollhouse-admins"]}]},
        },
    ]

    @staticmethod
    def _names(row):
        """Every identity a rule names: sources, and destinations without
        the ACL port suffix (grants carry ports in "ip" instead)."""
        dst = [entry.rsplit(":", 1)[0] for entry in row["dst"]] if "action" in row else list(row["dst"])
        return set(row["src"]) | set(dst)

    @staticmethod
    def _dst(row):
        return {entry.rsplit(":", 1)[0] for entry in row["dst"]} if "action" in row else set(row["dst"])

    def test_gftb_idp_grants_are_exact_and_current_schema(self) -> None:
        self.assertEqual(
            [row for row in self.policy["grants"] if self.IDP in row["src"] + row["dst"]],
            self.IDP_GRANTS,
        )
        self.assertFalse([row for row in self.policy["acls"] if self.IDP in self._names(row)])

    def test_gftb_member_claim_holders_and_tagged_identity_are_host_only(self) -> None:
        def rules(row):
            return row.get("app", {}).get(self.TSIDP_CAP, [])
        claim = [r["src"] for r in self.policy["grants"] if any("extraClaims" in x for x in rules(r))]
        self.assertEqual(claim, [[self.QA_GROUP], ["tinyland-neo"]])
        tagged = [r["src"] for r in self.policy["grants"] if any("taggedIdentity" in x for x in rules(r))]
        self.assertEqual(tagged, [["tinyland-neo"]])

    def test_allow_admin_ui_holders_are_the_admins_group_and_neo(self) -> None:
        holders = [
            row["src"] for row in self.policy["grants"]
            if any(c.get("allow_admin_ui") for c in row.get("app", {}).get(self.TSIDP_CAP, []))
        ]
        self.assertEqual(holders, [["group:dollhouse-admins"], ["tinyland-neo"], ["group:dollhouse-admins"]])

    def test_gftb_idp_change_leaves_every_existing_device_unaffected(self) -> None:
        """No device that exists today gains or loses anything on merge.

        tag:gftb-idp is new (no device holds it), so a rule whose only
        destination is that tag changes reach only to a node that does not
        exist yet; its sources are user groups, which never match a tagged
        device, so no tagged device gains outbound access. The Funnel attr
        targets that tag alone. group:gftb-qa appears only as a source
        toward new tags, so adding a person to it grants nothing else.
        """
        new_tags = {self.IDP, "tag:gftb-probe"}
        idp_sources_ok = {"tinyland-neo"}
        for row in self.policy["acls"] + self.policy["grants"]:
            if self.IDP in self._names(row):
                self.assertEqual(row["dst"], [self.IDP], row)
                self.assertTrue(all(src.startswith("group:") or src in idp_sources_ok for src in row["src"]), row)
            if self.QA_GROUP in row["src"]:
                self.assertTrue(self._dst(row) <= new_tags, row)
            self.assertNotIn(self.QA_GROUP, row["dst"])
            self.assertNotIn(self.IDP, row["src"])
        attrs = [row for row in self.policy["nodeAttrs"] if self.IDP in row["target"]]
        self.assertEqual(attrs, [{"target": [self.IDP], "attr": ["funnel"]}])
        for row in self.policy["ssh"]:
            self.assertNotIn(self.IDP, row["src"] + row["dst"])
            self.assertNotIn(self.QA_GROUP, row["src"] + row["dst"])
        self.assertNotIn(self.IDP, self.policy["autoApprovers"]["exitNode"])
        self.assertFalse(any(self.IDP in tags for tags in self.policy["autoApprovers"]["routes"].values()))
        self.assertEqual(self.policy["tagOwners"][self.IDP], ["autogroup:admin"])
        self.assertFalse([tag for tag, owners in self.policy["tagOwners"].items() if self.IDP in owners or self.QA_GROUP in owners])
        self.assertNotIn(self.IDP, self.policy["hosts"])

    def test_legacy_tag_tsidp_rules_are_unchanged_from_main(self) -> None:
        self.assertEqual(
            [row for row in self.policy["acls"] if "tag:tsidp" in self._names(row)],
            self.LEGACY_TSIDP_ACLS,
        )
        self.assertEqual(
            [row for row in self.policy["grants"] if "tag:tsidp" in row["src"] + row["dst"]],
            self.LEGACY_TSIDP_GRANTS,
        )
        self.assertFalse(any("tag:tsidp" in row["target"] for row in self.policy["nodeAttrs"]))
        self.assertEqual(
            self.policy["tagOwners"]["tag:tsidp"],
            ["tag:tag-authority", "autogroup:admin", "group:dollhouse-admins"],
        )

    def test_tag_dev_and_tag_k8s_have_no_path_to_the_idp_node(self) -> None:
        # The design narrows tag:dev and tag:k8s away from the IdP. With the
        # IdP on tag:gftb-idp, neither reaches it by any rule; their legacy
        # tag:tsidp:* reach stays with the devices that hold tag:tsidp today.
        for row in self.policy["acls"] + self.policy["grants"]:
            if {"tag:dev", "tag:k8s"} & set(row["src"]):
                self.assertNotIn(self.IDP, self._dst(row), row)
        # Nor does any rule through a destination wide enough to cover a
        # tagged node (see also the CIDR and hosts check for gftb-probe).
        universal = {"*", "autogroup:tagged", "0.0.0.0/0", "::/0", "100.64.0.0/10"}
        for row in self.policy["acls"] + self.policy["grants"]:
            self.assertFalse(universal & self._dst(row), row)

    def test_tsidp_capability_is_least_privilege(self) -> None:
        for grant in self.policy["grants"]:
            for rule in grant.get("app", {}).get(self.TSIDP_CAP, []):
                self.assertNotIn("allow_dcr", rule)
                # No STS or RFC 8707 audience for anyone: the token audience
                # is only the requesting client, the static Access client.
                self.assertNotIn("users", rule)
                self.assertNotIn("resources", rule)
                if grant["dst"] == [self.IDP]:
                    self.assertNotIn("admin", rule)
                if rule.get("allow_admin_ui"):
                    self.assertIn(grant["src"], (["group:dollhouse-admins"], ["tinyland-neo"]))
                if "taggedIdentity" in rule:
                    # Only host grants; subject and email never ride extraClaims.
                    self.assertEqual(grant["src"], ["tinyland-neo"])
                    self.assertEqual(set(rule["taggedIdentity"]), {"subject", "email", "name"})
                    self.assertTrue(all(isinstance(v, str) and v for v in rule["taggedIdentity"].values()))
                    self.assertEqual(rule["taggedIdentity"]["email"], "jess@sulliwood.org")
                    # Operator ruling 2026-10-05, "Numeric WhoIs user id": the id
                    # tsidp uses as sub for the operator's user-owned devices.
                    self.assertRegex(rule["taggedIdentity"]["subject"], r"^[0-9]+$")
                    self.assertFalse({"sub", "subject", "email", "name"} & set(rule.get("extraClaims", {})))
                if "extraClaims" in rule:
                    self.assertIn(grant["src"], ([self.QA_GROUP], ["tinyland-neo"]))
                    # A JSON string, exactly the Access group claim_value.
                    self.assertEqual(rule["extraClaims"], {"gftb_member": "true"})

    # Tailnet-only tsidp for pods (TIN-5669 / TIN-5587; operator ruling
    # R-TSIDP-TAILNET-20261006: tailnet-only, reviewed ACL grant, no Funnel and
    # no public exposure). tag:infra-idp is new and admin-owned, so no device
    # holds it today; the grants take effect only for a node the operator
    # enrols later. The name is pending plan section 5 question 1.
    INFRA_IDP = "tag:infra-idp"
    INFRA_IDP_GRANTS = [
        {
            "src": ["group:dollhouse-admins", "tag:k8s"],
            "dst": ["tag:infra-idp"],
            "ip": ["tcp:443"],
        },
        {
            "src": ["group:dollhouse-admins"],
            "dst": ["tag:infra-idp"],
            "app": {"tailscale.com/cap/tsidp": [{"allow_admin_ui": True}]},
        },
    ]

    def test_infra_idp_grants_are_exact_and_tailnet_only(self) -> None:
        self.assertEqual(
            [row for row in self.policy["grants"] if self.INFRA_IDP in row["src"] + row["dst"]],
            self.INFRA_IDP_GRANTS,
        )
        self.assertFalse([row for row in self.policy["acls"] if self.INFRA_IDP in self._names(row)])
        self.assertEqual(self.policy["tagOwners"][self.INFRA_IDP], ["autogroup:admin"])
        # No Funnel for the tag, directly or through any other target.
        for row in self.policy["nodeAttrs"]:
            if "funnel" in row["attr"]:
                self.assertNotIn(self.INFRA_IDP, row["target"], row)
                self.assertFalse({"*", "autogroup:tagged", "autogroup:member"} & set(row["target"]), row)
        for row in self.policy["ssh"]:
            self.assertNotIn(self.INFRA_IDP, row["src"] + row["dst"])
        self.assertNotIn(self.INFRA_IDP, self.policy["autoApprovers"]["exitNode"])
        self.assertFalse(any(self.INFRA_IDP in tags for tags in self.policy["autoApprovers"]["routes"].values()))
        self.assertNotIn(self.INFRA_IDP, self.policy["hosts"])
        self.assertFalse([t for t, owners in self.policy["tagOwners"].items() if self.INFRA_IDP in owners])

    def test_infra_idp_is_separate_from_the_gftb_idp_and_legacy_tsidp(self) -> None:
        for row in self.policy["acls"] + self.policy["grants"]:
            if self.INFRA_IDP in self._names(row):
                self.assertNotIn(self.IDP, self._names(row), row)
                self.assertNotIn("tag:tsidp", self._names(row), row)
                self.assertNotIn(self.QA_GROUP, self._names(row), row)
        for rule_row in self.policy["grants"]:
            for rule in rule_row.get("app", {}).get(self.TSIDP_CAP, []):
                if rule_row["dst"] == [self.INFRA_IDP]:
                    self.assertEqual(set(rule), {"allow_admin_ui"})

    def test_k8s_operator_connector_routes_are_approved_and_reachable(self) -> None:
        routes = self.policy["autoApprovers"]["routes"]
        for cidr in ("10.244.0.0/16", "10.245.0.0/16"):
            self.assertEqual(routes[cidr], ["tag:k8s-operator"])
        self.assertEqual(
            [row for row in self.policy["acls"] if "10.244.0.0/16:*" in row["dst"]],
            [
                {
                    "action": "accept",
                    "src": ["group:dollhouse-admins", "tag:dev"],
                    "dst": ["10.244.0.0/16:*", "10.245.0.0/16:*"],
                }
            ],
        )

    def test_idp_reach_is_the_qa_group_and_the_neo_host(self) -> None:
        reach = [row for row in self.policy["grants"] if row["dst"] == [self.IDP] and "ip" in row]
        self.assertEqual(
            reach,
            [
                {"src": [self.QA_GROUP], "dst": [self.IDP], "ip": ["tcp:443"]},
                {"src": ["tinyland-neo"], "dst": [self.IDP], "ip": ["tcp:443"]},
                # IB-5, TIN-7812 b0d7c34e: scoped exception to TIN-5748.
                {"src": ["group:icebox-prod"], "dst": [self.IDP], "ip": ["tcp:443"]},
            ],
        )
        self.assertEqual(self.policy["groups"][self.QA_GROUP], ["jsullivan2@gmail.com", "jess@sulliwood.org"])

    def test_funnel_only_for_dollhouse_and_gftb_idp(self) -> None:
        funnel = [row for row in self.policy["nodeAttrs"] if "funnel" in row["attr"]]
        self.assertEqual(
            funnel,
            [
                {"target": ["tag:dollhouse"], "attr": ["funnel"]},
                {"target": [self.IDP], "attr": ["funnel"]},
            ],
        )

    # R-C557 (TIN-6192 comment 94eb75c0) and R-C560 (TIN-6192 comment
    # aa9f7910). honey's Tailscale operator API server proxy
    # (ts-operator-honey, tag:k8s-operator, listening on :443) reads
    # tailscale.com/cap/kubernetes from WhoIs of the caller, so a cap only
    # reaches the proxy through a grant whose src is the caller and whose dst
    # is the proxy tag. The CI row below is inert until blahaj sets
    # apiServerProxyConfig.mode to "true" (auth mode).
    K8S_CAP = "tailscale.com/cap/kubernetes"
    CI_EPHEMERAL = "tag:tinyland-lab-ci-ephemeral"
    K8S_OPERATOR = "tag:k8s-operator"

    def _kubernetes_cap_grants(self) -> list:
        return [row for row in self.policy["grants"] if self.K8S_CAP in row.get("app", {})]

    def test_kubernetes_cap_grants_are_exactly_the_ci_row(self) -> None:
        # R-C560 "Delete it (Recommended)": the reversed system:masters row is
        # gone, so the CI grant (R-C557, R-C561 "Keep the tag") is the only
        # kubernetes-cap grant.
        self.assertEqual(
            self._kubernetes_cap_grants(),
            [
                {
                    "src": [self.CI_EPHEMERAL],
                    "dst": [self.K8S_OPERATOR],
                    "app": {self.K8S_CAP: [{"impersonate": {"groups": ["adi-sms-deployers"]}}]},
                    "ip": ["tcp:443"],
                },
            ],
        )

    def test_no_grant_carries_system_masters(self) -> None:
        # R-C560: cluster-admin stays on direct :6443 with a kubeconfig. No
        # grant on any surface, in any direction or cap, names system:masters.
        for row in self.policy["grants"]:
            self.assertNotIn("system:masters", json.dumps(row), row)
        self.assertNotIn("system:masters", json.dumps(self.policy))

    def test_ci_proxy_grant_is_tcp_443_and_one_namespaced_group(self) -> None:
        # R-C557: the CI tag reaches the proxy on tcp:443 only, impersonated
        # as adi-sms-deployers only, and no other surface gives it the proxy
        # tag, the cap, or a new destination.
        ci_rows = [
            (surface, row)
            for surface in ("acls", "grants", "ssh")
            for row in self.policy[surface]
            if self.CI_EPHEMERAL in row["src"]
        ]
        self.assertEqual(
            ci_rows,
            [
                ("acls", {
                    "action": "accept",
                    "src": [self.CI_EPHEMERAL, "tag:tinyland-lab-deploy"],
                    "dst": ["tag:dev:22", "tag:tinyland-lab-common:22"],
                }),
                ("acls", {"action": "accept", "src": [self.CI_EPHEMERAL], "dst": ["tag:dev:*"]}),
                ("grants", {
                    "src": [self.CI_EPHEMERAL],
                    "dst": [self.K8S_OPERATOR],
                    "app": {self.K8S_CAP: [{"impersonate": {"groups": ["adi-sms-deployers"]}}]},
                    "ip": ["tcp:443"],
                }),
                ("ssh", {
                    "action": "accept",
                    "src": [self.CI_EPHEMERAL, "tag:tinyland-lab-deploy"],
                    "dst": ["tag:dev", "tag:tinyland-lab-common"],
                    "users": ["jsullivan2", "jess", "autogroup:nonroot"],
                }),
            ],
        )
        self.assertFalse(any(self.CI_EPHEMERAL in row["dst"] for row in self.policy["grants"]))

    def test_only_operator_user_groups_and_the_ci_tag_reach_the_proxy_tag(self) -> None:
        # blahaj condition 5 (TIN-6192 2e02c184): no broader rule already
        # reaches tag:k8s-operator. Tagged callers without a cap would be
        # impersonated with their tags as groups, so any new tagged source
        # here needs its own review.
        reaching = []
        for surface in ("acls", "grants"):
            for row in self.policy[surface]:
                if any(d == self.K8S_OPERATOR or d.startswith(self.K8S_OPERATOR + ":") or d.startswith("*")
                       for d in row["dst"]):
                    reaching.append((surface, row["src"]))
        self.assertEqual(
            reaching,
            [
                ("acls", ["group:dollhouse-admins", "group:dollhouse-users"]),
                ("grants", [self.CI_EPHEMERAL]),
            ],
        )

    def test_policy_tests_pin_ci_proxy_reach_and_closed_apiserver_hosts(self) -> None:
        tests = self.policy["tests"]
        self.assertEqual(
            tests,
            [
                {
                    "src": self.CI_EPHEMERAL,
                    "proto": "tcp",
                    "accept": ["tag:k8s-operator:443", "tag:dev:22"],
                    "deny": [
                        "tinyland-honey:6443",
                        "tinyland-honey:443",
                        "tinyland-bumble:6443",
                        "tinyland-sting:6443",
                    ],
                },
                {
                    "src": "tag:tinyland-lab-deploy",
                    "proto": "tcp",
                    "accept": ["tag:dev:22"],
                    "deny": ["tag:k8s-operator:443", "tinyland-honey:6443"],
                },
                {
                    "src": self.PRINTSTACK,
                    "proto": "tcp",
                    "accept": ["tinyland-mbp-13:443"],
                    "deny": [
                        "tinyland-mbp-13:7125",
                        "tinyland-mbp-13:22",
                        "tinyland-honey:6443",
                    ],
                },
                {
                    "src": "jess@sulliwood.org",
                    "proto": "tcp",
                    "accept": ["tag:printstack:443"],
                    "deny": ["tag:printstack:22"],
                },
                *self.SOFTPROXY_POLICY_TESTS,
                *self.SOFTPROXY_EDGE_POLICY_TESTS,
                *self.CADE_HERMES_POLICY_TESTS,
                *self.ANNOTATE_POLICY_TESTS,
                self.ANNOTATE_UPSTREAM_POLICY_TEST,
                self.MX_RELAY_POLICY_TEST,
                self.HONEY_TO_RELAY_POLICY_TEST,
                self.NEO_TO_RELAY_POLICY_TEST,
                self.ADMIN_USER_TO_RELAY_POLICY_TEST,
                self.EXPORTER_EGRESS_POLICY_TEST,
                *self.POST_RETAG_RATCHET_TESTS,
                *self.ICEBOX_POLICY_TESTS,
                *self.SIP_RELAY_POLICY_TESTS,
                *self.APP_EDGE_POLICY_TESTS,
                *self.MURMUR_API_POLICY_TESTS,
                *self.MURMUR_TAGS_POLICY_TESTS,
                *self.PENGUINCAM_POLICY_TESTS,
                *self.GF_DEVELOPER_POLICY_TESTS,
                *self.STAGE_EDGE_POLICY_TESTS,
                *self.MURMUR_RECEIVER_POLICY_TESTS,
                *self.NODE_EDGE_POLICY_TESTS,
                *self.LIVEKIT_MEDIA_POLICY_TESTS,
                *self.CADE_MEMORY_WRITER_POLICY_TESTS,
                self.GF_POOL_CELL_EGRESS_POLICY_TEST,
                self.MAIL_STANDBY_MX_POLICY_TEST,
                self.OFFSITE_LMTP_POLICY_TEST,
                self.WITNESS_DB_POLICY_TEST,
                self.HONEY_SEEN_POLICY_TEST,
                *FOUNDER_POLICY_TESTS,
            ],
        )
        # Every field is set, so the post-write read-back cannot drop an
        # empty key and change the canonical digest.
        for entry in tests:
            self.assertEqual(set(entry), {"src", "proto", "accept", "deny"})
            self.assertTrue(entry["accept"] and entry["deny"])
        hosts = self.policy["hosts"]
        for name in ("tinyland-honey", "tinyland-bumble", "tinyland-sting"):
            self.assertIn(name, hosts)

    # tag:printstack (R-GOLIVE-20261020-c, operator 2026-10-20, TIN-6787:
    # "Approve the tag:printstack ACL change", narrow form). The honey
    # Tailscale operator mints the printstack Ingress and egress proxies with
    # it. Exactly two grants, both tcp:443: egress to mbp-13, and the
    # operator's devices plus the agent seats in to the Ingress proxies.
    PRINTSTACK = "tag:printstack"
    MBP_13 = "tinyland-mbp-13"
    PRINTSTACK_SEATS = ["tinyland-neo", "tinyland-sting", "tinyland-petting-zoo-mini"]

    def test_printstack_tag_is_owned_by_the_kubernetes_operator_like_mcp_proxy(self) -> None:
        self.assertEqual(
            self.policy["tagOwners"][self.PRINTSTACK],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        # tag:k8s-operator ownership is not broadened by this change.
        self.assertEqual(
            self.policy["tagOwners"]["tag:k8s-operator"],
            ["tag:tag-authority", "tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertEqual(self.policy["hosts"][self.MBP_13], "100.122.197.52")
        for seat in self.PRINTSTACK_SEATS:
            self.assertIn(seat, self.policy["hosts"])

    def test_printstack_grants_are_exactly_two_tcp_443_rows(self) -> None:
        tag = self.PRINTSTACK
        references = [
            (surface, rule)
            for surface in ("acls", "grants", "ssh")
            for rule in self.policy[surface]
            if any(
                endpoint == tag or endpoint.startswith(f"{tag}:")
                for key in ("src", "dst")
                for endpoint in rule.get(key, [])
            )
        ]
        self.assertEqual(
            references,
            [
                ("grants", {"src": [tag], "dst": [self.MBP_13], "ip": ["tcp:443"]}),
                ("grants", {
                    "src": ["group:dollhouse-admins"] + self.PRINTSTACK_SEATS,
                    "dst": [tag],
                    "ip": ["tcp:443"],
                }),
            ],
        )
        # The mbp-13 alias is reached by nothing but the printstack egress row.
        self.assertEqual(
            [row for row in self.policy["grants"] if self.MBP_13 in row["dst"]],
            [{"src": [tag], "dst": [self.MBP_13], "ip": ["tcp:443"]}],
        )
        for rule in self.policy["acls"]:
            self.assertFalse(any(d.startswith(self.MBP_13 + ":") for d in rule["dst"]))
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(tag, row["target"])
        for tags in self.policy["autoApprovers"]["routes"].values():
            self.assertNotIn(tag, tags)

    # tag:softproxy (GO-02 step 1, Linear TIN-7729). xoxd-ai/softproxy SP-1
    # keeps it tailnet only with Funnel off, and SP-25 gives it its own
    # tailscale node. The one grant lets the operator's own untagged devices
    # and neo reach it on tcp:443. Jess works on neo, a tagged device no
    # group matches (Jess 2026-10-30, softproxy seat session, TIN-7729).
    # The softproxy.xoxd.ai route (TIN-7371) adds one more inbound row, from
    # tag:softproxy-upstream on tcp:443. Nothing else names it, so it has no
    # outbound reach, no Funnel, no SSH and no autoApprover.
    SOFTPROXY = "tag:softproxy"
    SOFTPROXY_GRANT = {
        "src": [
            "group:dollhouse-admins",
            "tinyland-neo",
            "tinyland-sting",
            "tinyland-petting-zoo-mini",
        ],
        "dst": ["tag:softproxy"],
        "ip": ["tcp:443"],
    }
    SOFTPROXY_POLICY_TESTS = [
        {
            "src": "jess@sulliwood.org",
            "proto": "tcp",
            "accept": ["tag:softproxy:443"],
            "deny": [
                "tag:softproxy:80",
                "tag:softproxy:22",
                "tag:softproxy:8080",
                "tag:softproxy:43140",
            ],
        },
        {
            "src": "jsullivan2@gmail.com",
            "proto": "tcp",
            "accept": ["tag:softproxy:443"],
            "deny": ["tag:softproxy:80", "tag:softproxy:22"],
        },
        {
            "src": "tag:dev",
            "proto": "tcp",
            "accept": ["tag:dev:22"],
            "deny": ["tag:softproxy:443", "tag:softproxy:80"],
        },
        {
            "src": "tag:dollhouse",
            "proto": "tcp",
            "accept": ["tag:dollhouse:22"],
            "deny": ["tag:softproxy:443", "tag:softproxy:80"],
        },
        {
            "src": "tag:k8s-operator",
            "proto": "tcp",
            "accept": ["tag:k8s:443"],
            "deny": ["tag:softproxy:443", "tag:softproxy:80"],
        },
        {
            "src": "tag:mcp-proxy",
            "proto": "tcp",
            "accept": ["tag:mcp-proxy:3100"],
            "deny": ["tag:softproxy:443", "tag:softproxy:80"],
        },
        {
            "src": "tinyland-neo",
            "proto": "tcp",
            "accept": ["tag:softproxy:443"],
            "deny": [
                "tag:softproxy:80",
                "tag:softproxy:22",
                "tag:softproxy:8080",
                "tag:softproxy:43140",
            ],
        },
        {
            "src": "tinyland-sting",
            "proto": "tcp",
            "accept": [
                "tinyland-loki-observability:3100",
                "tag:softproxy:443",
                "tag:softproxy-edge:443",
            ],
            "deny": [
                "tag:softproxy:80",
                "tag:softproxy:22",
                "tag:softproxy:8080",
                "tag:softproxy-edge:80",
                "tag:softproxy-edge:22",
            ],
        },
        {
            "src": "tinyland-petting-zoo-mini",
            "proto": "tcp",
            "accept": ["tag:softproxy:443", "tag:softproxy-edge:443"],
            "deny": [
                "tag:softproxy:80",
                "tag:softproxy:22",
                "tag:softproxy:8080",
                "tag:softproxy-edge:80",
                "tag:softproxy-edge:22",
            ],
        },
    ]

    def test_softproxy_tag_is_admin_owned_and_owns_no_tag(self) -> None:
        tag = self.SOFTPROXY
        self.assertEqual(self.policy["tagOwners"][tag], ["autogroup:admin"])
        self.assertFalse([t for t, owners in self.policy["tagOwners"].items() if tag in owners])
        self.assertNotIn(tag, self.policy["hosts"])

    def test_softproxy_inbound_is_the_direct_row_and_the_route_upstream(self) -> None:
        tag = self.SOFTPROXY
        references = [
            (surface, rule)
            for surface in ("acls", "grants", "ssh")
            for rule in self.policy[surface]
            if any(
                endpoint == tag or endpoint.startswith(f"{tag}:")
                for key in ("src", "dst")
                for endpoint in rule.get(key, [])
            )
        ]
        # The direct ts.net row stays unchanged, and the route's upstream
        # row follows it (TIN-7371).
        self.assertEqual(
            references,
            [("grants", self.SOFTPROXY_GRANT), ("grants", self.SOFTPROXY_UPSTREAM_GRANT)],
        )
        # Four sources: the operator's group and 3 host aliases, 2 by SPR-337.
        self.assertEqual(len(references[0][1]["src"]), 4)
        # Each host source is one tailnet address.
        self.assertEqual(self.policy["hosts"]["tinyland-neo"], "100.67.93.34")
        self.assertEqual(self.policy["hosts"]["tinyland-sting"], "100.85.46.118")
        self.assertEqual(self.policy["hosts"]["tinyland-petting-zoo-mini"], "100.111.5.80")
        # The source group is exactly the operator's two identities.
        self.assertEqual(
            self.policy["groups"]["group:dollhouse-admins"],
            ["jsullivan2@gmail.com", "jess@sulliwood.org"],
        )

    def test_softproxy_is_tailnet_only_with_no_node_attr_or_auto_approver(self) -> None:
        tag = self.SOFTPROXY
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(tag, row["target"], row)
            if "funnel" in row["attr"]:
                self.assertFalse({"*", "autogroup:tagged", "autogroup:member"} & set(row["target"]), row)
        for tags in self.policy["autoApprovers"]["routes"].values():
            self.assertNotIn(tag, tags)
        self.assertNotIn(tag, self.policy["autoApprovers"]["exitNode"])
        for tags in self.policy["autoApprovers"]["services"].values():
            self.assertNotIn(tag, tags)

    # softproxy.xoxd.ai route (Linear TIN-7371; SP-133, TIN-7125 comment
    # cd969795; xoxd-ai/blahaj#2455 runbook precondition P1). The honey
    # Tailscale operator mints tag:softproxy-edge for the softproxy-xoxd
    # LoadBalancer device and tag:softproxy-upstream for the egress proxy to
    # the softproxy node. Two grants, both tcp:443: the tag:softproxy sources
    # reach the edge, and the upstream reaches tag:softproxy. The edge is
    # never a source and the upstream never a destination. Neither tag has a
    # nodeAttr, Funnel, autoApprover or SSH rule.
    SOFTPROXY_EDGE = "tag:softproxy-edge"
    SOFTPROXY_UPSTREAM = "tag:softproxy-upstream"
    SOFTPROXY_EDGE_GRANT = {
        "src": [
            "group:dollhouse-admins",
            "tinyland-neo",
            "tinyland-sting",
            "tinyland-petting-zoo-mini",
        ],
        "dst": ["tag:softproxy-edge"],
        "ip": ["tcp:443"],
    }
    # Visibility only: nothing serves tcp:9, and the pin drift probe needs the
    # edge in honey's netmap (TIN-7371 adee6cf2).
    SOFTPROXY_EDGE_PEER_GRANT = {
        "src": ["tinyland-honey"],
        "dst": ["tag:softproxy-edge"],
        "ip": ["tcp:9"],
    }
    SOFTPROXY_UPSTREAM_GRANT = {
        "src": ["tag:softproxy-upstream"],
        "dst": ["tag:softproxy"],
        "ip": ["tcp:443"],
    }
    SOFTPROXY_EDGE_SOURCE_DENY = [
        "tag:softproxy-edge:80",
        "tag:softproxy-edge:22",
        "tag:softproxy-edge:8080",
        "tag:softproxy-edge:43140",
    ]
    SOFTPROXY_EDGE_OTHER_DENY = [
        "tag:softproxy-edge:443",
        "tag:softproxy-edge:80",
        "tag:softproxy-upstream:443",
        "tag:softproxy-upstream:80",
    ]
    SOFTPROXY_EDGE_POLICY_TESTS = [
        {
            "src": "jess@sulliwood.org",
            "proto": "tcp",
            "accept": ["tag:softproxy-edge:443"],
            "deny": SOFTPROXY_EDGE_SOURCE_DENY,
        },
        {
            "src": "jsullivan2@gmail.com",
            "proto": "tcp",
            "accept": ["tag:softproxy-edge:443"],
            "deny": SOFTPROXY_EDGE_SOURCE_DENY,
        },
        {
            "src": "tinyland-neo",
            "proto": "tcp",
            "accept": ["tag:softproxy-edge:443"],
            "deny": SOFTPROXY_EDGE_SOURCE_DENY,
        },
        {
            "src": "tinyland-honey",
            "proto": "tcp",
            "accept": ["tag:softproxy-edge:9"],
            "deny": [
                "tag:softproxy-edge:443",
                "tag:softproxy-edge:80",
                "tag:softproxy-edge:22",
                "tag:softproxy:443",
                "tag:softproxy-upstream:443",
            ],
        },
        {
            "src": "tag:softproxy-upstream",
            "proto": "tcp",
            "accept": ["tag:softproxy:443"],
            "deny": [
                "tag:softproxy:80",
                "tag:softproxy:22",
                "tag:softproxy:43140",
                "tag:softproxy-edge:443",
                "tag:softproxy-upstream:443",
                "tag:dollhouse:22",
                "tag:k8s-operator:443",
                "tinyland-honey:22",
                "tinyland-honey:443",
                "tinyland-honey:6443",
                "tinyland-neo:22",
                "tinyland-sting:22",
                "ai:443",
                "192.168.30.105:22",
            ],
        },
        {
            "src": "tag:dev",
            "proto": "tcp",
            "accept": ["tag:dev:22"],
            "deny": SOFTPROXY_EDGE_OTHER_DENY,
        },
        {
            "src": "tag:dollhouse",
            "proto": "tcp",
            "accept": ["tag:dollhouse:22"],
            "deny": SOFTPROXY_EDGE_OTHER_DENY,
        },
        {
            "src": "tag:k8s-operator",
            "proto": "tcp",
            "accept": ["tag:k8s:443"],
            "deny": SOFTPROXY_EDGE_OTHER_DENY,
        },
        {
            "src": "tag:mcp-proxy",
            "proto": "tcp",
            "accept": ["tag:mcp-proxy:3100"],
            "deny": SOFTPROXY_EDGE_OTHER_DENY,
        },
        {
            "src": "tinyland-sting",
            "proto": "tcp",
            "accept": ["tinyland-loki-observability:3100", "tag:softproxy-edge:443"],
            "deny": [
                "tag:softproxy-edge:80",
                "tag:softproxy-upstream:443",
                "tag:softproxy-upstream:80",
            ],
        },
    ]

    def _references(self, tag: str) -> list:
        return [
            (surface, rule)
            for surface in ("acls", "grants", "ssh")
            for rule in self.policy[surface]
            if any(
                endpoint == tag or endpoint.startswith(f"{tag}:")
                for key in ("src", "dst")
                for endpoint in rule.get(key, [])
            )
        ]

    def test_softproxy_route_tags_are_owned_by_the_kubernetes_operator(self) -> None:
        owners = ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"]
        for tag in (self.SOFTPROXY_EDGE, self.SOFTPROXY_UPSTREAM):
            self.assertEqual(self.policy["tagOwners"][tag], owners)
            # Neither tag owns a tag, and neither is a host alias.
            self.assertFalse([t for t, o in self.policy["tagOwners"].items() if tag in o])
            self.assertNotIn(tag, self.policy["hosts"])
        # tag:k8s and tag:k8s-operator ownership is not broadened.
        k8s_owners = [
            "tag:tag-authority", "tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins",
        ]
        self.assertEqual(self.policy["tagOwners"]["tag:k8s-operator"], k8s_owners)
        self.assertEqual(self.policy["tagOwners"]["tag:k8s"], k8s_owners)

    def test_softproxy_edge_has_one_tcp_443_grant_and_the_honey_peer_row(self) -> None:
        self.assertEqual(
            self._references(self.SOFTPROXY_EDGE),
            [("grants", self.SOFTPROXY_EDGE_GRANT), ("grants", self.SOFTPROXY_EDGE_PEER_GRANT)],
        )
        # The edge has the same sources as the direct node: SPR-337's two seat
        # hosts reach both, for the cade-infra#139 gate seat route (TIN-7125).
        self.assertEqual(self.SOFTPROXY_EDGE_GRANT["src"], self.SOFTPROXY_GRANT["src"])

    def test_softproxy_upstream_reaches_only_softproxy_on_tcp_443(self) -> None:
        self.assertEqual(
            self._references(self.SOFTPROXY_UPSTREAM),
            [("grants", self.SOFTPROXY_UPSTREAM_GRANT)],
        )

    def test_softproxy_route_tags_have_no_node_attr_ssh_or_auto_approver(self) -> None:
        for tag in (self.SOFTPROXY_EDGE, self.SOFTPROXY_UPSTREAM):
            for row in self.policy["nodeAttrs"]:
                self.assertNotIn(tag, row["target"], row)
            for row in self.policy["ssh"]:
                self.assertNotIn(tag, row["src"], row)
                self.assertNotIn(tag, row["dst"], row)
            for tags in self.policy["autoApprovers"]["routes"].values():
                self.assertNotIn(tag, tags)
            self.assertNotIn(tag, self.policy["autoApprovers"]["exitNode"])
            for tags in self.policy["autoApprovers"]["services"].values():
                self.assertNotIn(tag, tags)

    def test_no_wide_selector_reaches_softproxy(self) -> None:
        # The reference check sees only rules that name the tag. A "*" or
        # autogroup:tagged destination, or a tailnet CIDR wider than one
        # address, would reach the node without naming it.
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        for surface in ("acls", "grants"):
            for rule in self.policy[surface]:
                for endpoint in rule["dst"]:
                    host = endpoint.rpartition(":")[0] if surface == "acls" else endpoint
                    self.assertNotIn(host, {"*", "autogroup:tagged"}, rule)
                    try:
                        network = ipaddress.ip_network(host, strict=False)
                    except ValueError:
                        continue
                    if network.version == 4 and network.overlaps(cgnat):
                        self.assertEqual(network.num_addresses, 1, rule)
        for alias, address in self.policy["hosts"].items():
            network = ipaddress.ip_network(address, strict=False)
            if network.version == 4 and network.overlaps(cgnat):
                self.assertEqual(network.num_addresses, 1, alias)

    # Cade Hermes front (Linear TIN-7536, front act 6; decision D3 in
    # TIN-7536 fba76449; xoxd-ai/blahaj#2505). Two tags and no rule. The grant
    # from the upstream to the front on tcp:443 is front act 9, after R14.
    CADE_HERMES_FRONT = "tag:cade-hermes-front"
    CADE_HERMES_UPSTREAM = "tag:cade-hermes-upstream"
    CADE_HERMES_DENY = [
        "tag:cade-hermes-front:443",
        "tag:cade-hermes-front:80",
        "tag:cade-hermes-front:22",
        "tag:cade-hermes-front:43141",
        "tag:cade-hermes-front:43142",
        "tag:cade-hermes-upstream:443",
        "tag:cade-hermes-upstream:80",
    ]
    CADE_HERMES_POLICY_TESTS = [
        {"src": src, "proto": "tcp", "accept": [accept], "deny": deny}
        # A comprehension in a class body sees class names only in its first clause.
        for deny in (CADE_HERMES_DENY,)
        for src, accept in (
            ("jess@sulliwood.org", "tag:softproxy:443"),
            ("jsullivan2@gmail.com", "tag:softproxy:443"),
            ("tinyland-neo", "tag:softproxy-edge:443"),
            ("tinyland-sting", "tag:softproxy-edge:443"),
            ("tinyland-petting-zoo-mini", "tag:softproxy-edge:443"),
            ("tinyland-honey", "tag:softproxy-edge:9"),
            ("tag:dev", "tag:dev:22"),
            ("tag:dollhouse", "tag:dollhouse:22"),
            ("tag:k8s-operator", "tag:k8s:443"),
            ("tag:mcp-proxy", "tag:mcp-proxy:3100"),
            ("tag:softproxy-upstream", "tag:softproxy:443"),
        )
    ]

    def test_cade_hermes_front_is_admin_owned_and_upstream_is_operator_owned(self) -> None:
        self.assertEqual(self.policy["tagOwners"][self.CADE_HERMES_FRONT], ["autogroup:admin"])
        self.assertEqual(
            self.policy["tagOwners"][self.CADE_HERMES_UPSTREAM],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        for tag in (self.CADE_HERMES_FRONT, self.CADE_HERMES_UPSTREAM):
            self.assertFalse([t for t, o in self.policy["tagOwners"].items() if tag in o])
            self.assertNotIn(tag, self.policy["hosts"])

    def test_no_rule_names_a_cade_hermes_tag_before_front_act_9(self) -> None:
        self.assertEqual(self._references(self.CADE_HERMES_FRONT), [])
        self.assertEqual(self._references(self.CADE_HERMES_UPSTREAM), [])

    def test_no_policy_test_uses_a_cade_hermes_tag_as_a_source_before_front_act_9(self) -> None:
        sources = [row["src"] for row in self.policy["tests"]]
        self.assertNotIn(self.CADE_HERMES_FRONT, sources)
        self.assertNotIn(self.CADE_HERMES_UPSTREAM, sources)

    def test_cade_hermes_tags_have_no_node_attr_ssh_or_auto_approver(self) -> None:
        for tag in (self.CADE_HERMES_FRONT, self.CADE_HERMES_UPSTREAM):
            for row in self.policy["nodeAttrs"]:
                self.assertNotIn(tag, row["target"], row)
            for row in self.policy["ssh"]:
                self.assertNotIn(tag, row["src"], row)
                self.assertNotIn(tag, row["dst"], row)
            for tags in self.policy["autoApprovers"]["routes"].values():
                self.assertNotIn(tag, tags)
            self.assertNotIn(tag, self.policy["autoApprovers"]["exitNode"])
            for tags in self.policy["autoApprovers"]["services"].values():
                self.assertNotIn(tag, tags)

    # annotate.xoxd.ai route (Linear TIN-8117; Jess, comments 54098524 and
    # ab8be277: "Neo's node address (Recommended)"; xoxd-ai/blahaj#2566, P1a).
    # Three tags and two grants: neo reaches the edge device on tcp:443 (P1a),
    # and the upstream reaches the node on tcp:443 (P1b, after readback 5).
    ANNOTATE = "tag:annotate"
    ANNOTATE_EDGE = "tag:annotate-edge"
    ANNOTATE_UPSTREAM = "tag:annotate-upstream"
    ANNOTATE_EDGE_GRANT = {
        "src": ["tinyland-neo"],
        "dst": ["tag:annotate-edge"],
        "ip": ["tcp:443"],
    }
    ANNOTATE_UPSTREAM_GRANT = {
        "src": ["tag:annotate-upstream"],
        "dst": ["tag:annotate"],
        "ip": ["tcp:443"],
    }
    ANNOTATE_UPSTREAM_POLICY_TEST = {
        "src": "tag:annotate-upstream",
        "proto": "tcp",
        "accept": ["tag:annotate:443"],
        "deny": [
            "tag:annotate:80",
            "tag:annotate:22",
            "tag:annotate-edge:443",
            "tag:annotate-upstream:443",
            "tag:softproxy:443",
            "tag:softproxy-edge:443",
            "tag:dollhouse:22",
            "tag:k8s-operator:443",
            "tinyland-honey:22",
            "tinyland-honey:443",
            "tinyland-honey:6443",
            "tinyland-neo:22",
            "tinyland-sting:22",
            "ai:443",
            "192.168.30.105:22",
        ],
    }
    ANNOTATE_DENY = [
        "tag:annotate-edge:443",
        "tag:annotate-edge:80",
        "tag:annotate:443",
        "tag:annotate:80",
        "tag:annotate-upstream:443",
    ]
    ANNOTATE_POLICY_TESTS = [
        {
            "src": "tinyland-neo",
            "proto": "tcp",
            "accept": ["tag:annotate-edge:443"],
            "deny": [
                "tag:annotate-edge:80",
                "tag:annotate-edge:22",
                "tag:annotate:443",
                "tag:annotate:80",
                "tag:annotate-upstream:443",
            ],
        },
    ] + [
        {"src": src, "proto": "tcp", "accept": [accept], "deny": deny + extra}
        # A comprehension in a class body sees class names only in its first clause.
        for deny in (ANNOTATE_DENY,)
        for src, accept, extra in (
            ("jess@sulliwood.org", "tag:softproxy:443", []),
            ("jsullivan2@gmail.com", "tag:softproxy:443", []),
            ("tinyland-sting", "tag:softproxy-edge:443", []),
            ("tinyland-petting-zoo-mini", "tag:softproxy-edge:443", []),
            ("tinyland-honey", "tag:softproxy-edge:9", ["tag:annotate-edge:9"]),
            ("tag:dev", "tag:dev:22", []),
            ("tag:dollhouse", "tag:dollhouse:22", []),
            ("tag:k8s-operator", "tag:k8s:443", []),
            ("tag:mcp-proxy", "tag:mcp-proxy:3100", []),
            ("tag:softproxy-upstream", "tag:softproxy:443", []),
        )
    ]

    def test_annotate_node_is_admin_owned_and_route_tags_are_operator_owned(self) -> None:
        self.assertEqual(self.policy["tagOwners"][self.ANNOTATE], ["autogroup:admin"])
        for tag in (self.ANNOTATE_EDGE, self.ANNOTATE_UPSTREAM):
            self.assertEqual(
                self.policy["tagOwners"][tag],
                ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
            )
        for tag in (self.ANNOTATE, self.ANNOTATE_EDGE, self.ANNOTATE_UPSTREAM):
            self.assertFalse([t for t, o in self.policy["tagOwners"].items() if tag in o])
            self.assertNotIn(tag, self.policy["hosts"])

    def test_the_annotate_grants_are_neo_to_the_edge_and_upstream_to_the_node(self) -> None:
        self.assertEqual(
            self._references(self.ANNOTATE_EDGE), [("grants", self.ANNOTATE_EDGE_GRANT)]
        )
        self.assertEqual(
            self._references(self.ANNOTATE), [("grants", self.ANNOTATE_UPSTREAM_GRANT)]
        )
        self.assertEqual(
            self._references(self.ANNOTATE_UPSTREAM), [("grants", self.ANNOTATE_UPSTREAM_GRANT)]
        )

    def test_the_annotate_source_is_neo_alone_by_its_one_address(self) -> None:
        # Jess ruled neo's node address, not a group and not a new tag on neo.
        address = ipaddress.ip_network(self.policy["hosts"]["tinyland-neo"], strict=False)
        self.assertEqual(address.num_addresses, 1)
        self.assertEqual(self.ANNOTATE_EDGE_GRANT["src"], ["tinyland-neo"])

    def test_only_the_upstream_is_an_annotate_policy_test_source(self) -> None:
        sources = [row["src"] for row in self.policy["tests"]]
        for tag in (self.ANNOTATE, self.ANNOTATE_EDGE):
            self.assertNotIn(tag, sources)
        self.assertEqual(sources.count(self.ANNOTATE_UPSTREAM), 1)
        for row in (*self.ANNOTATE_POLICY_TESTS, self.ANNOTATE_UPSTREAM_POLICY_TEST):
            self.assertIn(row, self.policy["tests"])

    def test_annotate_tags_have_no_node_attr_ssh_or_auto_approver(self) -> None:
        for tag in (self.ANNOTATE, self.ANNOTATE_EDGE, self.ANNOTATE_UPSTREAM):
            for row in self.policy["nodeAttrs"]:
                self.assertNotIn(tag, row["target"], row)
            for row in self.policy["ssh"]:
                self.assertNotIn(tag, row["src"], row)
                self.assertNotIn(tag, row["dst"], row)
            for tags in self.policy["autoApprovers"]["routes"].values():
                self.assertNotIn(tag, tags)
            self.assertNotIn(tag, self.policy["autoApprovers"]["exitNode"])
            for tags in self.policy["autoApprovers"]["services"].values():
                self.assertNotIn(tag, tags)

    # tag:sip-relay, the public SIP relay (Linear TIN-7396; Jess, TIN-7125
    # 82432e02 and d1358ace; TIN-7396 7ad85219). Three grants in, nothing out.
    # Neo and sting are the only SSH sources. Policy tests need a non-empty
    # accept and the relay has no flow, so the outbound denials are proved here
    # over every rule rather than by a policy test row.
    SIP_RELAY = "tag:sip-relay"
    SIP_RELAY_GRANTS = [
        {"src": ["tinyland-neo"], "dst": ["tag:sip-relay"], "ip": ["tcp:22"]},
        {"src": ["tinyland-sting"], "dst": ["tag:sip-relay"], "ip": ["tcp:22"]},
        {"src": ["tag:k8s-egress-nodeexporter"], "dst": ["tag:sip-relay"], "ip": ["tcp:9100"]},
    ]
    SIP_RELAY_SEAT_DENY = [
        "tag:sip-relay:9100",
        "tag:sip-relay:80",
        "tag:sip-relay:443",
        "tag:sip-relay:5060",
        "tag:sip-relay:5061",
    ]
    SIP_RELAY_POLICY_TESTS = [
        {"src": src, "proto": "tcp", "accept": ["tag:softproxy:443"], "deny": ["tag:sip-relay:22", *deny]}
        # A comprehension in a class body sees class names only in its first clause.
        for deny in (SIP_RELAY_SEAT_DENY,)
        for src in ("jess@sulliwood.org", "jsullivan2@gmail.com")
    ] + [
        {"src": src, "proto": "tcp", "accept": ["tag:sip-relay:22"], "deny": deny}
        for deny in (SIP_RELAY_SEAT_DENY,)
        for src in ("tinyland-neo", "tinyland-sting")
    ] + [
        {
            "src": "tag:k8s-egress-nodeexporter",
            "proto": "tcp",
            "accept": ["tag:sip-relay:9100"],
            "deny": [
                "tag:sip-relay:22",
                "tag:sip-relay:80",
                "tag:sip-relay:443",
                "tag:sip-relay:5061",
            ],
        },
    ] + [
        {
            "src": src,
            "proto": "tcp",
            "accept": [accept],
            "deny": ["tag:sip-relay:22", "tag:sip-relay:9100"],
        }
        for src, accept in (
            ("tinyland-petting-zoo-mini", "tag:softproxy-edge:443"),
            ("tinyland-honey", "tag:softproxy-edge:9"),
            ("tinyland-bumble", "tinyland-loki-observability:3100"),
            ("tag:dev", "tag:dev:22"),
            ("tag:dollhouse", "tag:dollhouse:22"),
            ("tag:k8s", "tag:k8s:22"),
            ("tag:k8s-operator", "tag:k8s:443"),
            ("tag:mcp-proxy", "tag:mcp-proxy:3100"),
            ("tag:mx-relay", "tinyland-honey:25"),
            ("tag:softproxy-upstream", "tag:softproxy:443"),
            ("tag:tinyland-lab-ci-ephemeral", "tag:k8s-operator:443"),
            ("tag:tinyland-lab-deploy", "tag:dev:22"),
            ("tag:printstack", "tinyland-mbp-13:443"),
        )
    ]

    def _names_sip_relay(self, endpoint: str) -> bool:
        return endpoint == self.SIP_RELAY or endpoint.startswith(f"{self.SIP_RELAY}:")

    def test_sip_relay_is_owned_by_admins_only_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(owners[self.SIP_RELAY], ["autogroup:admin", "group:dollhouse-admins"])
        self.assertFalse([tag for tag, who in owners.items() if self.SIP_RELAY in who])
        self.assertNotIn(self.SIP_RELAY, self.policy["hosts"])

    def test_sip_relay_inbound_is_exactly_the_three_grants(self) -> None:
        self.assertEqual(
            [row for row in self.policy["grants"] if any(self._names_sip_relay(d) for d in row["dst"])],
            self.SIP_RELAY_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_sip_relay(d) for d in row["dst"]), row)

    def test_sip_relay_is_never_a_source(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(any(self._names_sip_relay(s) for s in rule["src"]), rule)

    def test_no_wide_selector_selects_sip_relay(self) -> None:
        # The name checks see only rules that name the tag. A wide selector, a
        # tailnet CIDR wider than one address in either IP version, or a host
        # alias for one would match the relay without naming it, in either
        # direction.
        wide = {"*", "autogroup:tagged", "autogroup:danger-all"}
        tailnet = {
            4: ipaddress.ip_network("100.64.0.0/10"),
            6: ipaddress.ip_network("fd7a:115c:a1e0::/48"),
        }
        hosts = self.policy["hosts"]
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                ends = [(s, False) for s in rule["src"]] + [(d, True) for d in rule["dst"]]
                for end, is_dst in ends:
                    host = end.rpartition(":")[0] if is_dst and surface == "acls" else end
                    host = hosts.get(host, host).strip("[]")
                    self.assertNotIn(host, wide, rule)
                    try:
                        network = ipaddress.ip_network(host, strict=False)
                    except ValueError:
                        continue
                    if network.overlaps(tailnet[network.version]):
                        self.assertEqual(network.num_addresses, 1, rule)

    def test_sip_relay_has_no_ssh_rule_funnel_node_attr_or_auto_approver(self) -> None:
        for rule in self.policy["ssh"]:
            self.assertNotIn(self.SIP_RELAY, rule["src"] + rule["dst"], rule)
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(self.SIP_RELAY, row["target"], row)
            if "funnel" in row["attr"]:
                self.assertFalse({"*", "autogroup:tagged"} & set(row["target"]), row)
        approvers = self.policy["autoApprovers"]
        self.assertNotIn(self.SIP_RELAY, approvers["exitNode"])
        for section in ("routes", "services"):
            for tags in approvers.get(section, {}).values():
                self.assertNotIn(self.SIP_RELAY, tags)

    def test_sip_relay_policy_tests_accept_only_granted_ports(self) -> None:
        accepted = {
            (entry["src"], target)
            for entry in self.policy["tests"]
            for target in entry["accept"]
            if self._names_sip_relay(target)
        }
        self.assertEqual(
            accepted,
            {
                ("tinyland-neo", "tag:sip-relay:22"),
                ("tinyland-sting", "tag:sip-relay:22"),
                ("tag:k8s-egress-nodeexporter", "tag:sip-relay:9100"),
            },
        )

    # tag:app-edge, a small public edge host (Linear TIN-7649). It follows the
    # tag:sip-relay shape: two grants in on tcp:22 from the same two seats,
    # nothing out. No scrape grant yet, because the scrape source's tag is not
    # named. Policy tests need a non-empty accept and the host has no flow, so
    # the outbound denials are proved here over every rule and by sshTests.
    APP_EDGE = "tag:app-edge"
    APP_EDGE_GRANTS = [
        {"src": ["tinyland-neo"], "dst": ["tag:app-edge"], "ip": ["tcp:22"]},
        {"src": ["tinyland-sting"], "dst": ["tag:app-edge"], "ip": ["tcp:22"]},
    ]
    # Jess's two identities, taken from the tag:sip-relay rows above.
    APP_EDGE_ADMIN_USERS = tuple(row["src"] for row in SIP_RELAY_POLICY_TESTS[:2])
    APP_EDGE_POLICY_TESTS = [
        {
            "src": src,
            "proto": "tcp",
            "accept": ["tag:softproxy:443"],
            "deny": ["tag:app-edge:22", "tag:app-edge:9100"],
        }
        for src in APP_EDGE_ADMIN_USERS
    ] + [
        {
            "src": src,
            "proto": "tcp",
            "accept": ["tag:app-edge:22"],
            "deny": ["tag:app-edge:9100", "tag:app-edge:80", "tag:app-edge:443"],
        }
        for src in ("tinyland-neo", "tinyland-sting")
    ]
    APP_EDGE_SSH_USERS = ["root", "jess", "jsullivan2", "admin"]
    APP_EDGE_SSH_TESTS = [
        {
            "src": "tag:app-edge",
            "dst": [
                "tinyland-honey", "tinyland-bumble", "tinyland-sting",
                "tinyland-petting-zoo-mini", "tag:dollhouse", "tag:dev", "tag:switch",
            ],
            "deny": APP_EDGE_SSH_USERS,
        },
    ] + [
        {"src": src, "dst": ["tag:app-edge"], "deny": users}
        # A comprehension in a class body sees class names only in its first clause.
        for users, admins in ((APP_EDGE_SSH_USERS, APP_EDGE_ADMIN_USERS),)
        for src in (*admins, "tinyland-neo", "tinyland-sting")
    ]

    def _names_app_edge(self, endpoint: str) -> bool:
        return endpoint == self.APP_EDGE or endpoint.startswith(f"{self.APP_EDGE}:")

    def test_app_edge_is_owned_like_sip_relay_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(owners[self.APP_EDGE], ["autogroup:admin", "group:dollhouse-admins"])
        self.assertEqual(owners[self.APP_EDGE], owners[self.SIP_RELAY])
        self.assertFalse([tag for tag, who in owners.items() if self.APP_EDGE in who])
        self.assertNotIn(self.APP_EDGE, self.policy["hosts"])

    def test_app_edge_inbound_is_exactly_the_two_ssh_grants(self) -> None:
        self.assertEqual(
            [row for row in self.policy["grants"] if any(self._names_app_edge(d) for d in row["dst"])],
            self.APP_EDGE_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_app_edge(d) for d in row["dst"]), row)

    def test_app_edge_ssh_sources_match_sip_relay(self) -> None:
        def ssh_sources(tag: str) -> list:
            return sorted(
                src
                for row in self.policy["grants"]
                if tag in row["dst"] and "tcp:22" in row.get("ip", [])
                for src in row["src"]
            )
        self.assertEqual(ssh_sources(self.APP_EDGE), ssh_sources(self.SIP_RELAY))

    def test_app_edge_has_no_scrape_grant_yet(self) -> None:
        for row in self.policy["grants"]:
            if any(self._names_app_edge(d) for d in row["dst"]):
                self.assertEqual(row["ip"], ["tcp:22"], row)

    def test_app_edge_is_never_a_source(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(any(self._names_app_edge(s) for s in rule["src"]), rule)

    def test_app_edge_reaches_no_tagged_node(self) -> None:
        # Every tag the file names, checked one by one, so a later grant with
        # tag:app-edge as its source fails here by name.
        for tag in self.policy["tagOwners"]:
            for row in self.policy["grants"]:
                if any(d == tag or d.startswith(f"{tag}:") for d in row["dst"]):
                    self.assertNotIn(self.APP_EDGE, row["src"], (tag, row))
            for rule in self.policy["acls"]:
                if any(d.startswith(f"{tag}:") for d in rule["dst"]):
                    self.assertNotIn(self.APP_EDGE, rule["src"], (tag, rule))

    def test_app_edge_has_no_ssh_rule_funnel_node_attr_or_auto_approver(self) -> None:
        for rule in self.policy["ssh"]:
            self.assertNotIn(self.APP_EDGE, rule["src"] + rule["dst"], rule)
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(self.APP_EDGE, row["target"], row)
            if "funnel" in row["attr"]:
                self.assertFalse({"*", "autogroup:tagged"} & set(row["target"]), row)
        approvers = self.policy["autoApprovers"]
        self.assertNotIn(self.APP_EDGE, approvers["exitNode"])
        for section in ("routes", "services"):
            for tags in approvers.get(section, {}).values():
                self.assertNotIn(self.APP_EDGE, tags)

    def test_app_edge_policy_tests_accept_only_granted_ports(self) -> None:
        accepted = {
            (entry["src"], target)
            for entry in self.policy["tests"]
            for target in entry["accept"]
            if self._names_app_edge(target)
        }
        self.assertEqual(
            accepted,
            {("tinyland-neo", "tag:app-edge:22"), ("tinyland-sting", "tag:app-edge:22")},
        )

    def test_ssh_tests_deny_tailscale_ssh_to_app_edge(self) -> None:
        for entry in self.APP_EDGE_SSH_TESTS:
            self.assertIn(entry, self.policy["sshTests"])

    # tag:mi-portal-db, the mi-portal Postgres Service the honey Tailscale
    # operator exposes on tcp 5432 (Linear TIN-3057, ruling R-DR-20261205B,
    # TIN-5125 d077ddf9). Two grants in, the blahaj-dr standby and the relay-1
    # witness (TIN-5125), nothing out. It holds finance data, so no seat,
    # group or user reaches it.
    MI_PORTAL_DB = "tag:mi-portal-db"
    MI_PORTAL_DB_GRANTS = [
        {"src": ["tag:gcp-cold"], "dst": ["tag:mi-portal-db"], "ip": ["tcp:5432"]},
        {"src": ["tag:mx-relay"], "dst": ["tag:mi-portal-db"], "ip": ["tcp:5432"]},
    ]

    def _names_mi_portal_db(self, endpoint: str) -> bool:
        return endpoint == self.MI_PORTAL_DB or endpoint.startswith(f"{self.MI_PORTAL_DB}:")

    def test_mi_portal_db_is_owned_like_operator_tags_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(
            owners[self.MI_PORTAL_DB],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertFalse([tag for tag, who in owners.items() if self.MI_PORTAL_DB in who])
        self.assertNotIn(self.MI_PORTAL_DB, self.policy["hosts"])

    def test_mi_portal_db_inbound_is_exactly_the_standby_and_the_witness(self) -> None:
        self.assertEqual(
            [row for row in self.policy["grants"] if any(self._names_mi_portal_db(d) for d in row["dst"])],
            self.MI_PORTAL_DB_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_mi_portal_db(d) for d in row["dst"]), row)
        for rule in self.policy["ssh"]:
            self.assertFalse(any(self._names_mi_portal_db(d) for d in rule["dst"]), rule)

    def test_mi_portal_db_is_never_a_source(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(any(self._names_mi_portal_db(s) for s in rule["src"]), rule)

    # tag:gftb-db, the GFTB member and Keycloak Postgres Services the honey
    # Tailscale operator exposes on tcp 5432 (Linear TIN-3847, TIN-5125
    # bf660737). Two grants in, the blahaj-dr standbys and the relay-1 witness
    # (TIN-5125), nothing out. They hold member and identity data, so no
    # seat, group or user reaches them.
    GFTB_DB = "tag:gftb-db"
    GFTB_DB_GRANTS = [
        {"src": ["tag:gcp-cold"], "dst": ["tag:gftb-db"], "ip": ["tcp:5432"]},
        {"src": ["tag:mx-relay"], "dst": ["tag:gftb-db"], "ip": ["tcp:5432"]},
    ]

    def _names_gftb_db(self, endpoint: str) -> bool:
        return endpoint == self.GFTB_DB or endpoint.startswith(f"{self.GFTB_DB}:")

    def test_gftb_db_is_owned_like_operator_tags_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(
            owners[self.GFTB_DB],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertFalse([tag for tag, who in owners.items() if self.GFTB_DB in who])
        self.assertNotIn(self.GFTB_DB, self.policy["hosts"])

    def test_gftb_db_inbound_is_exactly_the_standbys_and_the_witness(self) -> None:
        self.assertEqual(
            [row for row in self.policy["grants"] if any(self._names_gftb_db(d) for d in row["dst"])],
            self.GFTB_DB_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_gftb_db(d) for d in row["dst"]), row)
        for rule in self.policy["ssh"]:
            self.assertFalse(any(self._names_gftb_db(d) for d in rule["dst"]), rule)

    def test_gftb_db_is_never_a_source(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(any(self._names_gftb_db(s) for s in rule["src"]), rule)

    # tag:etcd-voter, the GCE etcd-only RKE2 server (Linear TIN-5125, Jess
    # ca33e186). It holds a full etcd copy and the cluster CA, so only the
    # three voters reach it, and it reaches only the voters' etcd, supervisor,
    # apiserver, kubelet and VXLAN ports.
    ETCD_VOTER = "tag:etcd-voter"
    VOTER_HOSTS = ["tinyland-honey", "tinyland-sting", "tinyland-bumble"]
    ETCD_VOTER_GRANTS = [
        {
            "src": ["tag:etcd-voter"],
            "dst": ["192.168.70.10/32", "192.168.70.11/32", "192.168.70.12/32"],
            "ip": ["tcp:2379", "tcp:2380", "tcp:6443", "tcp:9345", "tcp:10250", "udp:8472"],
        },
        {"src": ["tag:etcd-voter"], "dst": VOTER_HOSTS, "ip": ["tcp:6443", "tcp:9345"]},
        {"src": VOTER_HOSTS, "dst": ["tag:etcd-voter"], "ip": ["tcp:2379", "tcp:2380", "tcp:10250", "udp:8472"]},
    ]

    def _names_etcd_voter(self, endpoint: str) -> bool:
        return endpoint == self.ETCD_VOTER or endpoint.startswith(f"{self.ETCD_VOTER}:")

    def test_etcd_voter_is_admin_owned_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(owners[self.ETCD_VOTER], ["autogroup:admin", "group:dollhouse-admins"])
        self.assertFalse([tag for tag, who in owners.items() if self.ETCD_VOTER in who])
        self.assertNotIn(self.ETCD_VOTER, self.policy["hosts"])

    def test_etcd_voter_grants_are_exactly_the_three_rows(self) -> None:
        rows = [
            row for row in self.policy["grants"]
            if any(self._names_etcd_voter(e) for e in row["src"] + row["dst"])
        ]
        self.assertEqual(rows, self.ETCD_VOTER_GRANTS)
        for surface in ("acls", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(any(self._names_etcd_voter(e) for e in rule["src"] + rule["dst"]), rule)

    def test_sting_route_to_its_own_lan_address_is_not_auto_approved(self) -> None:
        # Sting's 192.168.70.12/32 broke etcd on 2026-12-07 (TIN-5125
        # ef553466). Sting carries tag:dollhouse and tag:k8s, so neither may
        # approve a 192.168 route. tests/test_route_auto_approvers.py pins
        # the full list.
        for key, approvers in self.policy["autoApprovers"]["routes"].items():
            if key.startswith("192.168."):
                self.assertNotIn("tag:dollhouse", approvers, key)
                self.assertNotIn("tag:k8s", approvers, key)
        self.assertNotIn("192.168.0.0/16", self.policy["autoApprovers"]["routes"])

    # tag:mail-standby-mx, the second inbound Postfix the Tailscale operator
    # exposes on tcp 25 (Linear TIN-2632; Jess, TIN-5125 5a91030a row 4 and
    # cf9bb418 row 3). One grant in, from relay-1, nothing out.
    MAIL_STANDBY_MX = "tag:mail-standby-mx"
    MAIL_STANDBY_MX_GRANTS = [
        {"src": ["tag:mx-relay"], "dst": ["tag:mail-standby-mx"], "ip": ["tcp:25"]},
    ]

    MAIL_STANDBY_MX_POLICY_TEST = {
        "src": "tag:mx-relay",
        "proto": "tcp",
        "accept": ["tag:mail-standby-mx:25"],
        "deny": [
            "tag:mail-standby-mx:22", "tag:mail-standby-mx:465",
            "tag:mail-standby-mx:587", "tag:mail-standby-mx:993",
        ],
    }

    def _names_mail_standby_mx(self, endpoint: str) -> bool:
        return endpoint == self.MAIL_STANDBY_MX or endpoint.startswith(f"{self.MAIL_STANDBY_MX}:")

    def test_mail_standby_mx_is_owned_like_operator_tags_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(
            owners[self.MAIL_STANDBY_MX],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertFalse([tag for tag, who in owners.items() if self.MAIL_STANDBY_MX in who])
        self.assertNotIn(self.MAIL_STANDBY_MX, self.policy["hosts"])

    def test_mail_standby_mx_inbound_is_exactly_relay_on_25(self) -> None:
        self.assertEqual(
            [row for row in self.policy["grants"] if any(self._names_mail_standby_mx(d) for d in row["dst"])],
            self.MAIL_STANDBY_MX_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_mail_standby_mx(d) for d in row["dst"]), row)
        for rule in self.policy["ssh"]:
            self.assertFalse(any(self._names_mail_standby_mx(d) for d in rule["dst"]), rule)

    def test_mail_standby_mx_is_never_a_source(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(any(self._names_mail_standby_mx(s) for s in rule["src"]), rule)

    def test_mail_standby_mx_has_no_route_or_service_approver(self) -> None:
        approvers = self.policy["autoApprovers"]
        for tags in approvers["routes"].values():
            self.assertNotIn(self.MAIL_STANDBY_MX, tags)
        self.assertNotIn(self.MAIL_STANDBY_MX, approvers["exitNode"])
        for tags in approvers.get("services", {}).values():
            self.assertNotIn(self.MAIL_STANDBY_MX, tags)

    def test_mail_standby_mx_policy_test_accepts_only_25(self) -> None:
        entry = next(
            t for t in self.policy["tests"]
            if t["src"] == "tag:mx-relay" and t["accept"] == ["tag:mail-standby-mx:25"]
        )
        self.assertEqual(
            sorted(entry["deny"]),
            sorted(["tag:mail-standby-mx:22", "tag:mail-standby-mx:465",
                    "tag:mail-standby-mx:587", "tag:mail-standby-mx:993"]),
        )

    # Failover rows (Linear TIN-5125). relay-1 reaches the mail standby's
    # tailnet address on tcp 10024, the offsite LMTP trial (TIN-9358). The
    # blahaj-dr standbys, tag:gcp-cold, reach honey on tcp 25, the lease
    # agents' honey_seen TCP connect. One port each, no wildcard.
    MAIL_STANDBY_ALIAS = "tinyland-blahaj-dr-mail"
    MAIL_STANDBY_ADDR = "100.85.63.111"
    OFFSITE_LMTP_GRANT = {"src": ["tag:mx-relay"], "dst": ["tinyland-blahaj-dr-mail"], "ip": ["tcp:10024"]}
    HONEY_SEEN_GRANT = {"src": ["tag:gcp-cold"], "dst": ["tinyland-honey"], "ip": ["tcp:25"]}
    OFFSITE_LMTP_POLICY_TEST = {
        "src": "tag:mx-relay",
        "proto": "tcp",
        "accept": ["tinyland-blahaj-dr-mail:10024"],
        "deny": [
            "tinyland-blahaj-dr-mail:22", "tinyland-blahaj-dr-mail:25",
            "tinyland-blahaj-dr-mail:10025",
            "tag:mi-portal-db:10024", "tag:gftb-db:10024",
            "tag:mail-standby-mx:10024", "tinyland-honey:10024",
        ],
    }
    WITNESS_DB_POLICY_TEST = {
        "src": "tag:mx-relay",
        "proto": "tcp",
        "accept": ["tag:mi-portal-db:5432", "tag:gftb-db:5432"],
        "deny": [
            "tag:mi-portal-db:22", "tag:mi-portal-db:9187",
            "tag:gftb-db:22", "tag:gftb-db:9187",
            "tinyland-honey:5432", "tinyland-bumble:5432", "tinyland-sting:5432",
        ],
    }
    HONEY_SEEN_POLICY_TEST = {
        "src": "tag:gcp-cold",
        "proto": "tcp",
        "accept": ["tinyland-honey:25"],
        "deny": [
            "tinyland-honey:22", "tinyland-honey:443", "tinyland-honey:465",
            "tinyland-honey:587", "tinyland-honey:993", "tinyland-honey:5432",
            "tinyland-honey:6443", "tinyland-honey:9345", "tinyland-honey:10250",
            "tinyland-bumble:25", "tinyland-sting:25",
        ],
    }

    def test_offsite_lmtp_is_the_only_row_to_the_mail_standby_address(self) -> None:
        net = ipaddress.ip_network("100.85.63.111/32")
        rows = []
        for row in self.policy["grants"]:
            for d in row["dst"]:
                target = self.policy["hosts"].get(d, d)
                try:
                    if net.overlaps(ipaddress.ip_network(target, strict=False)):
                        rows.append(row)
                        break
                except ValueError:
                    continue
        self.assertEqual(rows, [self.OFFSITE_LMTP_GRANT])
        self.assertNotIn("app", self.OFFSITE_LMTP_GRANT)
        hosts = self.policy["hosts"]
        self.assertEqual(hosts[self.MAIL_STANDBY_ALIAS], self.MAIL_STANDBY_ADDR)
        self.assertEqual([n for n, a in hosts.items() if a == self.MAIL_STANDBY_ADDR], [self.MAIL_STANDBY_ALIAS])
        for row in self.policy["acls"]:
            self.assertFalse(
                any(d.rpartition(":")[0] in (self.MAIL_STANDBY_ALIAS, self.MAIL_STANDBY_ADDR) for d in row["dst"]), row
            )
        for rule in self.policy["ssh"]:
            self.assertNotIn(self.MAIL_STANDBY_ALIAS, rule["src"] + rule["dst"], rule)

    def test_gcp_cold_reaches_honey_on_25_only(self) -> None:
        honey = {"tinyland-honey", "100.113.89.12", "100.113.89.12/32"}
        rows = [
            row for row in self.policy["grants"]
            if "tag:gcp-cold" in row["src"] and honey & set(row["dst"])
        ]
        self.assertEqual(rows, [self.HONEY_SEEN_GRANT])
        self.assertEqual(self.policy["grants"].count(self.HONEY_SEEN_GRANT), 1)
        for row in self.policy["acls"]:
            self.assertNotIn("tag:gcp-cold", row["src"], row)

    def test_gcp_cold_outbound_is_exact(self) -> None:
        self.assertEqual(
            [row for row in self.policy["grants"] if "tag:gcp-cold" in row["src"]],
            [
                {"src": ["tag:gcp-cold"], "dst": ["tag:mx-relay"], "ip": ["tcp:25"]},
                self.HONEY_SEEN_GRANT,
                {"src": ["tag:gcp-cold"], "dst": ["tag:mi-portal-db"], "ip": ["tcp:5432"]},
                {"src": ["tag:gcp-cold"], "dst": ["tag:gftb-db"], "ip": ["tcp:5432"]},
            ],
        )

    def test_failover_policy_tests_are_present(self) -> None:
        self.assertIn(self.OFFSITE_LMTP_POLICY_TEST, self.policy["tests"])
        self.assertIn(self.HONEY_SEEN_POLICY_TEST, self.policy["tests"])

    # tag:murmur-api, one Kubernetes Service the honey Tailscale operator
    # exposes on tcp 8443 (Linear TIN-8187). The operator mints the tag, so it
    # is owned like tag:k8s-egress-nodeexporter. One grant in from sting on
    # tcp:8443, nothing out. Policy tests need a non-empty accept and the
    # device has no flow, so the outbound denials are proved here over every
    # rule and by sshTests. TIN-8964 adds the second row in, from
    # tag:murmur-receiver on the same port. TIN-9002 adds tcp:443 to both
    # rows for the API's HTTPS Ingress (R-MURMUR-20261130-aj, TIN-7811
    # 95db228a). No other source reaches 443.
    MURMUR_API = "tag:murmur-api"
    MURMUR_API_GRANTS = [
        {"src": ["tinyland-sting"], "dst": ["tag:murmur-api"], "ip": ["tcp:8443", "tcp:443"]},
        {"src": ["tag:murmur-receiver"], "dst": ["tag:murmur-api"], "ip": ["tcp:8443", "tcp:443"]},
    ]
    MURMUR_API_DENY = ["tag:murmur-api:8443", "tag:murmur-api:22", "tag:murmur-api:443"]
    MURMUR_API_POLICY_TESTS = [
        {
            "src": "tinyland-sting",
            "proto": "tcp",
            "accept": ["tag:murmur-api:8443", "tag:murmur-api:443"],
            "deny": ["tag:murmur-api:22", "tag:murmur-api:80"],
        },
        {
            "src": "tinyland-neo",
            "proto": "tcp",
            "accept": ["tag:app-edge:22"],
            "deny": MURMUR_API_DENY,
        },
    ] + [
        {
            "src": src,
            "proto": "tcp",
            "accept": ["tag:softproxy:443"],
            "deny": deny,
        }
        # A comprehension in a class body sees class names only in its first clause.
        for deny, admins in ((MURMUR_API_DENY, APP_EDGE_ADMIN_USERS),)
        for src in admins
    ]
    MURMUR_API_SSH_TESTS = [
        {
            "src": "tag:murmur-api",
            "dst": [
                "tinyland-honey", "tinyland-bumble", "tinyland-sting",
                "tinyland-petting-zoo-mini", "tag:dollhouse", "tag:dev", "tag:switch",
            ],
            "deny": APP_EDGE_SSH_USERS,
        },
    ] + [
        {"src": src, "dst": ["tag:murmur-api"], "deny": users}
        for users, admins in ((APP_EDGE_SSH_USERS, APP_EDGE_ADMIN_USERS),)
        for src in (*admins, "tinyland-neo", "tinyland-sting")
    ]

    def _names_murmur_api(self, endpoint: str) -> bool:
        return endpoint == self.MURMUR_API or endpoint.startswith(f"{self.MURMUR_API}:")

    def test_murmur_api_is_owned_like_operator_tags_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(
            owners[self.MURMUR_API],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertEqual(owners[self.MURMUR_API], owners["tag:k8s-egress-nodeexporter"])
        self.assertFalse([tag for tag, who in owners.items() if self.MURMUR_API in who])
        self.assertNotIn(self.MURMUR_API, self.policy["hosts"])

    def test_murmur_api_inbound_is_exactly_sting_and_the_receiver(self) -> None:
        self.assertEqual(
            [row for row in self.policy["grants"] if any(self._names_murmur_api(d) for d in row["dst"])],
            self.MURMUR_API_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_murmur_api(d) for d in row["dst"]), row)

    def test_murmur_api_is_never_a_source(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(any(self._names_murmur_api(s) for s in rule["src"]), rule)

    def test_murmur_api_reaches_no_tagged_node(self) -> None:
        for tag in self.policy["tagOwners"]:
            for row in self.policy["grants"]:
                if any(d == tag or d.startswith(f"{tag}:") for d in row["dst"]):
                    self.assertNotIn(self.MURMUR_API, row["src"], (tag, row))
            for rule in self.policy["acls"]:
                if any(d.startswith(f"{tag}:") for d in rule["dst"]):
                    self.assertNotIn(self.MURMUR_API, rule["src"], (tag, rule))

    def test_murmur_api_has_no_ssh_rule_funnel_node_attr_or_auto_approver(self) -> None:
        for rule in self.policy["ssh"]:
            self.assertNotIn(self.MURMUR_API, rule["src"] + rule["dst"], rule)
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(self.MURMUR_API, row["target"], row)
            if "funnel" in row["attr"]:
                self.assertFalse({"*", "autogroup:tagged"} & set(row["target"]), row)
        approvers = self.policy["autoApprovers"]
        self.assertNotIn(self.MURMUR_API, approvers["exitNode"])
        for section in ("routes", "services"):
            for tags in approvers.get(section, {}).values():
                self.assertNotIn(self.MURMUR_API, tags)

    def test_murmur_api_policy_tests_accept_only_sting_and_the_receiver_on_8443_and_443(self) -> None:
        accepted = {
            (entry["src"], target)
            for entry in self.policy["tests"]
            for target in entry["accept"]
            if self._names_murmur_api(target)
        }
        self.assertEqual(accepted, {
            ("tinyland-sting", "tag:murmur-api:8443"),
            ("tinyland-sting", "tag:murmur-api:443"),
            ("tag:murmur-receiver", "tag:murmur-api:8443"),
            ("tag:murmur-receiver", "tag:murmur-api:443"),
        })
        for src in ("tinyland-neo", *self.APP_EDGE_ADMIN_USERS):
            denies = [d for t in self.policy["tests"] if t["src"] == src for d in t["deny"]]
            self.assertIn("tag:murmur-api:8443", denies, src)
            self.assertIn("tag:murmur-api:443", denies, src)

    def test_ssh_tests_deny_tailscale_ssh_to_murmur_api(self) -> None:
        for entry in self.MURMUR_API_SSH_TESTS:
            self.assertIn(entry, self.policy["sshTests"])

    # tag:murmur-prober and tag:murmur-console (Linear TIN-8188). The tenant
    # moves from the retired icebox name to murmur, and the icebox tags stay
    # unchanged until the old namespace is retired. The prober is the
    # console's lens component and mirrors tag:icebox-prober exactly: the
    # same owner row and the same one grant, with the destinations under
    # their icebox names, since no murmur device tag exists. The console is
    # the console's tailnet Service. The operator mints it, so it is owned
    # like tag:murmur-api. One grant in from neo on tcp:80, nothing out.
    MURMUR_PROBER = "tag:murmur-prober"
    MURMUR_CONSOLE = "tag:murmur-console"
    MURMUR_PROBER_GRANTS = [
        {
            "src": ["tag:murmur-prober"],
            "dst": ["tag:icebox-dev", "tag:icebox-prod"],
            "ip": ["tcp:22", "tcp:443"],
        },
    ]
    MURMUR_CONSOLE_GRANTS = [
        {"src": ["tinyland-neo"], "dst": ["tag:murmur-console"], "ip": ["tcp:80"]},
    ]
    MURMUR_CONSOLE_DENY = ["tag:murmur-console:80", "tag:murmur-console:443"]
    MURMUR_TAGS_POLICY_TESTS = [
        {
            "src": "tag:murmur-prober",
            "proto": "tcp",
            "accept": ["tag:icebox-dev:22", "tag:icebox-prod:443"],
            "deny": [
                "tag:icebox-dev:80",
                "tag:icebox-console:443",
                "tag:dollhouse:22",
                "tinyland-honey:443",
                "tinyland-honey:6443",
                "ai:443",
                "192.168.30.105:22",
                "tag:murmur-api:8443",
                "tag:murmur-console:80",
            ],
        },
        {
            "src": "tinyland-neo",
            "proto": "tcp",
            "accept": ["tag:murmur-console:80"],
            "deny": ["tag:murmur-console:22", "tag:murmur-console:443", "tag:murmur-console:8443"],
        },
        {
            "src": "tinyland-sting",
            "proto": "tcp",
            "accept": ["tag:murmur-api:8443"],
            "deny": ["tag:murmur-console:80"],
        },
    ] + [
        {
            "src": src,
            "proto": "tcp",
            "accept": ["tag:softproxy:443"],
            "deny": deny,
        }
        # A comprehension in a class body sees class names only in its first clause.
        for deny, admins in ((MURMUR_CONSOLE_DENY, APP_EDGE_ADMIN_USERS),)
        for src in admins
    ]
    MURMUR_TAGS_SSH_TESTS = [
        {
            "src": src,
            "dst": [
                "tinyland-honey", "tinyland-bumble", "tinyland-sting",
                "tinyland-petting-zoo-mini", "tag:dollhouse", "tag:dev", "tag:switch",
            ],
            "deny": users,
        }
        for users in (APP_EDGE_SSH_USERS,)
        for src in ("tag:murmur-prober", "tag:murmur-console")
    ] + [
        {"src": src, "dst": ["tag:murmur-prober", "tag:murmur-console"], "deny": users}
        for users, admins in ((APP_EDGE_SSH_USERS, APP_EDGE_ADMIN_USERS),)
        for src in (*admins, "tinyland-neo", "tinyland-sting")
    ]

    @staticmethod
    def _names_tag(tag: str, endpoint: str) -> bool:
        return endpoint == tag or endpoint.startswith(f"{tag}:")

    def test_murmur_prober_owns_itself_beside_the_admins(self) -> None:
        # R-MURMUR-20261118-aq (Linear TIN-7811 87049ff8): seats mint the
        # lens key with an OAuth client holding both murmur device tags.
        # A subset request needs a client tag that owns the requested tag.
        # TIN-8964 16aae878 adds one owned tag, tag:murmur-receiver, so the
        # same client mints receiver keys.
        owners = self.policy["tagOwners"]
        self.assertEqual(owners[self.MURMUR_PROBER], [self.MURMUR_PROBER, "autogroup:admin"])
        self.assertEqual(
            [tag for tag, tag_owners in owners.items() if tag != self.MURMUR_PROBER and self.MURMUR_PROBER in tag_owners],
            ["tag:murmur-receiver"],
        )

    def test_murmur_prober_grants_equal_icebox_prober_grants(self) -> None:
        def rows_from(tag: str) -> list:
            return [
                {**row, "src": ["SRC" if s == tag else s for s in row["src"]]}
                for surface in ("acls", "grants", "ssh")
                for row in self.policy[surface]
                if tag in row["src"]
            ]
        self.assertEqual(rows_from(self.MURMUR_PROBER), rows_from("tag:icebox-prober"))
        self.assertEqual(
            [row for row in self.policy["grants"] if self.MURMUR_PROBER in row["src"]],
            self.MURMUR_PROBER_GRANTS,
        )

    def test_murmur_prober_policy_test_mirrors_icebox_prober(self) -> None:
        old = next(t for t in self.policy["tests"] if t["src"] == "tag:icebox-prober")
        new = next(t for t in self.policy["tests"] if t["src"] == self.MURMUR_PROBER)
        self.assertEqual(new["accept"], old["accept"])
        self.assertEqual(new["deny"][: len(old["deny"])], old["deny"])

    def test_murmur_console_is_owned_like_murmur_api_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(
            owners[self.MURMUR_CONSOLE],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertEqual(owners[self.MURMUR_CONSOLE], owners[self.MURMUR_API])
        for tag, also_owns in ((self.MURMUR_PROBER, ["tag:murmur-receiver"]), (self.MURMUR_CONSOLE, [])):
            # tag:murmur-prober owns itself (TIN-7811 87049ff8) and, since
            # TIN-8964 16aae878, tag:murmur-receiver. The console owns nothing.
            owned = [t for t, who in owners.items() if tag in who and t != tag]
            self.assertEqual(owned, also_owns, tag)
            self.assertNotIn(tag, self.policy["hosts"])
        self.assertNotIn(self.MURMUR_CONSOLE, owners[self.MURMUR_CONSOLE])

    def test_murmur_console_inbound_is_exactly_one_grant_from_neo(self) -> None:
        self.assertEqual(
            [
                row for row in self.policy["grants"]
                if any(self._names_tag(self.MURMUR_CONSOLE, d) for d in row["dst"])
            ],
            self.MURMUR_CONSOLE_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_tag(self.MURMUR_CONSOLE, d) for d in row["dst"]), row)

    def test_murmur_console_is_never_a_source(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(
                    any(self._names_tag(self.MURMUR_CONSOLE, s) for s in rule["src"]), rule
                )

    def test_murmur_prober_is_never_a_destination(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(
                    any(self._names_tag(self.MURMUR_PROBER, d) for d in rule["dst"]), rule
                )

    def test_murmur_tags_have_no_ssh_rule_funnel_node_attr_or_auto_approver(self) -> None:
        approvers = self.policy["autoApprovers"]
        for tag in (self.MURMUR_PROBER, self.MURMUR_CONSOLE):
            for rule in self.policy["ssh"]:
                self.assertNotIn(tag, rule["src"] + rule["dst"], rule)
            for row in self.policy["nodeAttrs"]:
                self.assertNotIn(tag, row["target"], row)
            self.assertNotIn(tag, approvers["exitNode"])
            for section in ("routes", "services"):
                for tags in approvers.get(section, {}).values():
                    self.assertNotIn(tag, tags)

    def test_murmur_console_policy_tests_accept_only_neo_on_80(self) -> None:
        accepted = {
            (entry["src"], target)
            for entry in self.policy["tests"]
            for target in entry["accept"]
            if self._names_tag(self.MURMUR_CONSOLE, target)
        }
        self.assertEqual(accepted, {("tinyland-neo", "tag:murmur-console:80")})
        for src in ("tinyland-sting", self.MURMUR_PROBER, *self.APP_EDGE_ADMIN_USERS):
            denies = [d for t in self.policy["tests"] if t["src"] == src for d in t["deny"]]
            self.assertIn("tag:murmur-console:80", denies, src)

    def test_ssh_tests_deny_tailscale_ssh_to_and_from_murmur_tags(self) -> None:
        for entry in self.MURMUR_TAGS_SSH_TESTS:
            self.assertIn(entry, self.policy["sshTests"])

    # tag:penguincam-dev and tag:penguincam-prod (Linear TIN-8188). The Murmur
    # camera node's device tags. Each owns itself beside autogroup:admin so the
    # tenant OAuth client that holds it can apply it. Two grants in, nothing
    # out, and one Tailscale SSH rule for the user penguincam only.
    PENGUINCAM_TAGS = ("tag:penguincam-dev", "tag:penguincam-prod")
    PENGUINCAM_GRANTS = [
        {
            "src": ["jess@sulliwood.org", "jsullivan2@gmail.com", "tinyland-neo"],
            "dst": ["tag:penguincam-dev", "tag:penguincam-prod"],
            "ip": ["icmp:*", "tcp:22"],
        },
        {
            "src": ["tinyland-sting"],
            "dst": ["tag:penguincam-dev", "tag:penguincam-prod"],
            "ip": ["tcp:22"],
        },
    ]
    PENGUINCAM_SSH_RULE = {
        "action": "accept",
        "src": ["jess@sulliwood.org", "jsullivan2@gmail.com"],
        "dst": ["tag:penguincam-dev", "tag:penguincam-prod"],
        "users": ["penguincam"],
    }

    PENGUINCAM_POLICY_TESTS = [
        {
            "src": src,
            "proto": "tcp",
            "accept": ["tag:penguincam-dev:22", "tag:penguincam-prod:22"],
            "deny": [
                f"{tag}:{port}"
                for tag in ("tag:penguincam-dev", "tag:penguincam-prod")
                for port in (80, 443, 8443)
            ],
        }
        for src in ("tinyland-neo", "jess@sulliwood.org", "jsullivan2@gmail.com", "tinyland-sting")
    ]
    PENGUINCAM_SSH_TESTS = [
        {
            "src": src,
            "dst": [
                "tinyland-honey", "tinyland-bumble", "tinyland-sting",
                "tinyland-petting-zoo-mini", "tag:dollhouse", "tag:dev", "tag:switch", other,
            ],
            "deny": ["root", "jess", "jsullivan2", "admin"],
        }
        for src, other in (
            ("tag:penguincam-dev", "tag:penguincam-prod"),
            ("tag:penguincam-prod", "tag:penguincam-dev"),
        )
    ] + [
        {
            "src": src,
            "dst": ["tag:penguincam-dev", "tag:penguincam-prod"],
            "deny": ["root", "jess", "jsullivan2", "admin"],
        }
        for src in ("jess@sulliwood.org", "jsullivan2@gmail.com", "tinyland-neo", "tinyland-sting")
    ]

    def test_penguincam_tags_own_themselves_beside_the_admins_and_own_nothing_else(self) -> None:
        owners = self.policy["tagOwners"]
        for tag in self.PENGUINCAM_TAGS:
            self.assertEqual(owners[tag], [tag, "autogroup:admin"])
            self.assertEqual([t for t, who in owners.items() if tag in who and t != tag], [], tag)
            self.assertNotIn(tag, self.policy["hosts"])

    def test_penguincam_inbound_is_exactly_the_two_grants(self) -> None:
        for tag in self.PENGUINCAM_TAGS:
            self.assertEqual(
                [r for r in self.policy["grants"] if any(self._names_tag(tag, d) for d in r["dst"])],
                self.PENGUINCAM_GRANTS,
            )
            for row in self.policy["acls"]:
                self.assertFalse(any(self._names_tag(tag, d) for d in row["dst"]), row)

    def test_penguincam_tags_are_never_a_source(self) -> None:
        for tag in self.PENGUINCAM_TAGS:
            for surface in ("acls", "grants", "ssh"):
                for rule in self.policy[surface]:
                    self.assertFalse(any(self._names_tag(tag, s) for s in rule["src"]), rule)

    def test_penguincam_ssh_is_one_rule_for_the_user_penguincam(self) -> None:
        rows = [
            r for r in self.policy["ssh"]
            if any(self._names_tag(t, d) for t in self.PENGUINCAM_TAGS for d in r["dst"])
        ]
        self.assertEqual(rows, [self.PENGUINCAM_SSH_RULE])

    def test_penguincam_tags_have_no_node_attr_or_auto_approver(self) -> None:
        approvers = self.policy["autoApprovers"]
        for tag in self.PENGUINCAM_TAGS:
            for row in self.policy["nodeAttrs"]:
                self.assertNotIn(tag, row["target"], row)
            self.assertNotIn(tag, approvers["exitNode"])
            for section in ("routes", "services"):
                for tags in approvers.get(section, {}).values():
                    self.assertNotIn(tag, tags)

    def test_ssh_tests_pin_penguincam_denials(self) -> None:
        for entry in self.PENGUINCAM_SSH_TESTS:
            self.assertIn(entry, self.policy["sshTests"])

    def test_penguincam_policy_tests_accept_only_tcp_22_from_the_four_sources(self) -> None:
        accepted = {
            (entry["src"], target)
            for entry in self.policy["tests"]
            for target in entry["accept"]
            if any(self._names_tag(t, target) for t in self.PENGUINCAM_TAGS)
        }
        want = {
            (src, f"{tag}:22")
            for src in ("tinyland-neo", "tinyland-sting", "jess@sulliwood.org", "jsullivan2@gmail.com")
            for tag in self.PENGUINCAM_TAGS
        }
        self.assertEqual(accepted, want)

    # tag:gf-developer, the GloriousFlywheel cell's developer surface on
    # honey, one Kubernetes Service the honey Tailscale operator exposes on
    # tcp 443 (Linear TIN-8469). The operator mints the tag, so it is owned
    # like tag:murmur-api. One grant in, from the tag:softproxy-edge sources,
    # on tcp:443, nothing out. A second grant (Linear TIN-5125) lets the
    # cluster nodes honey and bumble reach it on tcp:443 by node address, so
    # they can pull from gf.xoxd.ai. No tag gains reach.
    GF_DEVELOPER = "tag:gf-developer"
    GF_DEVELOPER_SOURCES = (
        "jess@sulliwood.org", "jsullivan2@gmail.com",
        "tinyland-neo", "tinyland-sting", "tinyland-petting-zoo-mini",
    )
    GF_DEVELOPER_NODE_SOURCES = ("tinyland-honey", "tinyland-bumble")
    GF_DEVELOPER_GRANTS = [
        {
            "src": [
                "group:dollhouse-admins", "tinyland-neo", "tinyland-sting",
                "tinyland-petting-zoo-mini",
            ],
            "dst": ["tag:gf-developer"],
            "ip": ["tcp:443"],
        },
        {
            "src": ["tinyland-honey", "tinyland-bumble"],
            "dst": ["tag:gf-developer"],
            "ip": ["tcp:443"],
        },
    ]
    GF_DEVELOPER_DENY = ["tag:gf-developer:443", "tag:gf-developer:80", "tag:gf-developer:22"]
    GF_DEVELOPER_POLICY_TESTS = [
        {
            "src": src,
            "proto": "tcp",
            "accept": ["tag:gf-developer:443"],
            "deny": ["tag:gf-developer:22", "tag:gf-developer:80", "tag:gf-developer:8443"],
        }
        for src in GF_DEVELOPER_SOURCES + GF_DEVELOPER_NODE_SOURCES
    ] + [
        {"src": src, "proto": "tcp", "accept": [accept], "deny": deny}
        # A comprehension in a class body sees class names only in its first clause.
        for deny, outsiders in ((GF_DEVELOPER_DENY, (
            ("tag:dollhouse", "tag:dollhouse:22"),
            ("tag:k8s", "tag:k8s:443"),
            ("tag:k8s-operator", "tag:k8s:443"),
            ("tag:dev", "tag:dev:22"),
        )),)
        for src, accept in outsiders
    ]
    GF_DEVELOPER_SSH_TESTS = [
        {
            "src": "tag:gf-developer",
            "dst": [
                "tinyland-honey", "tinyland-bumble", "tinyland-sting",
                "tinyland-petting-zoo-mini", "tag:dollhouse", "tag:dev", "tag:switch",
            ],
            "deny": ["root", "jess", "jsullivan2", "admin"],
        },
    ] + [
        {"src": src, "dst": ["tag:gf-developer"], "deny": ["root", "jess", "jsullivan2", "admin"]}
        for src in GF_DEVELOPER_SOURCES
    ]

    def test_gf_developer_is_owned_like_murmur_api_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(
            owners[self.GF_DEVELOPER],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertEqual(owners[self.GF_DEVELOPER], owners["tag:murmur-api"])
        self.assertFalse([tag for tag, who in owners.items() if self.GF_DEVELOPER in who])
        self.assertNotIn(self.GF_DEVELOPER, self.policy["hosts"])

    def test_gf_developer_inbound_is_exactly_two_grants_on_443(self) -> None:
        self.assertEqual(
            [r for r in self.policy["grants"] if any(self._names_tag(self.GF_DEVELOPER, d) for d in r["dst"])],
            self.GF_DEVELOPER_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_tag(self.GF_DEVELOPER, d) for d in row["dst"]), row)

    def test_gf_developer_sources_match_the_softproxy_edge_row(self) -> None:
        edge = [r for r in self.policy["grants"] if r["dst"] == ["tag:softproxy-edge"] and r["ip"] == ["tcp:443"]]
        self.assertEqual([r["src"] for r in edge], [self.GF_DEVELOPER_GRANTS[0]["src"]])

    def test_gf_developer_is_never_a_source(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(any(self._names_tag(self.GF_DEVELOPER, s) for s in rule["src"]), rule)

    def test_gf_developer_has_no_ssh_rule_node_attr_or_auto_approver(self) -> None:
        for rule in self.policy["ssh"]:
            self.assertFalse(any(self._names_tag(self.GF_DEVELOPER, d) for d in rule["dst"]), rule)
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(self.GF_DEVELOPER, row["target"], row)
        approvers = self.policy["autoApprovers"]
        self.assertNotIn(self.GF_DEVELOPER, approvers["exitNode"])
        for section in ("routes", "services"):
            for tags in approvers.get(section, {}).values():
                self.assertNotIn(self.GF_DEVELOPER, tags)

    def test_gf_developer_policy_tests_accept_only_the_sources_on_443(self) -> None:
        accepted = {
            (entry["src"], target)
            for entry in self.policy["tests"]
            for target in entry["accept"]
            if self._names_tag(self.GF_DEVELOPER, target)
        }
        self.assertEqual(
            accepted,
            {
                (src, "tag:gf-developer:443")
                for src in self.GF_DEVELOPER_SOURCES + self.GF_DEVELOPER_NODE_SOURCES
            },
        )
        for src in ("tag:dollhouse", "tag:k8s", "tag:k8s-operator", "tag:dev"):
            denies = [d for t in self.policy["tests"] if t["src"] == src for d in t["deny"]]
            self.assertIn("tag:gf-developer:443", denies, src)
        for src in self.GF_DEVELOPER_NODE_SOURCES:
            denies = {d for t in self.policy["tests"] if t["src"] == src for d in t["deny"]}
            self.assertLessEqual(
                {"tag:gf-developer:22", "tag:gf-developer:80", "tag:gf-developer:8443"}, denies, src,
            )

    def test_gf_developer_node_row_names_only_honey_and_bumble_by_address(self) -> None:
        hosts = self.policy["hosts"]
        self.assertEqual(hosts["tinyland-honey"], "100.113.89.12")
        self.assertEqual(hosts["tinyland-bumble"], "100.88.101.107")
        node_rows = [
            r for r in self.policy["grants"]
            if any(self._names_tag(self.GF_DEVELOPER, d) for d in r["dst"])
            and set(r["src"]) & set(self.GF_DEVELOPER_NODE_SOURCES)
        ]
        self.assertEqual(node_rows, [self.GF_DEVELOPER_GRANTS[1]])
        for row in self.policy["grants"]:
            if any(self._names_tag(self.GF_DEVELOPER, d) for d in row["dst"]):
                self.assertFalse([s for s in row["src"] if s.startswith("tag:")], row)

    def test_ssh_tests_deny_tailscale_ssh_to_gf_developer(self) -> None:
        for entry in self.GF_DEVELOPER_SSH_TESTS:
            self.assertIn(entry, self.policy["sshTests"])

    # tag:stage-edge, the tailnet-only staging site stage.xoxd.ai, one
    # Kubernetes Service the honey Tailscale operator exposes on tcp 443
    # behind its own tailnet proxy (Linear TIN-8604). The operator mints the
    # tag, so it is owned like tag:murmur-api. One grant in, from the
    # tag:softproxy-edge sources, on tcp:443, nothing out.
    STAGE_EDGE = "tag:stage-edge"
    STAGE_EDGE_SOURCES = (
        "jess@sulliwood.org", "jsullivan2@gmail.com",
        "tinyland-neo", "tinyland-sting", "tinyland-petting-zoo-mini",
    )
    STAGE_EDGE_GRANTS = [
        {
            "src": [
                "group:dollhouse-admins", "tinyland-neo", "tinyland-sting",
                "tinyland-petting-zoo-mini",
            ],
            "dst": ["tag:stage-edge"],
            "ip": ["tcp:443"],
        },
    ]
    STAGE_EDGE_DENY = ["tag:stage-edge:443", "tag:stage-edge:80", "tag:stage-edge:22"]
    STAGE_EDGE_POLICY_TESTS = [
        {
            "src": src,
            "proto": "tcp",
            "accept": ["tag:stage-edge:443"],
            "deny": ["tag:stage-edge:22", "tag:stage-edge:80", "tag:stage-edge:8443"],
        }
        for src in STAGE_EDGE_SOURCES
    ] + [
        {"src": src, "proto": "tcp", "accept": [accept], "deny": deny}
        # A comprehension in a class body sees class names only in its first clause.
        for deny, outsiders in ((STAGE_EDGE_DENY, (
            ("tinyland-honey", "tag:softproxy-edge:9"),
            ("tag:k8s", "tag:k8s:443"),
            ("tag:k8s-operator", "tag:k8s:443"),
            ("tag:dev", "tag:dev:22"),
        )),)
        for src, accept in outsiders
    ]
    STAGE_EDGE_SSH_TESTS = [
        {
            "src": "tag:stage-edge",
            "dst": [
                "tinyland-honey", "tinyland-bumble", "tinyland-sting",
                "tinyland-petting-zoo-mini", "tag:dollhouse", "tag:dev", "tag:switch",
            ],
            "deny": ["root", "jess", "jsullivan2", "admin"],
        },
    ] + [
        {"src": src, "dst": ["tag:stage-edge"], "deny": ["root", "jess", "jsullivan2", "admin"]}
        for src in STAGE_EDGE_SOURCES
    ]

    def test_stage_edge_is_owned_like_murmur_api_and_owns_no_tag(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(
            owners[self.STAGE_EDGE],
            ["tag:k8s-operator", "autogroup:admin", "group:dollhouse-admins"],
        )
        self.assertEqual(owners[self.STAGE_EDGE], owners["tag:murmur-api"])
        self.assertFalse([tag for tag, who in owners.items() if self.STAGE_EDGE in who])
        self.assertNotIn(self.STAGE_EDGE, self.policy["hosts"])

    def test_stage_edge_inbound_is_exactly_one_grant_on_443(self) -> None:
        self.assertEqual(
            [r for r in self.policy["grants"] if any(self._names_tag(self.STAGE_EDGE, d) for d in r["dst"])],
            self.STAGE_EDGE_GRANTS,
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_tag(self.STAGE_EDGE, d) for d in row["dst"]), row)

    def test_stage_edge_sources_match_the_softproxy_edge_row(self) -> None:
        edge = [r for r in self.policy["grants"] if r["dst"] == ["tag:softproxy-edge"] and r["ip"] == ["tcp:443"]]
        self.assertEqual([r["src"] for r in edge], [self.STAGE_EDGE_GRANTS[0]["src"]])

    def test_stage_edge_is_never_a_source(self) -> None:
        for surface in ("acls", "grants", "ssh"):
            for rule in self.policy[surface]:
                self.assertFalse(any(self._names_tag(self.STAGE_EDGE, s) for s in rule["src"]), rule)

    def test_stage_edge_has_no_ssh_rule_node_attr_or_auto_approver(self) -> None:
        for rule in self.policy["ssh"]:
            self.assertFalse(any(self._names_tag(self.STAGE_EDGE, d) for d in rule["dst"]), rule)
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(self.STAGE_EDGE, row["target"], row)
        approvers = self.policy["autoApprovers"]
        self.assertNotIn(self.STAGE_EDGE, approvers["exitNode"])
        for section in ("routes", "services"):
            for tags in approvers.get(section, {}).values():
                self.assertNotIn(self.STAGE_EDGE, tags)

    def test_stage_edge_policy_tests_accept_only_the_sources_on_443(self) -> None:
        accepted = {
            (entry["src"], target)
            for entry in self.policy["tests"]
            for target in entry["accept"]
            if self._names_tag(self.STAGE_EDGE, target)
        }
        self.assertEqual(accepted, {(src, "tag:stage-edge:443") for src in self.STAGE_EDGE_SOURCES})
        for src in ("tinyland-honey", "tag:k8s", "tag:k8s-operator", "tag:dev"):
            denies = [d for t in self.policy["tests"] if t["src"] == src for d in t["deny"]]
            self.assertIn("tag:stage-edge:443", denies, src)

    def test_ssh_tests_deny_tailscale_ssh_to_stage_edge(self) -> None:
        for entry in self.STAGE_EDGE_SSH_TESTS:
            self.assertIn(entry, self.policy["sshTests"])

    # tag:murmur-receiver, a Murmur receiver box at a customer site (Linear
    # TIN-8964; Jess, comment 7399cda0, "API 8443 only, lab seat lands
    # (Recommended)"). tag:murmur-prober and autogroup:admin own it, so the
    # Murmur tenant OAuth client can mint its keys (16aae878). One grant
    # out, to tag:murmur-api on tcp:8443 and tcp:443 (TIN-9002,
    # R-MURMUR-20261130-aj, TIN-7811 95db228a). One grant in, from
    # group:dollhouse-admins on tcp:22, for one check-mode Tailscale SSH rule
    # for the users penguin and jess (b14ee5a6, TIN-7811 e01aabb0 -ac).
    # "Only while a box is on the bench" is procedure; the policy cannot
    # express it.
    MURMUR_RECEIVER = "tag:murmur-receiver"
    MURMUR_RECEIVER_OUT_GRANT = {
        "src": ["tag:murmur-receiver"], "dst": ["tag:murmur-api"], "ip": ["tcp:8443", "tcp:443"],
    }
    MURMUR_RECEIVER_IN_GRANT = {
        "src": ["group:dollhouse-admins"], "dst": ["tag:murmur-receiver"], "ip": ["tcp:22"],
    }
    MURMUR_RECEIVER_SSH_RULE = {
        "action": "check",
        "src": ["group:dollhouse-admins"],
        "dst": ["tag:murmur-receiver"],
        # penguin is the ruled login (TIN-7811 e01aabb0 -ac). jess is only
        # for the bench Pi until it is re-flashed.
        "users": ["penguin", "jess"],
    }
    MURMUR_RECEIVER_ADMIN_USERS = ("jess@sulliwood.org", "jsullivan2@gmail.com")
    MURMUR_RECEIVER_POLICY_TESTS = [
        {
            "src": "tag:murmur-receiver",
            "proto": "tcp",
            "accept": ["tag:murmur-api:8443", "tag:murmur-api:443"],
            "deny": [
                "tag:murmur-api:22", "tag:murmur-console:80",
                "tag:k8s-operator:443", "tinyland-honey:6443", "tinyland-honey:22",
                "tinyland-sting:22", "tag:dollhouse:22", "tag:penguincam-prod:22",
                "tag:murmur-receiver:22", "tag:murmur-receiver:8443",
            ],
        },
    ] + [
        {
            "src": src,
            "proto": "tcp",
            "accept": ["tag:murmur-receiver:22"],
            "deny": ["tag:murmur-receiver:8443", "tag:murmur-receiver:443", "tag:murmur-receiver:80"],
        }
        for src in MURMUR_RECEIVER_ADMIN_USERS
    ] + [
        {
            "src": "tinyland-neo",
            "proto": "tcp",
            "accept": ["tag:app-edge:22"],
            "deny": ["tag:murmur-receiver:22", "tag:murmur-receiver:8443"],
        },
        {
            "src": "tinyland-sting",
            "proto": "tcp",
            "accept": ["tag:murmur-api:8443"],
            "deny": ["tag:murmur-receiver:22", "tag:murmur-receiver:8443"],
        },
    ]
    MURMUR_RECEIVER_SSH_TESTS = [
        {
            "src": "tag:murmur-receiver",
            "dst": [
                "tinyland-honey", "tinyland-bumble", "tinyland-sting",
                "tinyland-petting-zoo-mini", "tag:dollhouse", "tag:dev", "tag:switch",
                "tag:murmur-receiver",
            ],
            "deny": ["root", "jess", "jsullivan2", "admin", "penguin"],
        },
    ] + [
        {"src": src, "dst": ["tag:murmur-receiver"], "deny": ["root", "jess", "jsullivan2", "admin", "penguin"]}
        for src in ("tinyland-neo", "tinyland-sting")
    ] + [
        # The one positive pin: check mode as penguin and jess for both admin identities.
        {
            "src": src, "dst": ["tag:murmur-receiver"],
            "check": ["penguin", "jess"], "deny": ["root", "jsullivan2", "admin"],
        }
        for src in MURMUR_RECEIVER_ADMIN_USERS
    ]

    def test_murmur_receiver_is_owned_by_the_prober_and_admins_and_owns_nothing(self) -> None:
        owners = self.policy["tagOwners"]
        self.assertEqual(owners[self.MURMUR_RECEIVER], ["tag:murmur-prober", "autogroup:admin"])
        # The prober already owns itself, which the Murmur OAuth client needs.
        self.assertEqual(owners["tag:murmur-prober"], ["tag:murmur-prober", "autogroup:admin"])
        self.assertEqual([t for t, who in owners.items() if self.MURMUR_RECEIVER in who], [])
        self.assertNotIn(self.MURMUR_RECEIVER, self.policy["hosts"])

    # Selectors that would match a receiver or some other device without
    # naming either tag. A prefix that overlaps the tailnet's IPv4 range
    # 100.64.0.0/10 or its IPv6 range fd7a:115c:a1e0::/48 can cover a
    # tailnet address.
    WIDE_SOURCES = {"*", "autogroup:tagged", "autogroup:member", "autogroup:self"}
    TAILNET_RANGES = ("100.64.0.0/10", "fd7a:115c:a1e0::/48")

    def _is_wide_source(self, src: str) -> bool:
        import ipaddress
        if src in self.WIDE_SOURCES or src.startswith("tag:*") or "*" in src:
            return True
        if "/" not in src:
            return False
        try:
            net = ipaddress.ip_network(src, strict=False)
        except ValueError:
            return False
        return any(
            net.version == tailnet.version and net.overlaps(tailnet)
            for tailnet in map(ipaddress.ip_network, self.TAILNET_RANGES)
        )

    def test_wide_source_guard_catches_ipv4_and_ipv6_ranges(self) -> None:
        for wide in (
            "*", "autogroup:tagged", "autogroup:member", "tag:*", "0.0.0.0/0", "100.64.0.0/10",
            "100.100.0.0/16", "100.85.46.118/32", "::/0", "fd7a::/16", "fd7a:115c:a1e0::/48",
            "fd7a:115c:a1e0:ab12::/64", "fd7a:115c:a1e0::1/128",
        ):
            self.assertTrue(self._is_wide_source(wide), wide)
        for narrow in (
            "tag:murmur-api", "group:dollhouse-admins", "tinyland-sting", "10.0.0.0/8",
            "192.168.0.0/16", "fd00::/16", "2001:db8::/32",
        ):
            self.assertFalse(self._is_wide_source(narrow), narrow)
        # Mutation: a grant from an IPv6 tailnet range to the api is caught.
        mutated = {"src": ["fd7a:115c:a1e0::/48"], "dst": ["tag:murmur-api"], "ip": ["tcp:8443"]}
        self.assertTrue([s for s in mutated["src"] if self._is_wide_source(s)])

    def test_no_wide_source_reaches_murmur_api_or_the_receiver(self) -> None:
        guarded = (self.MURMUR_API, self.MURMUR_RECEIVER)
        for surface in ("acls", "grants", "ssh"):
            for row in self.policy[surface]:
                if not any(self._names_tag(t, d) for t in guarded for d in row["dst"]):
                    continue
                self.assertFalse([s for s in row["src"] if self._is_wide_source(s)], (surface, row))
        # A wide destination would let a receiver reach more than the api.
        for surface in ("acls", "grants"):
            for row in self.policy[surface]:
                if any(self._names_tag(self.MURMUR_RECEIVER, s) for s in row["src"]):
                    self.assertEqual(row, self.MURMUR_RECEIVER_OUT_GRANT)
        # Every receiver-sourced test names only the api as an accept.
        for entry in self.policy["tests"]:
            if entry["src"] == self.MURMUR_RECEIVER:
                self.assertEqual(entry["accept"], ["tag:murmur-api:8443", "tag:murmur-api:443"])
                self.assertIn("tag:murmur-receiver:8443", entry["deny"])
                self.assertIn("tag:murmur-receiver:22", entry["deny"])

    def test_murmur_receiver_outbound_is_exactly_one_grant_to_the_api_on_8443_and_443(self) -> None:
        for surface in ("acls", "grants"):
            for row in self.policy[surface]:
                if surface == "grants" and row == self.MURMUR_RECEIVER_OUT_GRANT:
                    continue
                self.assertFalse(any(self._names_tag(self.MURMUR_RECEIVER, s) for s in row["src"]), row)
        self.assertEqual(self.policy["grants"].count(self.MURMUR_RECEIVER_OUT_GRANT), 1)
        for rule in self.policy["ssh"]:
            self.assertFalse(any(self._names_tag(self.MURMUR_RECEIVER, s) for s in rule["src"]), rule)

    def test_murmur_receiver_inbound_is_exactly_one_grant_on_22_from_the_admins(self) -> None:
        self.assertEqual(
            [r for r in self.policy["grants"] if any(self._names_tag(self.MURMUR_RECEIVER, d) for d in r["dst"])],
            [self.MURMUR_RECEIVER_IN_GRANT],
        )
        for row in self.policy["acls"]:
            self.assertFalse(any(self._names_tag(self.MURMUR_RECEIVER, d) for d in row["dst"]), row)

    def test_murmur_receiver_ssh_is_one_check_rule_for_non_root_admins(self) -> None:
        rows = [r for r in self.policy["ssh"] if any(self._names_tag(self.MURMUR_RECEIVER, d) for d in r["dst"])]
        self.assertEqual(rows, [self.MURMUR_RECEIVER_SSH_RULE])

    def test_murmur_receiver_has_no_node_attr_or_auto_approver(self) -> None:
        approvers = self.policy["autoApprovers"]
        for row in self.policy["nodeAttrs"]:
            self.assertNotIn(self.MURMUR_RECEIVER, row["target"], row)
        self.assertNotIn(self.MURMUR_RECEIVER, approvers["exitNode"])
        for section in ("routes", "services"):
            for tags in approvers.get(section, {}).values():
                self.assertNotIn(self.MURMUR_RECEIVER, tags)

    def test_murmur_receiver_policy_tests_accept_only_the_two_flows(self) -> None:
        accepted = {
            (entry["src"], target)
            for entry in self.policy["tests"]
            for target in entry["accept"]
            if self._names_tag(self.MURMUR_RECEIVER, target) or entry["src"] == self.MURMUR_RECEIVER
        }
        self.assertEqual(accepted, {
            (self.MURMUR_RECEIVER, "tag:murmur-api:8443"),
            (self.MURMUR_RECEIVER, "tag:murmur-api:443"),
            *((src, "tag:murmur-receiver:22") for src in self.MURMUR_RECEIVER_ADMIN_USERS),
        })
        for entry in self.MURMUR_RECEIVER_POLICY_TESTS:
            self.assertIn(entry, self.policy["tests"])

    def test_ssh_tests_pin_murmur_receiver_denials(self) -> None:
        for entry in self.MURMUR_RECEIVER_SSH_TESTS:
            self.assertIn(entry, self.policy["sshTests"])

    # icebox (Linear TIN-7812; Jess's rulings IB-1 and IB-3 to IB-7 in
    # comments b0d7c34e and ba40e1a6; folds Jesssullivan/tailnet-acl#65,
    # TIN-7811, R-ICEBOX-20261030-a; IB-10). Four groups and five admin-owned tags.
    # They appear only in the rows below, so adding a person to an icebox
    # group or a device to an icebox tag changes nothing outside icebox,
    # apart from the IB-5 IdP row.
    ICEBOX_GROUPS = {
        "group:icebox-dev",
        "group:icebox-prod",
        "group:icebox-dispatchers",
        "group:icebox-keyholders",
    }
    ICEBOX_TAGS = {
        "tag:icebox-dev",
        "tag:icebox-prod",
        "tag:icebox-prober",
        "tag:icebox-console",
        "tag:icebox-member",
    }
    ICEBOX_DEVICE_TAGS = ["tag:icebox-dev", "tag:icebox-prod"]
    ICEBOX_GRANTS = [
        # #65 row 1: console roles and neo reach the console on 443.
        {
            "src": ["group:icebox-dispatchers", "group:icebox-keyholders", "tinyland-neo"],
            "dst": ["tag:icebox-console"],
            "ip": ["tcp:443"],
        },
        # #65 row 2: devices reach only the console, on 443 (/ingest).
        {"src": ["tag:icebox-dev", "tag:icebox-prod"], "dst": ["tag:icebox-console"], "ip": ["tcp:443"]},
        # #65 row 3: bring-up from the admins' untagged devices and tagged neo.
        {
            "src": ["group:dollhouse-admins", "tinyland-neo"],
            "dst": ["tag:icebox-dev", "tag:icebox-prod"],
            "ip": ["tcp:22"],
        },
        {"src": ["group:icebox-dev"], "dst": ["tag:icebox-dev"], "ip": ["*"]},
        {"src": ["group:icebox-prod"], "dst": ["tag:icebox-prod"], "ip": ["tcp:22", "tcp:443"]},
        {
            "src": ["tag:icebox-prober"],
            "dst": ["tag:icebox-dev", "tag:icebox-prod"],
            "ip": ["tcp:22", "tcp:443"],
        },
        # IB-5: scoped exception to TIN-5748 (TIN-7812 b0d7c34e).
        {"src": ["group:icebox-prod"], "dst": ["tag:gftb-idp"], "ip": ["tcp:443"]},
        # IB-10 (TIN-7812, "Tag-based access instead"): a member's device
        # tagged tag:icebox-member reaches what group:icebox-dev and
        # group:icebox-prod reach, plus the console on 443.
        {"src": ["tag:icebox-member"], "dst": ["tag:icebox-dev"], "ip": ["*"]},
        {"src": ["tag:icebox-member"], "dst": ["tag:icebox-prod"], "ip": ["tcp:22", "tcp:443"]},
        {"src": ["tag:icebox-member"], "dst": ["tag:icebox-console"], "ip": ["tcp:443"]},
    ]
    ICEBOX_MEMBER_GRANTS = ICEBOX_GRANTS[7:]
    # IB-7: dev accept, prod check, non-root users only.
    ICEBOX_SSH = [
        {
            "action": "accept",
            "src": ["group:icebox-dev"],
            "dst": ["tag:icebox-dev"],
            "users": ["autogroup:nonroot"],
        },
        {
            "action": "check",
            "src": ["group:icebox-prod"],
            "dst": ["tag:icebox-prod"],
            "users": ["autogroup:nonroot"],
        },
        # IB-10: Tailscale rejects check for a tagged source, so the member
        # tag gets accept on both device tags, non-root users only.
        {
            "action": "accept",
            "src": ["tag:icebox-member"],
            "dst": ["tag:icebox-dev"],
            "users": ["autogroup:nonroot"],
        },
        {
            "action": "accept",
            "src": ["tag:icebox-member"],
            "dst": ["tag:icebox-prod"],
            "users": ["autogroup:nonroot"],
        },
    ]
    ICEBOX_MEMBER_SSH = ICEBOX_SSH[2:]

    ICEBOX_DENY = [
        "tag:dollhouse:22",
        "tinyland-honey:443",
        "tinyland-honey:6443",
        "ai:443",
        "192.168.30.105:22",
    ]
    ICEBOX_POLICY_TESTS = [
        {
            "src": "jess@sulliwood.org",
            "proto": "tcp",
            "accept": [
                "tag:icebox-console:443",
                "tag:icebox-dev:22",
                "tag:icebox-dev:8080",
                "tag:icebox-prod:22",
                "tag:icebox-prod:443",
            ],
            "deny": ["tag:icebox-console:22", "tag:icebox-prod:80"],
        },
        {
            "src": "jsullivan2@gmail.com",
            "proto": "tcp",
            "accept": ["tag:icebox-console:443", "tag:icebox-dev:80", "tag:icebox-prod:443"],
            "deny": ["tag:icebox-console:22", "tag:icebox-prod:80"],
        },
        {
            "src": "tinyland-neo",
            "proto": "tcp",
            "accept": [
                "tag:icebox-console:443",
                "tag:icebox-dev:22",
                "tag:icebox-dev:80",
                "tag:icebox-prod:22",
                "tag:icebox-prod:443",
            ],
            "deny": ["tag:icebox-console:22", "tag:icebox-prod:80"],
        },
        {
            "src": "tag:icebox-dev",
            "proto": "tcp",
            "accept": ["tag:icebox-console:443"],
            "deny": ["tag:icebox-console:22", "tag:icebox-dev:22", "tag:icebox-prod:22"] + ICEBOX_DENY,
        },
        {
            "src": "tag:icebox-prod",
            "proto": "tcp",
            "accept": ["tag:icebox-console:443"],
            "deny": ["tag:icebox-console:22", "tag:icebox-prod:22", "tag:icebox-dev:22"] + ICEBOX_DENY,
        },
        {
            "src": "tag:icebox-prober",
            "proto": "tcp",
            "accept": ["tag:icebox-dev:22", "tag:icebox-prod:443"],
            "deny": ["tag:icebox-dev:80", "tag:icebox-console:443"] + ICEBOX_DENY,
        },
        {
            "src": "tag:icebox-member",
            "proto": "tcp",
            "accept": [
                "tag:icebox-dev:22",
                "tag:icebox-dev:8080",
                "tag:icebox-prod:22",
                "tag:icebox-prod:443",
                "tag:icebox-console:443",
            ],
            "deny": ["tag:icebox-prod:80", "tag:icebox-console:22"] + ICEBOX_DENY,
        },
        {
            "src": "tag:dev",
            "proto": "tcp",
            "accept": ["tag:dev:22"],
            "deny": ["tag:icebox-console:443", "tag:icebox-dev:22", "tag:icebox-prod:22"],
        },
        {
            "src": "tinyland-sting",
            "proto": "tcp",
            "accept": ["tinyland-loki-observability:3100"],
            "deny": ["tag:icebox-console:443", "tag:icebox-dev:22", "tag:icebox-prod:22"],
        },
    ]

    # Sources that would also match a newly invited Member. None may appear,
    # so an icebox invitee gets only the rows naming an icebox group.
    MEMBER_WIDE_SOURCES = {"*", "autogroup:member", "autogroup:members", "autogroup:shared"}

    def _icebox_names(self, row) -> set:
        names = self.ICEBOX_GROUPS | self.ICEBOX_TAGS
        endpoints = list(row.get("src", [])) + list(row.get("dst", []))
        return {e.rsplit(":", 1)[0] if e.count(":") > 1 else e for e in endpoints} & names

    def test_icebox_names_appear_only_in_the_icebox_rows(self) -> None:
        self.assertFalse([row for row in self.policy["acls"] if self._icebox_names(row)])
        # The tag:murmur-prober row (TIN-8188) names the two device tags as
        # destinations, so it is the one row outside ICEBOX_GRANTS here.
        self.assertEqual(
            [row for row in self.policy["grants"] if self._icebox_names(row)],
            self.ICEBOX_GRANTS + self.MURMUR_PROBER_GRANTS,
        )
        self.assertEqual(
            [row for row in self.policy["ssh"] if self._icebox_names(row)],
            self.ICEBOX_SSH,
        )
        names = self.ICEBOX_GROUPS | self.ICEBOX_TAGS
        for row in self.policy["nodeAttrs"]:
            self.assertFalse(names & set(row["target"]), row)
        for tags in self.policy["autoApprovers"]["routes"].values():
            self.assertFalse(names & set(tags))
        self.assertFalse(names & set(self.policy["autoApprovers"]["exitNode"]))
        for tags in self.policy["autoApprovers"]["services"].values():
            self.assertFalse(names & set(tags))
        self.assertFalse(names & set(self.policy["hosts"]))
        for tag, owners in self.policy["tagOwners"].items():
            self.assertFalse(names & set(owners), tag)
        # #65's bare tag:icebox is replaced by the two device tags.
        text = json.dumps(self.policy)
        self.assertNotIn('"tag:icebox"', text)
        self.assertNotIn('"tag:icebox:', text)

    def test_icebox_tags_are_admin_owned(self) -> None:
        for tag in sorted(self.ICEBOX_TAGS):
            self.assertEqual(self.policy["tagOwners"][tag], ["autogroup:admin"], tag)

    def test_icebox_groups_prod_holds_every_dev_member(self) -> None:
        groups = self.policy["groups"]
        jess = ["jsullivan2@gmail.com", "jess@sulliwood.org"]
        for group in sorted(self.ICEBOX_GROUPS):
            self.assertTrue(set(jess) <= set(groups[group]), group)
        self.assertTrue(set(groups["group:icebox-dev"]) <= set(groups["group:icebox-prod"]))

    def test_icebox_has_no_funnel_and_no_tsidp_capability(self) -> None:
        for row in self.policy["grants"]:
            if self._icebox_names(row):
                self.assertNotIn("app", row)
        funnel = [row for row in self.policy["nodeAttrs"] if "funnel" in row["attr"]]
        for row in funnel:
            self.assertFalse(self.ICEBOX_TAGS & set(row["target"]), row)

    def test_icebox_console_and_device_tags_have_only_the_ruled_outbound_reach(self) -> None:
        # The console is never a source. Device tags reach only the console
        # on 443. The prober reaches only the device tags on 22 and 443.
        for surface in ("acls", "grants", "ssh"):
            for row in self.policy[surface]:
                self.assertNotIn("tag:icebox-console", row["src"], row)
        device_rows = [
            row for surface in ("acls", "grants", "ssh") for row in self.policy[surface]
            if set(self.ICEBOX_DEVICE_TAGS) & set(row["src"])
        ]
        self.assertEqual(device_rows, [self.ICEBOX_GRANTS[1]])
        prober_rows = [
            row for surface in ("acls", "grants", "ssh") for row in self.policy[surface]
            if "tag:icebox-prober" in row["src"]
        ]
        self.assertEqual(prober_rows, [self.ICEBOX_GRANTS[5]])

    def test_no_rule_source_matches_every_member(self) -> None:
        # An invited Member matches a rule only by email, by a group holding
        # it, or by a member-wide source. Main has no member-wide source.
        for surface in ("acls", "grants", "ssh"):
            for row in self.policy[surface]:
                self.assertFalse(self.MEMBER_WIDE_SOURCES & set(row["src"]), (surface, row))
                for src in row["src"]:
                    if "/" in src:
                        self.assertEqual(ipaddress.ip_network(src).num_addresses, 1, (surface, row))
        for row in self.policy["nodeAttrs"]:
            self.assertFalse(self.MEMBER_WIDE_SOURCES & set(row["target"]), row)

    def test_icebox_only_member_gets_only_the_icebox_rows(self) -> None:
        # A synthetic member in group:icebox-dev and group:icebox-prod alone,
        # as an invitee is. Every rule it matches is an icebox row, and none
        # of them reaches dollhouse, honey, ai or 192.168.0.0/16.
        member = "icebox-only-member@example.invalid"
        groups = {"group:icebox-dev", "group:icebox-prod"}
        identities = {member} | groups | self.MEMBER_WIDE_SOURCES
        for group, members in self.policy["groups"].items():
            self.assertNotIn(member, members, group)
        matched = {
            surface: [row for row in self.policy[surface] if identities & set(row["src"])]
            for surface in ("acls", "grants", "ssh")
        }
        self.assertEqual(matched["acls"], [])
        self.assertEqual(matched["grants"], [self.ICEBOX_GRANTS[i] for i in (3, 4, 6)])
        self.assertEqual(matched["ssh"], self.ICEBOX_SSH[:2])
        lan = ipaddress.ip_network("192.168.0.0/16")
        for row in matched["grants"] + matched["ssh"]:
            for dst in row["dst"]:
                self.assertIn(dst, {"tag:icebox-dev", "tag:icebox-prod", "tag:gftb-idp"}, row)
                self.assertFalse(dst in ("tag:dollhouse", "tinyland-honey", "ai"), row)
                try:
                    self.assertFalse(ipaddress.ip_network(dst, strict=False).overlaps(lan), row)
                except ValueError:
                    pass

    def test_icebox_member_tag_has_only_the_ib10_rows(self) -> None:
        # IB-10 (TIN-7812): tag:icebox-member is a source only in its own
        # three grants and two SSH rules, and never a destination or owner.
        tag = "tag:icebox-member"
        self.assertEqual(self.policy["tagOwners"][tag], ["autogroup:admin"])
        for surface, expected in (
            ("acls", []),
            ("grants", self.ICEBOX_MEMBER_GRANTS),
            ("ssh", self.ICEBOX_MEMBER_SSH),
        ):
            rows = self.policy[surface]
            self.assertEqual([row for row in rows if tag in row["src"]], expected, surface)
            for row in rows:
                dst = {e.rsplit(":", 1)[0] if e.count(":") > 1 else e for e in row["dst"]}
                self.assertNotIn(tag, dst, (surface, row))
        for row in self.ICEBOX_MEMBER_GRANTS + self.ICEBOX_MEMBER_SSH:
            self.assertEqual(row["src"], [tag], row)
            self.assertNotIn("app", row)
        for row in self.ICEBOX_MEMBER_SSH:
            self.assertEqual(row["users"], ["autogroup:nonroot"], row)
        for owners in self.policy["tagOwners"].values():
            self.assertNotIn(tag, owners)

    def test_icebox_member_tag_cannot_reach_the_idp(self) -> None:
        # IB-11 (TIN-7812): tsidp refuses tagged nodes, so the member tag
        # gets no row to tag:gftb-idp on any port, in grants or acls.
        tag = "tag:icebox-member"
        for surface in ("acls", "grants"):
            for row in self.policy[surface]:
                if self.IDP in self._dst(row):
                    self.assertNotIn(tag, row["src"], (surface, row))
        self.assertNotIn(tag, [src for row in self.IDP_GRANTS for src in row["src"]])

    def test_icebox_policy_tests_are_exact(self) -> None:
        rows = [t for t in self.policy["tests"] if "icebox" in json.dumps(t)]
        self.assertEqual(rows, self.ICEBOX_POLICY_TESTS + [self.MURMUR_TAGS_POLICY_TESTS[0]])
        network = ipaddress.ip_network("192.168.0.0/16")
        self.assertIn(ipaddress.ip_address("192.168.30.105"), network)


if __name__ == "__main__":
    unittest.main()
