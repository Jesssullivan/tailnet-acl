-- Typed grants. Ported 1:1 from the former raw grants.json; order is
-- significant (it is the order in the rendered policy).
--
-- tailscale.com/cap/kubernetes (R-C557, TIN-6192 comment 94eb75c0; R-C560,
-- TIN-6192 comment aa9f7910).
-- honey's operator API server proxy (ts-operator-honey, tag:k8s-operator,
-- :443) reads this cap from WhoIs of the CALLER, so a cap reaches it only
-- through a grant with src = caller and dst = proxy tag (upstream shape:
-- tailscale cmd/k8s-operator/e2e/acl.hujson). The cap is inert until blahaj
-- sets apiServerProxyConfig.mode to "true" (auth mode).
--   * adi-sms-deployers, R-C557 "Tailscale API proxy, auth mode
--     (Recommended)": tag:tinyland-lab-ci-ephemeral reaches tag:k8s-operator
--     on tcp:443 only and is impersonated as that one group, which blahaj
--     binds by a RoleBinding in namespace adi-sms only.
--   * No grant impersonates system:masters. R-C560 "Delete it
--     (Recommended)" removed the reversed, inert tag:k8s-operator ->
--     jess@sulliwood.org row that R-C558 had narrowed. Cluster-admin stays
--     on direct :6443 with a kubeconfig; the proxy serves only scoped CI
--     groups.
--   * Every value is held to scripts/kubernetes_cap.py (R-C562 follow-up,
--     TIN-6192 comments 789060b4 and 7fdfcb61): never the legacy
--     https://tailscale.com/cap/kubernetes name, and only
--     [{"impersonate": {"groups": [<non-system groups>]}}]. Upstream v1.102.4
--     forwards as the operator ServiceAccount when a value fails to decode.
--     `just build`, the trusted CI driver and push.py all refuse otherwise.
--
-- tag:printstack (R-GOLIVE-20261020-c, TIN-6787; xoxd-ai/printstack STAGED.md
-- D7). Two rows, tcp:443 only:
--   * the printstack-mbp13 egress proxy reaches mbp-13's `tailscale serve`
--     on 443, never Moonraker or ssh;
--   * the operator's devices (group:dollhouse-admins) and the agent seats
--     neo, sting and petting-zoo-mini reach the printstack-vision and
--     printstack-mcp Ingress proxies on 443. Seats are named by host because
--     they are tagged devices that no group matches.
--
-- tag:mx-relay, the public MX relay-1 (R-C1011, TIN-5770 comment 86411716;
-- exploration blahaj #2328). These six rows are the tag's only rules, and
-- they are additive: tag:dollhouse and every other rule are unchanged. They
-- take effect when the operator retags relay-1 from tag:dollhouse to
-- tag:mx-relay in an attended window; until then the dollhouse mesh still
-- carries the same flows.
--   * honey -> relay on tcp 22 (offsite-irreplaceable push, OpenSSH; the
--     relay does not run Tailscale SSH), 25 (postfix relayhost), 9100 and
--     9154 (prometheus-mail scrapes, honey pod SNAT).
--   * neo and group:dollhouse-admins -> relay on tcp 22 only. The group row
--     IS the untagged break-glass path: a group source matches only untagged
--     devices owned by its members, so R-C1011's "dollhouse-admins" and
--     "untagged break-glass" sources collapse into one row on purpose.
--   * sting -> relay on tcp 22 only (Linear TIN-6665; Jess, TIN-3692
--     afddaccb, "Grant sting (Recommended)"). Sting is named by its host
--     alias, one device. Its tags (tag:dollhouse, tag:dev, tag:k8s) are
--     shared with other devices, so no tag row is used. The relay must still accept a key from sting; that is
--     a relay-side step, not a policy one.
--   * relay -> honey on tcp 25 (inbound transport) and 465 (Gmail send-as).
--   * relay -> the write-only loki-push ingress on tcp 443 (the relay log
--     shipper, TIN-6746 P4; this supersedes tailnet-acl#55, R-C964).
-- Retired: no grant lets neo, sting or bumble reach relay:25. SMTP probes go
-- through honey's postfix (inject with sendmail/postdrop in postfix-0; lab's
-- F7 fence admits relay:25 from socket uid 89 only and drops honey's pod
-- CIDR) or run on relay loopback. tag:mx-relay has no SSH rule, nodeAttr or
-- autoApprover (Tailscale SSH stays off on the relay; R-C1016 keeps its
-- local AdvertiseTags until the next rebuild).
-- Kept on purpose, outside R-C1011's list (flagged for the operator):
-- tag:k8s-egress-nodeexporter -> tinyland-relay-1:9100 above, the existing
-- observability Prometheus node-exporter scrape through the egress proxy
-- (TIN-4324). It keys on the relay alias, so it survives the retag
-- unchanged; keeping it changes nothing.
-- IPv4 only: the tinyland-* host aliases are IPv4 literals, so the honey,
-- neo, sting and loki-push ends of these rows admit IPv4 only. Every client of
-- these flows dials an IPv4 literal; a client pointed at a MagicDNS name
-- (AAAA first) would time out, and that is not an ACL bug.
-- tag:dollhouse and its rules are out of scope here (R-C1017). Pinned by
-- tests/test_policy_contract.py and by policy tests in fragments/tests.dhall.
--
-- tag:sip-relay, the public SIP relay (Linear TIN-7396; Jess, TIN-7125
-- 82432e02 and d1358ace). Three rows, and nothing names the tag as a source,
-- so the relay has no outbound tailnet reach.
--   * neo and sting reach the relay on tcp 22 and are its only SSH sources
--     (Jess, "Sting and neo (Recommended)", TIN-7396 7ad85219). The relay runs
--     OpenSSH, not Tailscale SSH. Both seats are tagged devices that no group
--     matches, so they are named by host. No group row exists, because
--     group:dollhouse-admins would also reach the untagged devices of its
--     members. Honey and petting-zoo-mini do not reach it.
--   * tag:k8s-egress-nodeexporter reaches the relay on tcp 9100, the shape of
--     its tinyland-relay-1 row above. This is blahaj's reading of the scrape
--     source, unproved until the scrape runs.
-- The tag has no SSH rule, nodeAttr, autoApprover or host alias. Pinned by
-- tests/test_policy_contract.py and by policy tests in fragments/tests.dhall.
--
-- tag:gcp-cold, the mail standby on blahaj-dr (Linear TIN-2632, runbook
-- blahaj docs/operations/runbooks/mail-access-wan-failover.md). Four rows:
--   * tag:mx-relay reaches honey on tcp 993 and 587, so relay-1 can pass
--     IMAP and submission through to honey.
--   * tag:mx-relay reaches the standby on tcp 993 and 587, the backup
--     upstream when honey is gone.
--   * honey reaches the standby on tcp 10025, the dsync push.
--   * the standby reaches tag:mx-relay on tcp 25, its smarthost.
-- The tag has no SSH rule, nodeAttr, autoApprover or host alias. Pinned by
-- tests/test_policy_contract.py and by policy tests in fragments/tests.dhall.
--
-- Two failover rows (Linear TIN-5125), after the tag:mail-standby-mx row:
--   * relay-1, tag:mx-relay, reaches the mail standby's tailnet address
--     100.85.63.111 on tcp 10024 only: the offsite LMTP trial for one
--     mailbox (Linear TIN-9358; blahaj
--     deploy/blahaj-dr/mail-offsite-lmtp/component/relay.yaml, and the
--     runbook mail-access-wan-failover.md, section 7). The row names that
--     one address by the host alias tinyland-blahaj-dr-mail, not
--     tag:gcp-cold, so the database standbys that share the tag gain
--     nothing. The address is the one the socat sidecar binds and the relay's
--     transport row dials. If the standby's node key is reissued its address
--     changes and this row stops matching.
--   * tag:gcp-cold reaches honey on tcp 25 only: the standby lease agents'
--     honey_seen probe, a TCP connect with no SMTP (blahaj
--     deploy/blahaj-dr/gftb-db-standby.yaml and mi-portal-standby.yaml,
--     --honey-seen 100.113.89.12:25). The mail standby carries the same tag,
--     so it also reaches honey:25. No narrower source exists: every
--     blahaj-dr standby joins under the one tag.
--
-- tag:mi-portal-db, the mi-portal Postgres on honey (Linear TIN-3057,
-- ruling R-DR-20261205B). Three rows on tcp 5432. The blahaj-dr standby,
-- tag:gcp-cold, reaches it for streaming replication. relay-1, tag:mx-relay,
-- reaches it for the promotion witness (TIN-5125): a Postgres SSLRequest
-- every 30 seconds with no credentials and no session (blahaj
-- ansible/roles/promotion_vote). It reaches tag:gcp-cold, the way home below.
-- No other source reaches it and it reaches nothing else. The tag has no SSH
-- rule, nodeAttr, autoApprover or host alias. Pinned by
-- tests/test_policy_contract.py.
--
-- tag:gftb-db, the GFTB member and Keycloak Postgres on honey (Linear
-- TIN-3847, TIN-5125 bf660737). Three rows on tcp 5432, as for
-- tag:mi-portal-db: in from the blahaj-dr standbys and the relay-1 witness,
-- out to tag:gcp-cold. No SSH rule, nodeAttr, autoApprover or host alias.
-- Pinned by tests/test_policy_contract.py.
--
-- The way home (Linear TIN-5125, blahaj scripts/recovery/lease_return.py).
-- After a takeover the GCP copy is the primary, and honey streams back from
-- it through an egress device that carries honey's database tag. The
-- destination is a tag, so every blahaj-dr standby is in it: the mail
-- standby has no listener on 5432, and each database copy asks for its
-- replication password. The two directions are separate rows on purpose:
-- either can go without the other.
--
-- Second names on ProxyGroup `apps`, tag:pg-apps (Linear TIN-5125; blahaj
-- deploy/honey/tailnet-ha-services.yaml). Staff sign-in and the three
-- databases each rest on one proxy on honey. Each gets a Tailscale Service
-- that three proxies serve, one per node. Three rows:
--   * who reaches a tag:k8s proxy on 443 today reaches
--     svc:developer-identity-keycloak-ha on 443. The device twin for 443 is
--     the svc:tubebrain-preview one.
--   * the blahaj-dr standbys and the relay-1 witness, the two sources of
--     tag:mi-portal-db and tag:gftb-db, reach the three database Services on
--     5432.
--   * their device twin to tag:pg-apps on 5432. Nothing listens there on a
--     proxy's own address: a proxy forwards a Service address only.
-- The old rows stay until every pinned address has moved.
--
-- tag:mail-standby-mx, the second inbound Postfix in the honey cluster
-- (Linear TIN-2632, TIN-5125 5a91030a row 4 and cf9bb418 row 3). One row:
-- relay-1, tag:mx-relay, reaches it on tcp 25, its fallback when honey does
-- not answer. No other source reaches it. Nothing names the tag as a
-- source, so the device has no outbound tailnet reach. The tag has no SSH
-- rule, nodeAttr, autoApprover or host alias, and this change touches no
-- route approver. Pinned by tests/test_policy_contract.py and by policy
-- tests in fragments/tests.dhall.
--
-- tag:etcd-voter, the GCE etcd-only RKE2 server (Linear TIN-5125, Jess
-- ca33e186). Three rows:
--   * the voter reaches each home voter's rack LAN address on the etcd,
--     supervisor, apiserver, kubelet and VXLAN ports. Those addresses are
--     the etcd peer URLs. Honey's 192.168.70.0/24 route carries them. No
--     voter advertises its own LAN /32: sting's 192.168.70.12/32 broke etcd
--     on 2026-12-07 (TIN-5125 ef553466), and policy.dhall no longer
--     auto-approves a 192.168 route for sting.
--   * the voter reaches the voters' tailnet addresses on 6443 and 9345, the
--     join path through rke2.tinyland.dev.
--   * honey, sting and bumble reach the voter on etcd, kubelet and VXLAN.
-- No other source reaches it. The tag has no SSH rule, nodeAttr,
-- autoApprover or host alias. Pinned by tests/test_policy_contract.py.
--
-- tag:app-edge, a small public edge host (Linear TIN-7649). Two rows, and
-- nothing names the tag as a source, so the host has no outbound tailnet
-- reach.
--   * neo and sting reach it on tcp 22, the same two SSH sources as
--     tag:sip-relay. The host runs OpenSSH, not Tailscale SSH. They are
--     named by host for the reason given for tag:sip-relay.
--   * No scrape row yet. The scrape source's tag is not named, so tcp 9100
--     is left out until it is.
-- The tag has no SSH rule, nodeAttr, autoApprover or host alias. Pinned by
-- tests/test_policy_contract.py and by policy tests in fragments/tests.dhall.
--
-- tag:murmur-api, one operator-exposed Kubernetes Service (Linear
-- TIN-8187). One row: sting reaches it on tcp 8443 and tcp 443 and no
-- other port. 443 is the API's HTTPS Ingress (Linear TIN-9002; Jess,
-- R-MURMUR-20261130-aj, TIN-7811 comment 95db228a, "HTTPS everywhere").
-- Sting is named by host, as for tag:app-edge. No group row exists, so
-- the untagged devices of the two user identities do not reach it, and
-- neo does not either.
-- Nothing names the tag as a source, so the device has no outbound
-- tailnet reach. The tag has no SSH rule, nodeAttr, autoApprover or host
-- alias. Pinned by tests/test_policy_contract.py and by policy tests in
-- fragments/tests.dhall.
--
-- tag:murmur-prober and tag:murmur-console (Linear TIN-8188). The tenant
-- moves from the retired icebox name to murmur. Two rows. The icebox rows
-- below stay exactly as they are.
--   * tag:murmur-prober, the console's lens component, has the one row
--     tag:icebox-prober has: tag:icebox-dev and tag:icebox-prod on tcp:22
--     and tcp:443. No murmur device tag exists yet, so the destinations
--     keep their icebox names. The row is the last one in this file,
--     after the icebox rows. The prober gets no row to tag:murmur-api, as
--     tag:icebox-prober has no row to an api.
--   * neo reaches tag:murmur-console, the console's tailnet Service, on
--     tcp:80 only. Neo is named by host, as in the tag:icebox-console and
--     tag:annotate-edge rows. No group row exists, so Jess's untagged
--     devices do not reach it.
-- Nothing names tag:murmur-console as a source, so the Service has no
-- outbound tailnet reach. Neither tag has an SSH rule, nodeAttr,
-- autoApprover or host alias. Pinned by tests/test_policy_contract.py and
-- by policy tests in fragments/tests.dhall.
--
-- tag:softproxy, GO-02 step 1 under Linear TIN-7729. xoxd-ai/softproxy
-- SP-1 keeps it tailnet only with Funnel off. SP-25 gives it its own
-- tailscale node. One row lets group:dollhouse-admins and neo reach the
-- node's `tailscale serve` on tcp:443. A group source matches only untagged
-- devices of its members, here Jess's two identities. Jess works on neo,
-- a tagged device that no group matches, so neo is named by host (Jess
-- 2026-10-30, softproxy seat session, TIN-7729). SPR-337 (TIN-7765
-- 84053e0c) adds sting and petting-zoo-mini as host sources, superseding
-- SP-124's denial for these two. No other agent seat, tag or member is a
-- source. BREAK-GLASS: the sting and petting-zoo-mini sources on this
-- direct ts.net row are break-glass per R-C721 (TIN-4655 2255e51b). Their
-- service route is the softproxy.xoxd.ai edge, tag:softproxy-edge on
-- tcp:443 below. Jess ruled "Mark break-glass" on finding 2 of
-- cade-infra#139's review (interview 2026-11-02, TIN-7125 4f4124be and
-- 8d23c63e). The row keeps both hosts, so the grant is unchanged. Nothing
-- names tag:softproxy as a source, so the node has no outbound tailnet
-- reach. It has no nodeAttr, so no Funnel, and no SSH
-- rule or autoApprover.
--
-- softproxy.xoxd.ai route (Linear TIN-7371; SP-133, TIN-7125 comment
-- cd969795; route design xoxd-ai/blahaj#2455, runbook precondition P1).
-- Two rows on tcp:443 and one visibility row. The tag:softproxy row above is
-- unchanged, so the direct ts.net path keeps working for the redirect.
--   * group:dollhouse-admins, neo, sting and petting-zoo-mini reach
--     tag:softproxy-edge, the softproxy-xoxd LoadBalancer device. They are
--     the tag:softproxy sources. Sting and petting-zoo-mini joined for the
--     cade-infra#139 gate seat route: CADE-1 chose softproxy.xoxd.ai under
--     R-C655, so SPR-337's seat reach lands on the edge (TIN-7125 8717e26f).
--   * tag:softproxy-upstream, the egress proxy, reaches tag:softproxy. This
--     row merges only after runbook readback 5 shows the egress device
--     carries tag:softproxy-upstream alone.
--   * honey reaches tag:softproxy-edge on tcp:9, which nothing serves. The
--     row exists so the edge appears in honey's netmap: the pin drift probe
--     reads the device from `tailscale status --json` on honey (R-C723), and
--     a device honey cannot see reads as absent (Jess, TIN-7371 adee6cf2).
--     Honey stays denied on 443.
-- Nothing names tag:softproxy-edge as a source, so the edge has no
-- outbound tailnet reach. The edge pod reaches the egress proxy pod over
-- the cluster network, not the tailnet. No rule names
-- tag:softproxy-upstream as a destination. Neither tag has a nodeAttr, so
-- no Funnel, and neither has an SSH rule or autoApprover.
--
-- annotate.xoxd.ai route (Linear TIN-8117; Jess, comment ab8be277: "Neo's
-- node address (Recommended)"; route design xoxd-ai/blahaj#2566, P1a).
-- One row: neo reaches tag:annotate-edge, the annotate-xoxd LoadBalancer
-- device, on tcp:443. Neo is a tagged device that no group matches, so it
-- is named by host, and tinyland-neo is neo's one node address. No group
-- row exists, so Jess's untagged devices do not reach the edge. The
-- grant from tag:annotate-upstream to tag:annotate is P1b, its own change,
-- after readback 5 of the route runbook. P1b is the second row: the
-- upstream reaches the node's tailscale serve on tcp:443 and nothing else.
-- Nothing names the node as a source, so it has no outbound tailnet reach.
-- No honey visibility row exists for the edge: blahaj#2566 Q7 asks
-- it, and it is not ruled. No annotate tag has a nodeAttr, so no Funnel,
-- and none has an SSH rule or autoApprover.
--
-- GloriousFlywheel pool cell to the PZM Darwin worker (Linear TIN-8468;
-- rulings R816 and R819, comments 2de8bcb4 and 496f4843). One row after the
-- two gf-rbe cell rows: tag:gf-pool-cell-egress reaches
-- tinyland-petting-zoo-mini on tcp:8981 only. The worker serves remote
-- execution there over mTLS, and mTLS is the authorization boundary. The
-- alias is PZM's one IPv4 address, so the proxy dials 100.111.5.80. The
-- pool proxy reaches no gf-rbe worker tag, and tag:gf-reapi-cell-egress
-- does not reach PZM. Nothing names the pool tag as a destination. It has
-- no nodeAttr, SSH rule or autoApprover.
--
-- tag:penguincam-dev and tag:penguincam-prod (Linear TIN-8188). Two rows for
-- the Murmur camera node. Both tags are listed in fragments/core.dhall.
--   * Jess's two user identities and neo reach both tags on ping and tcp:22.
--     Their Tailscale SSH rule, for the user penguincam only, is in
--     fragments/ssh.dhall.
--   * sting reaches both tags on tcp:22 only. It has no ping row and no
--     Tailscale SSH rule.
-- Nothing names either tag as a source, so the tags have no outbound tailnet
-- reach. Neither tag has a nodeAttr, autoApprover or host alias. Pinned by
-- tests/test_policy_contract.py and by policy tests in fragments/tests.dhall.
--
-- tag:gf-developer, the GloriousFlywheel cell's developer surface on honey,
-- one operator-exposed Kubernetes Service (Linear TIN-8469). One row:
-- group:dollhouse-admins, neo, sting and petting-zoo-mini reach it on
-- tcp:443 and no other port. These are the tag:softproxy-edge sources.
-- Neo, sting and petting-zoo-mini are tagged devices that no group
-- matches, so they are named by host. The row follows the softproxy rows.
-- Nothing names the tag as a source, so the device has no outbound
-- tailnet reach. The tag has no SSH rule, nodeAttr, autoApprover or host
-- alias. Pinned by tests/test_policy_contract.py and by policy tests in
-- fragments/tests.dhall.
--
-- Honey and bumble reach tag:gf-developer on tcp:443 (Linear TIN-5125; Jess
-- approved it on December 25, 2026). The cluster nodes pull from the build
-- registry at gf.xoxd.ai, which resolves to that device. Sting already had
-- the path through the row above. One row after it, from the two node
-- addresses by host alias, on tcp:443 and no other port. It names no tag
-- as the source: tag:dollhouse would admit every dollhouse device, and
-- tag:k8s would widen everything that tag may do. The row admits any
-- traffic that reaches the tag from that node's own tailnet address, and
-- nothing else. In practice that means:
--   * Every process on the node, and every pod on it in any namespace.
--     The pod network masquerades pod egress to the node address, and
--     both nodes send pod traffic for 100.64.0.0/10 into Tailscale. So
--     any pod on honey or bumble gains tcp:443 to the tag.
--   * Honey is also a subnet router (tag:subnet-router) with source
--     translation on. That translation rewrites tailnet traffic going
--     out to the LAN. It does not hand LAN devices honey's tailnet
--     address. A LAN device would need a route for 100.64.0.0/10 through
--     honey, and honey would need to rewrite that traffic to its own
--     tailnet address. Without both, the traffic arrives from a LAN
--     address and this row does not match it.
-- Policy cannot tell a pod from the node, so no narrower source exists
-- without a new tag. Narrowing pods is node firewall work, not this file.
--
-- tag:stage-edge, the tailnet-only staging site stage.xoxd.ai, one
-- operator-exposed Kubernetes Service (Linear TIN-8604). One row:
-- group:dollhouse-admins, neo, sting and petting-zoo-mini reach it on
-- tcp:443 and no other port. These are the tag:softproxy-edge sources.
-- Neo, sting and petting-zoo-mini are tagged devices that no group
-- matches, so they are named by host. The row follows the gf-developer
-- row. Nothing names the tag as a source, so the device has no outbound
-- tailnet reach. The tag has no SSH rule, nodeAttr, autoApprover or host
-- alias. Pinned by tests/test_policy_contract.py and by policy tests in
-- fragments/tests.dhall.
--
-- tag:murmur-receiver, a Murmur receiver box at a customer site (Linear
-- TIN-8964; Jess, comment 7399cda0, "API 8443 only, lab seat lands
-- (Recommended)"). Two rows after the stage-edge row:
--   * the receiver reaches tag:murmur-api on tcp:8443 and tcp:443 and
--     nothing else. 443 is the API's HTTPS Ingress (TIN-9002,
--     R-MURMUR-20261130-aj). It is the only row that names the tag as a
--     source.
--   * group:dollhouse-admins reaches the receiver on tcp:22 only, which
--     the check-mode Tailscale SSH rule for penguin and jess in
--     fragments/ssh.dhall needs.
--     Tagged neo and sting match no group, so they have no path in.
-- "Only while a box is on the bench" is procedure, not policy: this file
-- cannot see where a box is. The tag has no nodeAttr, autoApprover or host
-- alias. Pinned by tests/test_policy_contract.py and by policy tests in
-- fragments/tests.dhall.
--
-- icebox (Linear TIN-7812; Jess's rulings IB-1 and IB-3 to IB-7, comments
-- b0d7c34e and ba40e1a6; folds Jesssullivan/tailnet-acl#65, TIN-7811,
-- R-ICEBOX-20261030-a). Seven rows at the end of the list. They are the
-- only rules that name an icebox group or tag:
--   * dispatchers, keyholders and neo reach tag:icebox-console on tcp:443
--     (#65 row 1). A group matches only untagged devices, so neo is named
--     by host as for tag:softproxy.
--   * both device tags reach tag:icebox-console on tcp:443 only. Event
--     ingest is /ingest on 443 (#65 row 2).
--   * dollhouse admins and neo reach both device tags on tcp:22 for
--     bring-up (#65 row 3). Tagged neo matches no group rule.
--   * group:icebox-dev reaches tag:icebox-dev on every port.
--   * group:icebox-prod reaches tag:icebox-prod on tcp:22 and tcp:443.
--   * tag:icebox-prober reaches both device tags on tcp:22 and tcp:443.
--   * IB-5: group:icebox-prod reaches tag:gftb-idp on tcp:443 only. It is
--     a scoped exception to TIN-5748: the row carries no tsidp capability,
--     so no member claim, admin UI or tagged identity.
--   * IB-10: tag:icebox-member marks an icebox member's own device, so a
--     member joins by tag, not by a personal address in this public file.
--     Three rows: tag:icebox-dev on every port, tag:icebox-prod on tcp:22
--     and tcp:443, and tag:icebox-console on tcp:443. IB-11 dropped its
--     tag:gftb-idp row, because tsidp refuses tagged nodes.
-- Devices never reach each other, users, dollhouse or honey:6443. No icebox
-- tag has a nodeAttr (no Funnel) or an autoApprover.
-- One later row also names the two device tags: the tag:murmur-prober row
-- (Linear TIN-8188), the last row in this file, described above.
let C = ../constants.dhall

let G = ../types/Grant.dhall

let J = ../types/JSON.dhall

let grants
    : List G.Grant
    = [ G.cap
          [ C.tag.tsidp ]
          [ C.group.dollhouse_admins ]
          [ G.Cap.Tsidp
              (G.tsidpEmpty // { admin = Some [ C.group.dollhouse_admins ] })
          ]
      , G.cap
          [ C.group.dollhouse_admins ]
          [ C.tag.gftb_idp ]
          [ G.Cap.Tsidp (G.tsidpEmpty // { allowAdminUI = Some True }) ]
      , G.cap
          [ C.group.gftb_qa ]
          [ C.tag.gftb_idp ]
          [ G.Cap.Tsidp
              (     G.tsidpEmpty
                //  { extraClaims = Some
                      [ { mapKey = "gftb_member", mapValue = J.string "true" } ]
                    , includeInUserInfo = Some True
                    }
              )
          ]
      , G.net [ C.group.gftb_qa ] [ C.tag.gftb_idp ] [ "tcp:443" ]
      , G.net [ "tinyland-neo" ] [ C.tag.gftb_idp ] [ "tcp:443" ]
      , G.cap
          [ "tinyland-neo" ]
          [ C.tag.gftb_idp ]
          [ G.Cap.Tsidp (G.tsidpEmpty // { allowAdminUI = Some True }) ]
      , G.cap
          [ "tinyland-neo" ]
          [ C.tag.gftb_idp ]
          [ G.Cap.Tsidp
              (     G.tsidpEmpty
                //  { extraClaims = Some
                      [ { mapKey = "gftb_member", mapValue = J.string "true" } ]
                    , includeInUserInfo = Some True
                    , taggedIdentity = Some
                      { subject = "16908883666124"
                      , email = "jess@sulliwood.org"
                      , name = "Jess Sullivan"
                      }
                    }
              )
          ]
      , G.net
          [ "tinyland-honey", "tinyland-bumble" ]
          [ C.tag.mcp_proxy ]
          [ "tcp:8080" ]
      , G.net
          [ "tinyland-honey" ]
          [ "tinyland-mcp-arxiv"
          , "tinyland-mcp-duckduckgo"
          , "tinyland-mcp-fetch"
          , "tinyland-mcp-paper-search"
          , "tinyland-mcp-wikipedia"
          ]
          [ "tcp:8080" ]
      , G.net
          [ C.group.dollhouse_admins, C.tag.mcp_proxy ]
          [ C.tag.mcp_proxy ]
          [ "tcp:3100", "tcp:3200" ]
      , G.net
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          ]
          [ C.tag.mcp_proxy ]
          [ "tcp:3100" ]
      , G.net
          [ C.group.dollhouse_admins, C.tag.mcp_proxy ]
          [ C.tag.mcp_proxy ]
          [ "tcp:9009" ]
      , G.net
          [ C.group.dollhouse_admins, C.tag.mcp_proxy ]
          [ C.tag.mcp_proxy ]
          [ "tcp:4040" ]
      , G.net
          [ C.group.dollhouse_admins
          , C.group.dollhouse_users
          , C.tag.k8s
          , C.tag.k8s_operator
          , C.tag.dev
          , C.tag.ci_agent
          ]
          [ C.tag.mcp_proxy ]
          [ "tcp:4318" ]
      , G.net
          [ C.group.dollhouse_admins
          , C.group.dollhouse_users
          , C.tag.k8s
          , C.tag.k8s_operator
          , C.tag.dev
          , C.tag.ci_agent
          , "tinyland-honey"
          ]
          [ C.tag.mcp_proxy ]
          [ "tcp:3000" ]
      , G.net
          [ C.tag.k8s_egress_nodeexporter ]
          [ "tinyland-relay-1", "tinyland-petting-zoo-mini", "tinyland-neo" ]
          [ "tcp:9100" ]
      , G.net
          [ "tinyland-honey" ]
          [ C.tag.mx_relay ]
          [ "tcp:22", "tcp:25", "tcp:9100", "tcp:9154" ]
      , G.net [ "tinyland-neo" ] [ C.tag.mx_relay ] [ "tcp:22" ]
      , G.net [ "tinyland-sting" ] [ C.tag.mx_relay ] [ "tcp:22" ]
      , G.net [ C.group.dollhouse_admins ] [ C.tag.mx_relay ] [ "tcp:22" ]
      , G.net [ C.tag.mx_relay ] [ "tinyland-honey" ] [ "tcp:25", "tcp:465" ]
      , G.net [ C.tag.mx_relay ] [ "tinyland-honey" ] [ "tcp:993", "tcp:587" ]
      , G.net [ C.tag.mx_relay ] [ C.tag.gcp_cold ] [ "tcp:993", "tcp:587" ]
      , G.net [ "tinyland-honey" ] [ C.tag.gcp_cold ] [ "tcp:10025" ]
      , G.net [ C.tag.gcp_cold ] [ C.tag.mx_relay ] [ "tcp:25" ]
      , G.net [ C.tag.mx_relay ] [ C.tag.mail_standby_mx ] [ "tcp:25" ]
      , G.net [ C.tag.mx_relay ] [ "tinyland-blahaj-dr-mail" ] [ "tcp:10024" ]
      , G.net [ C.tag.gcp_cold ] [ "tinyland-honey" ] [ "tcp:25" ]
      , G.net [ C.tag.gcp_cold ] [ C.tag.mi_portal_db ] [ "tcp:5432" ]
      , G.net [ C.tag.gcp_cold ] [ C.tag.gftb_db ] [ "tcp:5432" ]
      , G.net [ C.tag.mx_relay ] [ C.tag.mi_portal_db ] [ "tcp:5432" ]
      , G.net [ C.tag.mx_relay ] [ C.tag.gftb_db ] [ "tcp:5432" ]
      , G.net [ C.tag.mi_portal_db ] [ C.tag.gcp_cold ] [ "tcp:5432" ]
      , G.net [ C.tag.gftb_db ] [ C.tag.gcp_cold ] [ "tcp:5432" ]
      , G.net
          [ C.tag.etcd_voter ]
          [ "192.168.70.10/32", "192.168.70.11/32", "192.168.70.12/32" ]
          [ "tcp:2379"
          , "tcp:2380"
          , "tcp:6443"
          , "tcp:9345"
          , "tcp:10250"
          , "udp:8472"
          ]
      , G.net
          [ C.tag.etcd_voter ]
          [ "tinyland-honey", "tinyland-sting", "tinyland-bumble" ]
          [ "tcp:6443", "tcp:9345" ]
      , G.net
          [ "tinyland-honey", "tinyland-sting", "tinyland-bumble" ]
          [ C.tag.etcd_voter ]
          [ "tcp:2379", "tcp:2380", "tcp:10250", "udp:8472" ]
      , G.net [ C.tag.mx_relay ] [ "tinyland-loki-push" ] [ "tcp:443" ]
      , G.net [ "tinyland-neo" ] [ C.tag.sip_relay ] [ "tcp:22" ]
      , G.net [ "tinyland-sting" ] [ C.tag.sip_relay ] [ "tcp:22" ]
      , G.net
          [ C.tag.k8s_egress_nodeexporter ]
          [ C.tag.sip_relay ]
          [ "tcp:9100" ]
      , G.net [ "tinyland-neo" ] [ C.tag.app_edge ] [ "tcp:22" ]
      , G.net [ "tinyland-sting" ] [ C.tag.app_edge ] [ "tcp:22" ]
      , G.net
          [ "tinyland-sting" ]
          [ C.tag.murmur_api ]
          [ "tcp:8443", "tcp:443" ]
      , G.net [ "tinyland-neo" ] [ C.tag.murmur_console ] [ "tcp:80" ]
      , G.net
          [ C.user.jess_sulliwood, C.user.jsullivan2_gmail, "tinyland-neo" ]
          [ C.tag.penguincam_dev, C.tag.penguincam_prod ]
          [ "icmp:*", "tcp:22" ]
      , G.net
          [ "tinyland-sting" ]
          [ C.tag.penguincam_dev, C.tag.penguincam_prod ]
          [ "tcp:22" ]
      , G.cap [ C.tag.dollhouse ] [ C.tag.dollhouse ] [ G.Cap.Relay ]
      , G.cap [ C.tag.interim_build ] [ C.tag.honey_relay ] [ G.Cap.Relay ]
      , G.net
          [ C.group.dollhouse_admins, C.tag.mcp_proxy ]
          [ C.service.o11y_loki ]
          [ "tcp:3100" ]
      , G.net
          [ C.group.dollhouse_admins, C.tag.mcp_proxy ]
          [ C.service.o11y_tempo ]
          [ "tcp:3200" ]
      , G.net
          [ C.group.dollhouse_admins, C.tag.mcp_proxy ]
          [ C.service.o11y_mimir ]
          [ "tcp:9009" ]
      , G.net
          [ C.group.dollhouse_admins, C.tag.mcp_proxy ]
          [ C.service.o11y_pyroscope ]
          [ "tcp:4040" ]
      , G.net
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          ]
          [ C.service.o11y_loki ]
          [ "tcp:3100" ]
      , G.net
          [ C.group.dollhouse_admins
          , C.group.dollhouse_users
          , C.tag.k8s
          , C.tag.k8s_operator
          , C.tag.dev
          , C.tag.ci_agent
          ]
          [ C.service.o11y_otlp ]
          [ "tcp:4318" ]
      , G.net
          [ C.group.dollhouse_admins
          , C.group.dollhouse_users
          , C.tag.k8s
          , C.tag.k8s_operator
          , C.tag.dev
          , C.tag.ci_agent
          , "tinyland-honey"
          ]
          [ C.service.o11y_grafana ]
          [ "tcp:3000" ]
      , G.net
          [ C.group.dollhouse_admins
          , C.group.dollhouse_users
          , C.tag.dev
          , C.tag.dollhouse
          , C.tag.k8s
          , C.tag.k8s_operator
          ]
          [ C.service.tubebrain_preview ]
          [ "tcp:443" ]
      , G.net
          [ C.group.dollhouse_admins
          , C.group.dollhouse_users
          , C.tag.dev
          , C.tag.dollhouse
          , C.tag.k8s
          , C.tag.k8s_operator
          ]
          [ C.tag.pg_apps ]
          [ "tcp:443" ]
      , G.net
          [ C.group.dollhouse_admins
          , C.group.dollhouse_users
          , C.tag.dev
          , C.tag.dollhouse
          , C.tag.k8s
          , C.tag.k8s_operator
          ]
          [ C.service.developer_identity_keycloak_ha ]
          [ "tcp:443" ]
      , G.net
          [ C.tag.gcp_cold, C.tag.mx_relay ]
          [ C.service.gftb_member_db_ha
          , C.service.gftb_keycloak_db_ha
          , C.service.mi_portal_db_ha
          ]
          [ "tcp:5432" ]
      , G.net
          [ C.tag.gcp_cold, C.tag.mx_relay ]
          [ C.tag.pg_apps ]
          [ "tcp:5432" ]
      , { src = [ C.group.gftb_qa ]
        , dst = [ C.tag.gftb_probe ]
        , ip = Some [ "tcp:443" ]
        , app = Some
          [ G.Cap.Probe
              { cap = "greatfallstoolbus.org/cap/gftb-probe", flag = "gftb_qa" }
          ]
        }
      , { src = [ "tinyland-neo" ]
        , dst = [ C.tag.gftb_probe ]
        , ip = Some [ "tcp:443" ]
        , app = Some
          [ G.Cap.ProbeUser
              { cap = "greatfallstoolbus.org/cap/gftb-probe"
              , flag = "gftb_qa"
              , user = "jess@sulliwood.org"
              }
          ]
        }
      , G.net [ C.autogroup.admin ] [ C.tag.tofu_state ] [ "tcp:9000" ]
      , G.net [ "tinyland-neo" ] [ C.tag.tofu_state ] [ "tcp:9000" ]
      , G.net
          [ C.group.dollhouse_admins, C.tag.k8s ]
          [ C.tag.infra_idp ]
          [ "tcp:443" ]
      , G.cap
          [ C.group.dollhouse_admins ]
          [ C.tag.infra_idp ]
          [ G.Cap.Tsidp (G.tsidpEmpty // { allowAdminUI = Some True }) ]
      , G.net
          [ C.tag.gf_reapi_cell_egress ]
          [ C.tag.gf_reapi_linux_worker ]
          [ "tcp:8981" ]
      , G.net
          [ C.tag.gf_reapi_cell_egress ]
          [ C.tag.gf_reapi_rocm_worker ]
          [ "tcp:8981" ]
      , G.net
          [ C.tag.gf_pool_cell_egress ]
          [ "tinyland-petting-zoo-mini" ]
          [ "tcp:8981" ]
      , { src = [ C.tag.tinyland_lab_ci_ephemeral ]
        , dst = [ C.tag.k8s_operator ]
        , ip = Some [ "tcp:443" ]
        , app = Some
          [ G.Cap.Kubernetes { impersonateGroups = [ "adi-sms-deployers" ] } ]
        }
      , G.net [ C.tag.printstack ] [ "tinyland-mbp-13" ] [ "tcp:443" ]
      , G.net
          [ C.group.dollhouse_admins
          , "tinyland-neo"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          ]
          [ C.tag.printstack ]
          [ "tcp:443" ]
      , G.net
          [ C.group.dollhouse_admins
          , "tinyland-neo"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          ]
          [ C.tag.softproxy ]
          [ "tcp:443" ]
      , G.net
          [ C.group.dollhouse_admins
          , "tinyland-neo"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          ]
          [ C.tag.softproxy_edge ]
          [ "tcp:443" ]
      , G.net [ "tinyland-honey" ] [ C.tag.softproxy_edge ] [ "tcp:9" ]
      , G.net [ C.tag.softproxy_upstream ] [ C.tag.softproxy ] [ "tcp:443" ]
      , G.net
          [ C.group.dollhouse_admins
          , "tinyland-neo"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          ]
          [ C.tag.gf_developer ]
          [ "tcp:443" ]
      , G.net
          [ "tinyland-honey", "tinyland-bumble" ]
          [ C.tag.gf_developer ]
          [ "tcp:443" ]
      , G.net
          [ C.group.dollhouse_admins
          , "tinyland-neo"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          ]
          [ C.tag.stage_edge ]
          [ "tcp:443" ]
      , G.net
          [ C.tag.murmur_receiver ]
          [ C.tag.murmur_api ]
          [ "tcp:8443", "tcp:443" ]
      , G.net
          [ C.group.dollhouse_admins ]
          [ C.tag.murmur_receiver ]
          [ "tcp:22" ]
      , G.net [ "tinyland-neo" ] [ C.tag.annotate_edge ] [ "tcp:443" ]
      , G.net [ C.tag.annotate_upstream ] [ C.tag.annotate ] [ "tcp:443" ]
      , G.net
          [ C.group.icebox_dispatchers
          , C.group.icebox_keyholders
          , "tinyland-neo"
          ]
          [ C.tag.icebox_console ]
          [ "tcp:443" ]
      , G.net
          [ C.tag.icebox_dev, C.tag.icebox_prod ]
          [ C.tag.icebox_console ]
          [ "tcp:443" ]
      , G.net
          [ C.group.dollhouse_admins, "tinyland-neo" ]
          [ C.tag.icebox_dev, C.tag.icebox_prod ]
          [ "tcp:22" ]
      , G.net [ C.group.icebox_dev ] [ C.tag.icebox_dev ] [ "*" ]
      , G.net
          [ C.group.icebox_prod ]
          [ C.tag.icebox_prod ]
          [ "tcp:22", "tcp:443" ]
      , G.net
          [ C.tag.icebox_prober ]
          [ C.tag.icebox_dev, C.tag.icebox_prod ]
          [ "tcp:22", "tcp:443" ]
      , G.net [ C.group.icebox_prod ] [ C.tag.gftb_idp ] [ "tcp:443" ]
      , G.net [ C.tag.icebox_member ] [ C.tag.icebox_dev ] [ "*" ]
      , G.net
          [ C.tag.icebox_member ]
          [ C.tag.icebox_prod ]
          [ "tcp:22", "tcp:443" ]
      , G.net [ C.tag.icebox_member ] [ C.tag.icebox_console ] [ "tcp:443" ]
      , G.net
          [ C.tag.murmur_prober ]
          [ C.tag.icebox_dev, C.tag.icebox_prod ]
          [ "tcp:22", "tcp:443" ]
      ]

in  { grants }
