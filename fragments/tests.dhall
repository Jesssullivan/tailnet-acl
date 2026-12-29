-- Policy `tests`: Tailscale runs them on every validate and every write and
-- rejects the policy if one fails.
--
-- A test destination that names a tag resolves to every device carrying it.
-- tag:k8s-operator and tag:k8s share devices with tag:dev, which
-- tag:tinyland-lab-ci-ephemeral already reaches on every port, so the
-- denials name the three RKE2 server hosts (none carries tag:dev or
-- tag:k8s-operator). The port set and the impersonation cap of the CI grant
-- are pinned by tests/test_policy_contract.py.
--
-- R-C557/R-C558 (TIN-6192 comment 94eb75c0).
--
-- R-C1011 (TIN-5770 comment 86411716): tag:mx-relay, the public MX alone.
-- It reaches honey on 25 and 465 and the loki-push ingress on 443, and
-- nothing else: no other honey port (22, the k8s 6443/9345/10250, etcd),
-- no port on bumble or sting, no :22 anywhere. Tests take single ports, so
-- the "no other port" half is proved by tests/test_policy_contract.py over
-- every rule. honey's inbound flows to relay-1 (22, 25, 9100, 9154) hold
-- before the retag (dollhouse mesh) and after it (the tag:mx-relay grant).
-- Tests that need the retag first (src relay-1 denied the voters; neo,
-- sting and bumble denied relay-1:25) belong to the post-window PR.
-- The tag:mx-relay denies also cover the wider reach the retag removes:
-- tag:k8s:6443, tag:k8s-operator:443, ai:443 and a 192.168.0.0/16 address.
-- There is no tag:k8s:443 deny: loki-push is a tag:k8s device that R-C1011
-- grants on 443, so named tag:k8s hosts (an MCP proxy, neo) stand in.
-- The operator :22 paths (neo, and an untagged dollhouse-admins user) and
-- the kept exporter-egress scrape (:9100) hold before and after the retag.
--
-- Post-retag ratchet (R-C1011 closeout step 3, R-C1033; retag T0
-- 2026-10-21T05:52:46Z, receipt TIN-5770 8c460876). These tests name the
-- relay by its host alias, so Tailscale evaluates them against the live
-- device and its tag. They pass only while relay-1 carries tag:mx-relay
-- alone. A rollback to tag:dollhouse fails them, and so does any later
-- re-widening of the relay's tag. Each run of "Validate against live ACL"
-- is therefore a control-side readback of the retag:
--   * relay-1 reaches honey:25/465 and not honey's 22, 6443, 9345 or 10250,
--     nor bumble's or sting's 22, 6443 or 10250;
--   * neo, sting and bumble no longer reach relay-1:25 (the tailnet SMTP
--     probe retirement); bumble does not reach relay-1:22 either. Sting
--     reaches relay-1:22 and not 25, 9100 or 9154 (Linear TIN-6665; Jess,
--     TIN-3692 afddaccb, "Grant sting (Recommended)");
--   * sshTests: relay-1 has no root Tailscale SSH on the three voters.
--
-- sshTests (R-C1011): tag:mx-relay holds no Tailscale SSH right as any user
-- on the voters, PZM, or any tag:dollhouse, tag:dev or tag:switch device.
-- The relay itself runs OpenSSH, not Tailscale SSH, so no rule names it as
-- a destination either.
--
-- tag:softproxy (GO-02 step 1, TIN-7729; SP-1, SP-25). Both of Jess's
-- identities and neo reach tag:softproxy:443 and no other port on it: not
-- 80, 22, 8080 or the loopback backend port 43140. Neo is admitted because
-- Jess works on it (Jess 2026-10-30, softproxy seat session, TIN-7729).
-- Other identities do not reach it on 443 or 80: tag:dev, tag:dollhouse,
-- tag:k8s-operator, tag:mcp-proxy and the agent seat sting. Each of those
-- rows accepts a flow the policy already grants, since a row needs a
-- non-empty accept. The node has no outbound grant, so it has no row of
-- its own. The contract test pins that it is never a source.
--
-- softproxy.xoxd.ai route (TIN-7371; SP-133; xoxd-ai/blahaj#2455). Both of
-- Jess's identities and neo reach tag:softproxy-edge:443 and no other
-- port on it: not 80, 22, 8080 or 43140. tag:softproxy-upstream reaches
-- tag:softproxy:443 and not 80, 22 or 43140. It reaches nothing else: not
-- the edge, its own tag, tag:dollhouse:22, tag:k8s-operator:443, honey on
-- 22, 443 or 6443, neo:22, sting:22, ai:443 or a 192.168.0.0/16 address.
-- Honey reaches the edge on tcp:9 only, so the drift probe can list it.
-- Sting and petting-zoo-mini reach the edge on 443 and not on 80 or 22, for
-- the cade-infra#139 gate seat route (TIN-7125). Sting does not reach the
-- upstream. tag:dev, tag:dollhouse, tag:k8s-operator and tag:mcp-proxy
-- reach neither new tag on 443 or 80. The edge has no outbound grant, so it has
-- no row of its own. The contract test pins that it is never a source and
-- that the upstream is never a destination.
--
-- Cade Hermes front (TIN-7536, front act 6; xoxd-ai/blahaj#2505). No identity
-- here reaches tag:cade-hermes-front on 443, 80, 22, 43141 or 43142, or
-- tag:cade-hermes-upstream on 443 or 80. Each row accepts a flow the policy
-- already grants, since a row needs a non-empty accept. Neither tag has a
-- source row, because neither has a flow. The contract test pins that.
--
-- annotate.xoxd.ai route (TIN-8117, P1a; xoxd-ai/blahaj#2566). Neo reaches
-- tag:annotate-edge on 443 and not on 80 or 22, and it does not reach
-- tag:annotate or tag:annotate-upstream. No other identity here reaches the
-- edge on 443 or 80, the node on 443 or 80, or the upstream on 443. That
-- covers both of Jess's identities, sting, petting-zoo-mini, honey,
-- tag:dev, tag:dollhouse, tag:k8s-operator, tag:mcp-proxy and
-- tag:softproxy-upstream. Honey is denied the edge on tcp:9 as well. Each
-- row accepts a flow the policy already grants, since a row needs a
-- non-empty accept. P1b adds the upstream row: it reaches the node on 443
-- and not on 80 or 22, and it reaches nothing else. The node and the edge
-- have no outbound grant, so they have no row of their own.
--
-- tag:sip-relay (Linear TIN-7396). Neo and sting reach it on 22 and no other
-- port (TIN-7396 7ad85219). The exporter egress reaches it on 9100 and no other
-- port. No other named source reaches it on 22 or 9100, and that includes both
-- of Jess's identities, honey and petting-zoo-mini. Each of those rows accepts
-- a flow the policy already grants, since a row needs a non-empty
-- accept. The relay has no flow out, so it has no row of its own. The contract
-- test pins that it is never a source and that no rule source selects it
-- without naming it. sshTests pins that it holds no Tailscale SSH right.
--
-- tag:app-edge (Linear TIN-7649), the tag:sip-relay shape. Neo and sting
-- reach it on 22 and not on 9100, 80 or 443. Both of Jess's identities do
-- not reach it on 22 or 9100. No scrape source reaches it yet. The host has
-- no flow out, so it has no row of its own. sshTests pins that it holds no
-- Tailscale SSH right as a source, and that no admin source gets Tailscale
-- SSH to it.
--
-- tag:mail-standby-mx (Linear TIN-2632), the second inbound Postfix. relay-1
-- reaches it on tcp 25 and on no other mail port.
--
-- Failover rows (Linear TIN-5125). relay-1 reaches the mail standby,
-- tinyland-blahaj-dr-mail, on 10024 and not on 22, 25 or 10025. It does not reach 10024
-- on honey or on the database or second-MX tags. No tag:gcp-cold:10024
-- denial is written: the mail standby carries that tag, so a tag test would
-- resolve to it and accept. relay-1's promotion witness reaches the two
-- database tags on 5432 only, and 5432 on no voter. tag:gcp-cold reaches honey on 25 and not on 22,
-- 443, 465, 587, 993, 5432, 6443, 9345 or 10250, and not bumble or sting on
-- 25.
--
-- tag:murmur-api (Linear TIN-8187), one operator-exposed Service. Sting
-- reaches it on 8443 and 443 and not on 22 or 80. Neo and the two user
-- identities do not reach it on 8443, 22 or 443, so a laptop has no path.
-- Each of those rows accepts a flow the policy already grants, since a row
-- needs a non-empty accept. The device has no flow out, so it has no row
-- of its own. The contract test pins that it is never a source and reaches
-- no tagged node. sshTests pins that it holds no Tailscale SSH right as a
-- source, and that no seat or admin source gets Tailscale SSH to it.
--
-- tag:murmur-prober and tag:murmur-console (Linear TIN-8188). The prober
-- row copies the tag:icebox-prober row: tag:icebox-dev on 22 and
-- tag:icebox-prod on 443, and not tag:icebox-dev on 80 or the icebox
-- console on 443. It adds denials for tag:murmur-api on 8443 and the
-- murmur console on 80. Neo reaches the murmur console on 80 and not on
-- 22, 443 or 8443. Sting and the two user identities do not reach it on
-- 80. The console has no flow out, so it has no row of its own. sshTests
-- pins that neither tag holds a Tailscale SSH right as a source, and that
-- no seat or admin source gets Tailscale SSH to either tag.
--
-- tag:penguincam-dev and tag:penguincam-prod (Linear TIN-8188). Neo, sting and
-- Jess's two user identities reach both tags on tcp:22 and not on 80, 443 or
-- 8443. Neither tag is a source in any row, so neither reaches anything.
-- sshTests pins that neither tag holds a Tailscale SSH right as a source and
-- that no listed user gets Tailscale SSH to a tag as root, jess, jsullivan2
-- or admin, since the one rule admits only the user penguincam.
--
-- icebox (Linear TIN-7812; folds #65, TIN-7811). Jess, a dev and prod
-- member, reaches every port on tag:icebox-dev, tag:icebox-prod on 22 and
-- 443 but not 80, and the console on 443 but not 22. Neo reaches the
-- console on 443 and both device tags on 22 only. Each device tag reaches
-- only the console on 443: not the other device tag, its own tag,
-- tag:dollhouse:22, honey on 443 or 6443, ai:443 or a 192.168.0.0/16
-- address. The prober reaches both device tags on 22 and 443 only.
-- tag:icebox-member (IB-10) reaches every port on tag:icebox-dev,
-- tag:icebox-prod on 22 and 443 but not 80, and the console on 443 but
-- not 22. It is denied tag:dollhouse:22, honey on 443 or 6443, ai:443 and
-- a 192.168.0.0/16 address.
-- tag:dev and sting reach neither the console nor a device. Jess is also a
-- dollhouse admin, so her rows cannot prove the denials for an
-- icebox-only person. The contract test proves them for a synthetic
-- icebox-only member. Under IB-10 an invitee's device carries
-- tag:icebox-member, and the row for that tag stands in for the invitee.
--
-- tag:k8s:443 from the cluster nodes (Linear TIN-7503). An edge Service on
-- tailscale.com/expose has no status address for kube-proxy to capture, so a
-- node host and its pods cross the tailnet to the edge device on 443. These
-- rows pin both rules that admit that path, tag:k8s to tag:k8s:* and
-- tag:dollhouse to tag:k8s:443, and the two hosts that depend on them. Sting
-- carries both tags. Honey's only path is tag:dollhouse. A policy change that
-- narrows either rule now fails here and not at a node's first request. The
-- deny lists exist because every row carries a non-empty deny. They repeat
-- flows that the tag:sip-relay rows already deny.
--
-- LiveKit media from honey (Linear TIN-7394). A row tests one protocol, so
-- each source has a tcp row and a udp row. Honey reaches tag:k8s on tcp 7881
-- and on udp 50000 and 50031, the two ends of the range. It does not reach
-- tcp 22, 7880, 8080, 50000 or 50032. It does not reach udp 7881, 49999 or
-- 50032. Bumble and tag:dollhouse do not reach tcp 7881 or udp 50000 and
-- 50031. The denials name tinyland-loki-push, a tag:k8s device outside
-- tag:dollhouse. A tag:k8s denial would resolve to sting too, which carries
-- both tags, and the dollhouse mesh admits every port there. The same mesh
-- may satisfy the honey accepts through sting, so
-- tests/test_policy_contract.py proves the grant on a device that carries
-- tag:k8s alone.
--
-- tag:cade-memory-writer, the Cade memory writer's Tailscale Ingress (Linear
-- TIN-7697). sting, neo, yoga and honey reach it on 443 and not on 80, 22 or
-- 8080. Both of Jess's identities, tag:dev, tag:dollhouse, tag:k8s,
-- tag:k8s-operator, tag:ci-agent, tag:tinyland-lab-ci-ephemeral,
-- tag:mcp-proxy, petting-zoo-mini and bumble do not reach it on 443. Each
-- of those rows accepts a flow the policy already grants.
--
-- tag:gf-pool-cell-egress, the pool cell's egress proxy (Linear TIN-8468).
-- It reaches petting-zoo-mini on 8981 and not on 22, 443 or 9100. It does
-- not reach either gf-rbe worker tag on 8981.
--
-- tag:gf-developer (Linear TIN-8469), one operator-exposed Service. Neo,
-- sting, petting-zoo-mini and the two user identities of
-- group:dollhouse-admins reach it on 443 and not on 22, 80 or 8443.
-- Honey and bumble reach it on 443 and not on 22, 80 or 8443 (Linear
-- TIN-5125). tag:dollhouse, tag:k8s, tag:k8s-operator and tag:dev do not
-- reach it on 443, 80 or 22, so the node row grants by node address and
-- not by tag. tag:dev reaches every port on tag:k8s, so its row shows the
-- device does not share reach with the operator's default tag. Each of
-- those rows accepts a flow the policy already grants, since a row needs a
-- non-empty accept. The device has no flow out, so it has no row of its
-- own. sshTests pins that it holds no Tailscale SSH right as a source, and
-- that no seat or admin source gets Tailscale SSH to it.
--
-- tag:stage-edge (Linear TIN-8604), the stage.xoxd.ai Service. Neo,
-- sting, petting-zoo-mini and the two user identities of
-- group:dollhouse-admins reach it on 443 and not on 22, 80 or 8443.
-- Honey, tag:k8s, tag:k8s-operator and tag:dev do not reach it on 443,
-- 80 or 22. tag:dev reaches every port on tag:k8s, so its row shows the
-- device does not share reach with the operator's default tag. Each of
-- those rows accepts a flow the policy already grants, since a row needs a
-- non-empty accept. The device has no flow out, so it has no row of its
-- own. sshTests pins that it holds no Tailscale SSH right as a source, and
-- that no seat or admin source gets Tailscale SSH to it.
--
-- tag:murmur-receiver (Linear TIN-8964), a customer-site Murmur receiver.
-- It reaches tag:murmur-api on 8443 and 443 and not on 22. It does not
-- reach the murmur console, tag:k8s-operator on 443, honey on 6443 or 22,
-- sting on 22, tag:dollhouse on 22, tag:penguincam-prod on 22 or another
-- receiver on 22. The two user identities of group:dollhouse-admins reach
-- it on 22 and not on 8443, 443 or 80. Neo and sting do not reach it on
-- 22. Another receiver is denied on 22 and 8443. sshTests pins that the
-- receiver holds no Tailscale SSH right as a source, that neo and sting
-- get none, and that the two admin identities get check mode as penguin
-- and jess and nothing as root, jsullivan2 or admin (sshCheckTests, after
-- the rest). Those deny-all rows also deny penguin (TIN-7811 e01aabb0 -ac).
let T = ../types/ACL.dhall

let C = ../constants.dhall

let cadeHermesDeny =
      [ "${C.tag.cade_hermes_front}:443"
      , "${C.tag.cade_hermes_front}:80"
      , "${C.tag.cade_hermes_front}:22"
      , "${C.tag.cade_hermes_front}:43141"
      , "${C.tag.cade_hermes_front}:43142"
      , "${C.tag.cade_hermes_upstream}:443"
      , "${C.tag.cade_hermes_upstream}:80"
      ]

let annotateDeny =
      [ "${C.tag.annotate_edge}:443"
      , "${C.tag.annotate_edge}:80"
      , "${C.tag.annotate}:443"
      , "${C.tag.annotate}:80"
      , "${C.tag.annotate_upstream}:443"
      ]

let sipRelayDeny = [ "${C.tag.sip_relay}:22", "${C.tag.sip_relay}:9100" ]

let sipRelaySeatDeny =
      [ "${C.tag.sip_relay}:9100"
      , "${C.tag.sip_relay}:80"
      , "${C.tag.sip_relay}:443"
      , "${C.tag.sip_relay}:5060"
      , "${C.tag.sip_relay}:5061"
      ]

let appEdgeDeny = [ "${C.tag.app_edge}:22", "${C.tag.app_edge}:9100" ]

let appEdgeSeatDeny =
      [ "${C.tag.app_edge}:9100"
      , "${C.tag.app_edge}:80"
      , "${C.tag.app_edge}:443"
      ]

let murmurApiDeny =
      [ "${C.tag.murmur_api}:8443"
      , "${C.tag.murmur_api}:22"
      , "${C.tag.murmur_api}:443"
      ]

let murmurApiSeatDeny = [ "${C.tag.murmur_api}:22", "${C.tag.murmur_api}:80" ]

let murmurConsoleSeatDeny =
      [ "${C.tag.murmur_console}:22"
      , "${C.tag.murmur_console}:443"
      , "${C.tag.murmur_console}:8443"
      ]

let murmurConsoleDeny =
      [ "${C.tag.murmur_console}:80", "${C.tag.murmur_console}:443" ]

let penguincamSeatDeny =
      [ "${C.tag.penguincam_dev}:80"
      , "${C.tag.penguincam_dev}:443"
      , "${C.tag.penguincam_dev}:8443"
      , "${C.tag.penguincam_prod}:80"
      , "${C.tag.penguincam_prod}:443"
      , "${C.tag.penguincam_prod}:8443"
      ]

let gfDeveloperSeatDeny =
      [ "${C.tag.gf_developer}:22"
      , "${C.tag.gf_developer}:80"
      , "${C.tag.gf_developer}:8443"
      ]

let gfDeveloperDeny =
      [ "${C.tag.gf_developer}:443"
      , "${C.tag.gf_developer}:80"
      , "${C.tag.gf_developer}:22"
      ]

let stageEdgeSeatDeny =
      [ "${C.tag.stage_edge}:22"
      , "${C.tag.stage_edge}:80"
      , "${C.tag.stage_edge}:8443"
      ]

let stageEdgeDeny =
      [ "${C.tag.stage_edge}:443"
      , "${C.tag.stage_edge}:80"
      , "${C.tag.stage_edge}:22"
      ]

let murmurReceiverAdminDeny =
      [ "${C.tag.murmur_receiver}:8443"
      , "${C.tag.murmur_receiver}:443"
      , "${C.tag.murmur_receiver}:80"
      ]

let murmurReceiverSeatDeny =
      [ "${C.tag.murmur_receiver}:22", "${C.tag.murmur_receiver}:8443" ]

let mailStandbyMxDeny =
      [ "${C.tag.mail_standby_mx}:22"
      , "${C.tag.mail_standby_mx}:465"
      , "${C.tag.mail_standby_mx}:587"
      , "${C.tag.mail_standby_mx}:993"
      ]

let livekitMediaTcpDeny =
      [ "tinyland-loki-push:22"
      , "tinyland-loki-push:7880"
      , "tinyland-loki-push:8080"
      , "tinyland-loki-push:50000"
      , "tinyland-loki-push:50032"
      ]

let livekitMediaUdpDeny =
      [ "tinyland-loki-push:7881"
      , "tinyland-loki-push:49999"
      , "tinyland-loki-push:50032"
      ]

let livekitMediaOtherTcpDeny = [ "tinyland-loki-push:7881" ]

let livekitMediaOtherUdpDeny =
      [ "tinyland-loki-push:50000", "tinyland-loki-push:50031" ]

let sshUsers = [ "root", "jess", "jsullivan2", "admin" ]

let receiverSshUsers = sshUsers # [ "penguin" ]

let cadeMemoryWriterSenderDeny =
      [ "${C.tag.cade_memory_writer}:80"
      , "${C.tag.cade_memory_writer}:22"
      , "${C.tag.cade_memory_writer}:8080"
      ]

let cadeMemoryWriterOtherDeny = [ "${C.tag.cade_memory_writer}:443" ]

let tests
    : List T.ACLTest
    = [ { src = C.tag.tinyland_lab_ci_ephemeral
        , proto = "tcp"
        , accept = [ "${C.tag.k8s_operator}:443", "${C.tag.dev}:22" ]
        , deny =
          [ "tinyland-honey:6443"
          , "tinyland-honey:443"
          , "tinyland-bumble:6443"
          , "tinyland-sting:6443"
          ]
        }
      , { src = C.tag.tinyland_lab_deploy
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = [ "${C.tag.k8s_operator}:443", "tinyland-honey:6443" ]
        }
      , { src = C.tag.printstack
        , proto = "tcp"
        , accept = [ "tinyland-mbp-13:443" ]
        , deny =
          [ "tinyland-mbp-13:7125"
          , "tinyland-mbp-13:22"
          , "tinyland-honey:6443"
          ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.printstack}:443" ]
        , deny = [ "${C.tag.printstack}:22" ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny =
          [ "${C.tag.softproxy}:80"
          , "${C.tag.softproxy}:22"
          , "${C.tag.softproxy}:8080"
          , "${C.tag.softproxy}:43140"
          ]
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = [ "${C.tag.softproxy}:80", "${C.tag.softproxy}:22" ]
        }
      , { src = C.tag.dev
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = [ "${C.tag.softproxy}:443", "${C.tag.softproxy}:80" ]
        }
      , { src = C.tag.dollhouse
        , proto = "tcp"
        , accept = [ "${C.tag.dollhouse}:22" ]
        , deny = [ "${C.tag.softproxy}:443", "${C.tag.softproxy}:80" ]
        }
      , { src = C.tag.k8s_operator
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = [ "${C.tag.softproxy}:443", "${C.tag.softproxy}:80" ]
        }
      , { src = C.tag.mcp_proxy
        , proto = "tcp"
        , accept = [ "${C.tag.mcp_proxy}:3100" ]
        , deny = [ "${C.tag.softproxy}:443", "${C.tag.softproxy}:80" ]
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny =
          [ "${C.tag.softproxy}:80"
          , "${C.tag.softproxy}:22"
          , "${C.tag.softproxy}:8080"
          , "${C.tag.softproxy}:43140"
          ]
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept =
          [ "tinyland-loki-observability:3100"
          , "${C.tag.softproxy}:443"
          , "${C.tag.softproxy_edge}:443"
          ]
        , deny =
          [ "${C.tag.softproxy}:80"
          , "${C.tag.softproxy}:22"
          , "${C.tag.softproxy}:8080"
          , "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_edge}:22"
          ]
        }
      , { src = "tinyland-petting-zoo-mini"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443", "${C.tag.softproxy_edge}:443" ]
        , deny =
          [ "${C.tag.softproxy}:80"
          , "${C.tag.softproxy}:22"
          , "${C.tag.softproxy}:8080"
          , "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_edge}:22"
          ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny =
          [ "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_edge}:22"
          , "${C.tag.softproxy_edge}:8080"
          , "${C.tag.softproxy_edge}:43140"
          ]
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny =
          [ "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_edge}:22"
          , "${C.tag.softproxy_edge}:8080"
          , "${C.tag.softproxy_edge}:43140"
          ]
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny =
          [ "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_edge}:22"
          , "${C.tag.softproxy_edge}:8080"
          , "${C.tag.softproxy_edge}:43140"
          ]
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:9" ]
        , deny =
          [ "${C.tag.softproxy_edge}:443"
          , "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_edge}:22"
          , "${C.tag.softproxy}:443"
          , "${C.tag.softproxy_upstream}:443"
          ]
        }
      , { src = C.tag.softproxy_upstream
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny =
          [ "${C.tag.softproxy}:80"
          , "${C.tag.softproxy}:22"
          , "${C.tag.softproxy}:43140"
          , "${C.tag.softproxy_edge}:443"
          , "${C.tag.softproxy_upstream}:443"
          , "${C.tag.dollhouse}:22"
          , "${C.tag.k8s_operator}:443"
          , "tinyland-honey:22"
          , "tinyland-honey:443"
          , "tinyland-honey:6443"
          , "tinyland-neo:22"
          , "tinyland-sting:22"
          , "ai:443"
          , "192.168.30.105:22"
          ]
        }
      , { src = C.tag.dev
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny =
          [ "${C.tag.softproxy_edge}:443"
          , "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_upstream}:443"
          , "${C.tag.softproxy_upstream}:80"
          ]
        }
      , { src = C.tag.dollhouse
        , proto = "tcp"
        , accept = [ "${C.tag.dollhouse}:22" ]
        , deny =
          [ "${C.tag.softproxy_edge}:443"
          , "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_upstream}:443"
          , "${C.tag.softproxy_upstream}:80"
          ]
        }
      , { src = C.tag.k8s_operator
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny =
          [ "${C.tag.softproxy_edge}:443"
          , "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_upstream}:443"
          , "${C.tag.softproxy_upstream}:80"
          ]
        }
      , { src = C.tag.mcp_proxy
        , proto = "tcp"
        , accept = [ "${C.tag.mcp_proxy}:3100" ]
        , deny =
          [ "${C.tag.softproxy_edge}:443"
          , "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_upstream}:443"
          , "${C.tag.softproxy_upstream}:80"
          ]
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept =
          [ "tinyland-loki-observability:3100", "${C.tag.softproxy_edge}:443" ]
        , deny =
          [ "${C.tag.softproxy_edge}:80"
          , "${C.tag.softproxy_upstream}:443"
          , "${C.tag.softproxy_upstream}:80"
          ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = cadeHermesDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = cadeHermesDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny = cadeHermesDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny = cadeHermesDeny
        }
      , { src = "tinyland-petting-zoo-mini"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny = cadeHermesDeny
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:9" ]
        , deny = cadeHermesDeny
        }
      , { src = C.tag.dev
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = cadeHermesDeny
        }
      , { src = C.tag.dollhouse
        , proto = "tcp"
        , accept = [ "${C.tag.dollhouse}:22" ]
        , deny = cadeHermesDeny
        }
      , { src = C.tag.k8s_operator
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = cadeHermesDeny
        }
      , { src = C.tag.mcp_proxy
        , proto = "tcp"
        , accept = [ "${C.tag.mcp_proxy}:3100" ]
        , deny = cadeHermesDeny
        }
      , { src = C.tag.softproxy_upstream
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = cadeHermesDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.annotate_edge}:443" ]
        , deny =
          [ "${C.tag.annotate_edge}:80"
          , "${C.tag.annotate_edge}:22"
          , "${C.tag.annotate}:443"
          , "${C.tag.annotate}:80"
          , "${C.tag.annotate_upstream}:443"
          ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = annotateDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = annotateDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny = annotateDeny
        }
      , { src = "tinyland-petting-zoo-mini"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny = annotateDeny
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:9" ]
        , deny = annotateDeny # [ "${C.tag.annotate_edge}:9" ]
        }
      , { src = C.tag.dev
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = annotateDeny
        }
      , { src = C.tag.dollhouse
        , proto = "tcp"
        , accept = [ "${C.tag.dollhouse}:22" ]
        , deny = annotateDeny
        }
      , { src = C.tag.k8s_operator
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = annotateDeny
        }
      , { src = C.tag.mcp_proxy
        , proto = "tcp"
        , accept = [ "${C.tag.mcp_proxy}:3100" ]
        , deny = annotateDeny
        }
      , { src = C.tag.softproxy_upstream
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = annotateDeny
        }
      , { src = C.tag.annotate_upstream
        , proto = "tcp"
        , accept = [ "${C.tag.annotate}:443" ]
        , deny =
          [ "${C.tag.annotate}:80"
          , "${C.tag.annotate}:22"
          , "${C.tag.annotate_edge}:443"
          , "${C.tag.annotate_upstream}:443"
          , "${C.tag.softproxy}:443"
          , "${C.tag.softproxy_edge}:443"
          , "${C.tag.dollhouse}:22"
          , "${C.tag.k8s_operator}:443"
          , "tinyland-honey:22"
          , "tinyland-honey:443"
          , "tinyland-honey:6443"
          , "tinyland-neo:22"
          , "tinyland-sting:22"
          , "ai:443"
          , "192.168.30.105:22"
          ]
        }
      , { src = C.tag.mx_relay
        , proto = "tcp"
        , accept =
          [ "tinyland-honey:25"
          , "tinyland-honey:465"
          , "tinyland-honey:587"
          , "tinyland-honey:993"
          , "tinyland-loki-push:443"
          ]
        , deny =
          [ "tinyland-honey:22"
          , "tinyland-honey:80"
          , "tinyland-honey:443"
          , "tinyland-honey:2379"
          , "tinyland-honey:6443"
          , "tinyland-honey:9100"
          , "tinyland-honey:9345"
          , "tinyland-honey:10250"
          , "tinyland-bumble:22"
          , "tinyland-bumble:25"
          , "tinyland-bumble:443"
          , "tinyland-bumble:465"
          , "tinyland-bumble:6443"
          , "tinyland-bumble:9345"
          , "tinyland-bumble:10250"
          , "tinyland-sting:22"
          , "tinyland-sting:25"
          , "tinyland-sting:443"
          , "tinyland-sting:465"
          , "tinyland-sting:6443"
          , "tinyland-sting:9345"
          , "tinyland-sting:10250"
          , "tinyland-neo:22"
          , "tinyland-petting-zoo-mini:22"
          , "tinyland-loki-push:3100"
          , "tinyland-loki-observability:3100"
          , "${C.tag.dollhouse}:22"
          , "${C.tag.dollhouse}:6443"
          , "${C.tag.k8s}:6443"
          , "${C.tag.k8s_operator}:443"
          , "tinyland-mcp-arxiv:443"
          , "tinyland-neo:443"
          , "ai:443"
          , "192.168.30.105:22"
          ]
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept =
          [ "tinyland-relay-1:22"
          , "tinyland-relay-1:25"
          , "tinyland-relay-1:9100"
          , "tinyland-relay-1:9154"
          ]
        , deny = [ "tinyland-loki-push:3100" ]
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "tinyland-relay-1:22" ]
        , deny = [ "tinyland-loki-observability:22" ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "tinyland-relay-1:22" ]
        , deny = [ "tinyland-loki-observability:22" ]
        }
      , { src = C.tag.k8s_egress_nodeexporter
        , proto = "tcp"
        , accept = [ "tinyland-relay-1:9100" ]
        , deny =
          [ "tinyland-relay-1:22"
          , "tinyland-relay-1:25"
          , "tinyland-relay-1:9154"
          ]
        }
      , { src = "tinyland-relay-1"
        , proto = "tcp"
        , accept = [ "tinyland-honey:25", "tinyland-honey:465" ]
        , deny =
          [ "tinyland-honey:22"
          , "tinyland-honey:6443"
          , "tinyland-honey:9345"
          , "tinyland-honey:10250"
          , "tinyland-bumble:22"
          , "tinyland-bumble:6443"
          , "tinyland-bumble:10250"
          , "tinyland-sting:22"
          , "tinyland-sting:6443"
          , "tinyland-sting:10250"
          ]
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "tinyland-relay-1:22" ]
        , deny = [ "tinyland-relay-1:25" ]
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "tinyland-loki-observability:3100", "tinyland-relay-1:22" ]
        , deny =
          [ "tinyland-relay-1:25"
          , "tinyland-relay-1:9100"
          , "tinyland-relay-1:9154"
          ]
        }
      , { src = "tinyland-bumble"
        , proto = "tcp"
        , accept = [ "tinyland-loki-observability:3100" ]
        , deny = [ "tinyland-relay-1:25", "tinyland-relay-1:22" ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept =
          [ "${C.tag.icebox_console}:443"
          , "${C.tag.icebox_dev}:22"
          , "${C.tag.icebox_dev}:8080"
          , "${C.tag.icebox_prod}:22"
          , "${C.tag.icebox_prod}:443"
          ]
        , deny = [ "${C.tag.icebox_console}:22", "${C.tag.icebox_prod}:80" ]
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept =
          [ "${C.tag.icebox_console}:443"
          , "${C.tag.icebox_dev}:80"
          , "${C.tag.icebox_prod}:443"
          ]
        , deny = [ "${C.tag.icebox_console}:22", "${C.tag.icebox_prod}:80" ]
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept =
          [ "${C.tag.icebox_console}:443"
          , "${C.tag.icebox_dev}:22"
          , "${C.tag.icebox_dev}:80"
          , "${C.tag.icebox_prod}:22"
          , "${C.tag.icebox_prod}:443"
          ]
        , deny = [ "${C.tag.icebox_console}:22", "${C.tag.icebox_prod}:80" ]
        }
      , { src = C.tag.icebox_dev
        , proto = "tcp"
        , accept = [ "${C.tag.icebox_console}:443" ]
        , deny =
          [ "${C.tag.icebox_console}:22"
          , "${C.tag.icebox_dev}:22"
          , "${C.tag.icebox_prod}:22"
          , "${C.tag.dollhouse}:22"
          , "tinyland-honey:443"
          , "tinyland-honey:6443"
          , "ai:443"
          , "192.168.30.105:22"
          ]
        }
      , { src = C.tag.icebox_prod
        , proto = "tcp"
        , accept = [ "${C.tag.icebox_console}:443" ]
        , deny =
          [ "${C.tag.icebox_console}:22"
          , "${C.tag.icebox_prod}:22"
          , "${C.tag.icebox_dev}:22"
          , "${C.tag.dollhouse}:22"
          , "tinyland-honey:443"
          , "tinyland-honey:6443"
          , "ai:443"
          , "192.168.30.105:22"
          ]
        }
      , { src = C.tag.icebox_prober
        , proto = "tcp"
        , accept = [ "${C.tag.icebox_dev}:22", "${C.tag.icebox_prod}:443" ]
        , deny =
          [ "${C.tag.icebox_dev}:80"
          , "${C.tag.icebox_console}:443"
          , "${C.tag.dollhouse}:22"
          , "tinyland-honey:443"
          , "tinyland-honey:6443"
          , "ai:443"
          , "192.168.30.105:22"
          ]
        }
      , { src = C.tag.icebox_member
        , proto = "tcp"
        , accept =
          [ "${C.tag.icebox_dev}:22"
          , "${C.tag.icebox_dev}:8080"
          , "${C.tag.icebox_prod}:22"
          , "${C.tag.icebox_prod}:443"
          , "${C.tag.icebox_console}:443"
          ]
        , deny =
          [ "${C.tag.icebox_prod}:80"
          , "${C.tag.icebox_console}:22"
          , "${C.tag.dollhouse}:22"
          , "tinyland-honey:443"
          , "tinyland-honey:6443"
          , "ai:443"
          , "192.168.30.105:22"
          ]
        }
      , { src = C.tag.dev
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny =
          [ "${C.tag.icebox_console}:443"
          , "${C.tag.icebox_dev}:22"
          , "${C.tag.icebox_prod}:22"
          ]
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "tinyland-loki-observability:3100" ]
        , deny =
          [ "${C.tag.icebox_console}:443"
          , "${C.tag.icebox_dev}:22"
          , "${C.tag.icebox_prod}:22"
          ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = [ "${C.tag.sip_relay}:22" ] # sipRelaySeatDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = [ "${C.tag.sip_relay}:22" ] # sipRelaySeatDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.sip_relay}:22" ]
        , deny = sipRelaySeatDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.sip_relay}:22" ]
        , deny = sipRelaySeatDeny
        }
      , { src = C.tag.k8s_egress_nodeexporter
        , proto = "tcp"
        , accept = [ "${C.tag.sip_relay}:9100" ]
        , deny =
          [ "${C.tag.sip_relay}:22"
          , "${C.tag.sip_relay}:80"
          , "${C.tag.sip_relay}:443"
          , "${C.tag.sip_relay}:5061"
          ]
        }
      , { src = "tinyland-petting-zoo-mini"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny = sipRelayDeny
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:9" ]
        , deny = sipRelayDeny
        }
      , { src = "tinyland-bumble"
        , proto = "tcp"
        , accept = [ "tinyland-loki-observability:3100" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.dev
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.dollhouse
        , proto = "tcp"
        , accept = [ "${C.tag.dollhouse}:22" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.k8s
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:22" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.k8s_operator
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.mcp_proxy
        , proto = "tcp"
        , accept = [ "${C.tag.mcp_proxy}:3100" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.mx_relay
        , proto = "tcp"
        , accept = [ "tinyland-honey:25" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.softproxy_upstream
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.tinyland_lab_ci_ephemeral
        , proto = "tcp"
        , accept = [ "${C.tag.k8s_operator}:443" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.tinyland_lab_deploy
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.printstack
        , proto = "tcp"
        , accept = [ "tinyland-mbp-13:443" ]
        , deny = sipRelayDeny
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = appEdgeDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = appEdgeDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.app_edge}:22" ]
        , deny = appEdgeSeatDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.app_edge}:22" ]
        , deny = appEdgeSeatDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.murmur_api}:8443", "${C.tag.murmur_api}:443" ]
        , deny = murmurApiSeatDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.app_edge}:22" ]
        , deny = murmurApiDeny
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = murmurApiDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = murmurApiDeny
        }
      , { src = C.tag.murmur_prober
        , proto = "tcp"
        , accept = [ "${C.tag.icebox_dev}:22", "${C.tag.icebox_prod}:443" ]
        , deny =
          [ "${C.tag.icebox_dev}:80"
          , "${C.tag.icebox_console}:443"
          , "${C.tag.dollhouse}:22"
          , "tinyland-honey:443"
          , "tinyland-honey:6443"
          , "ai:443"
          , "192.168.30.105:22"
          , "${C.tag.murmur_api}:8443"
          , "${C.tag.murmur_console}:80"
          ]
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.murmur_console}:80" ]
        , deny = murmurConsoleSeatDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.murmur_api}:8443" ]
        , deny = [ "${C.tag.murmur_console}:80" ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = murmurConsoleDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy}:443" ]
        , deny = murmurConsoleDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept =
          [ "${C.tag.penguincam_dev}:22", "${C.tag.penguincam_prod}:22" ]
        , deny = penguincamSeatDeny
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept =
          [ "${C.tag.penguincam_dev}:22", "${C.tag.penguincam_prod}:22" ]
        , deny = penguincamSeatDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept =
          [ "${C.tag.penguincam_dev}:22", "${C.tag.penguincam_prod}:22" ]
        , deny = penguincamSeatDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept =
          [ "${C.tag.penguincam_dev}:22", "${C.tag.penguincam_prod}:22" ]
        , deny = penguincamSeatDeny
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.gf_developer}:443" ]
        , deny = gfDeveloperSeatDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.gf_developer}:443" ]
        , deny = gfDeveloperSeatDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.gf_developer}:443" ]
        , deny = gfDeveloperSeatDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.gf_developer}:443" ]
        , deny = gfDeveloperSeatDeny
        }
      , { src = "tinyland-petting-zoo-mini"
        , proto = "tcp"
        , accept = [ "${C.tag.gf_developer}:443" ]
        , deny = gfDeveloperSeatDeny
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept = [ "${C.tag.gf_developer}:443" ]
        , deny = gfDeveloperSeatDeny
        }
      , { src = "tinyland-bumble"
        , proto = "tcp"
        , accept = [ "${C.tag.gf_developer}:443" ]
        , deny = gfDeveloperSeatDeny
        }
      , { src = C.tag.dollhouse
        , proto = "tcp"
        , accept = [ "${C.tag.dollhouse}:22" ]
        , deny = gfDeveloperDeny
        }
      , { src = C.tag.k8s
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = gfDeveloperDeny
        }
      , { src = C.tag.k8s_operator
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = gfDeveloperDeny
        }
      , { src = C.tag.dev
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = gfDeveloperDeny
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.stage_edge}:443" ]
        , deny = stageEdgeSeatDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.stage_edge}:443" ]
        , deny = stageEdgeSeatDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.stage_edge}:443" ]
        , deny = stageEdgeSeatDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.stage_edge}:443" ]
        , deny = stageEdgeSeatDeny
        }
      , { src = "tinyland-petting-zoo-mini"
        , proto = "tcp"
        , accept = [ "${C.tag.stage_edge}:443" ]
        , deny = stageEdgeSeatDeny
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:9" ]
        , deny = stageEdgeDeny
        }
      , { src = C.tag.k8s
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = stageEdgeDeny
        }
      , { src = C.tag.k8s_operator
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = stageEdgeDeny
        }
      , { src = C.tag.dev
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = stageEdgeDeny
        }
      , { src = C.tag.murmur_receiver
        , proto = "tcp"
        , accept = [ "${C.tag.murmur_api}:8443", "${C.tag.murmur_api}:443" ]
        , deny =
          [ "${C.tag.murmur_api}:22"
          , "${C.tag.murmur_console}:80"
          , "${C.tag.k8s_operator}:443"
          , "tinyland-honey:6443"
          , "tinyland-honey:22"
          , "tinyland-sting:22"
          , "${C.tag.dollhouse}:22"
          , "${C.tag.penguincam_prod}:22"
          , "${C.tag.murmur_receiver}:22"
          , "${C.tag.murmur_receiver}:8443"
          ]
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.murmur_receiver}:22" ]
        , deny = murmurReceiverAdminDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.murmur_receiver}:22" ]
        , deny = murmurReceiverAdminDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.app_edge}:22" ]
        , deny = murmurReceiverSeatDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.murmur_api}:8443" ]
        , deny = murmurReceiverSeatDeny
        }
      , { src = C.tag.k8s
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = sipRelayDeny
        }
      , { src = C.tag.dollhouse
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = sipRelayDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = sipRelaySeatDeny
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = sipRelayDeny
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:7881" ]
        , deny = livekitMediaTcpDeny
        }
      , { src = "tinyland-honey"
        , proto = "udp"
        , accept = [ "${C.tag.k8s}:50000", "${C.tag.k8s}:50031" ]
        , deny = livekitMediaUdpDeny
        }
      , { src = "tinyland-bumble"
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = livekitMediaOtherTcpDeny
        }
      , { src = "tinyland-bumble"
        , proto = "udp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = livekitMediaOtherUdpDeny
        }
      , { src = C.tag.dollhouse
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = livekitMediaOtherTcpDeny
        }
      , { src = C.tag.dollhouse
        , proto = "udp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = livekitMediaOtherUdpDeny
        }
      , { src = "tinyland-sting"
        , proto = "tcp"
        , accept = [ "${C.tag.cade_memory_writer}:443" ]
        , deny = cadeMemoryWriterSenderDeny
        }
      , { src = "tinyland-neo"
        , proto = "tcp"
        , accept = [ "${C.tag.cade_memory_writer}:443" ]
        , deny = cadeMemoryWriterSenderDeny
        }
      , { src = "tinyland-yoga"
        , proto = "tcp"
        , accept = [ "${C.tag.cade_memory_writer}:443" ]
        , deny = cadeMemoryWriterSenderDeny
        }
      , { src = "tinyland-honey"
        , proto = "tcp"
        , accept = [ "${C.tag.cade_memory_writer}:443" ]
        , deny = cadeMemoryWriterSenderDeny
        }
      , { src = C.user.jess_sulliwood
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = C.user.jsullivan2_gmail
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = C.tag.dev
        , proto = "tcp"
        , accept = [ "${C.tag.dev}:22" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = C.tag.dollhouse
        , proto = "tcp"
        , accept = [ "${C.tag.dollhouse}:22" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = C.tag.k8s
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = C.tag.k8s_operator
        , proto = "tcp"
        , accept = [ "${C.tag.k8s}:443" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = C.tag.ci_agent
        , proto = "tcp"
        , accept = [ "ai:443" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = C.tag.tinyland_lab_ci_ephemeral
        , proto = "tcp"
        , accept = [ "${C.tag.k8s_operator}:443" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = C.tag.mcp_proxy
        , proto = "tcp"
        , accept = [ "${C.tag.mcp_proxy}:3100" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = "tinyland-petting-zoo-mini"
        , proto = "tcp"
        , accept = [ "${C.tag.softproxy_edge}:443" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = "tinyland-bumble"
        , proto = "tcp"
        , accept = [ "tinyland-loki-observability:3100" ]
        , deny = cadeMemoryWriterOtherDeny
        }
      , { src = C.tag.gf_pool_cell_egress
        , proto = "tcp"
        , accept = [ "tinyland-petting-zoo-mini:8981" ]
        , deny =
          [ "tinyland-petting-zoo-mini:22"
          , "tinyland-petting-zoo-mini:443"
          , "tinyland-petting-zoo-mini:9100"
          , "${C.tag.gf_reapi_linux_worker}:8981"
          , "${C.tag.gf_reapi_rocm_worker}:8981"
          ]
        }
      , { src = C.tag.mx_relay
        , proto = "tcp"
        , accept = [ "${C.tag.mail_standby_mx}:25" ]
        , deny = mailStandbyMxDeny
        }
      , { src = C.tag.mx_relay
        , proto = "tcp"
        , accept = [ "tinyland-blahaj-dr-mail:10024" ]
        , deny =
          [ "tinyland-blahaj-dr-mail:22"
          , "tinyland-blahaj-dr-mail:25"
          , "tinyland-blahaj-dr-mail:10025"
          , "${C.tag.mi_portal_db}:10024"
          , "${C.tag.gftb_db}:10024"
          , "${C.tag.mail_standby_mx}:10024"
          , "tinyland-honey:10024"
          ]
        }
      , { src = C.tag.mx_relay
        , proto = "tcp"
        , accept = [ "${C.tag.mi_portal_db}:5432", "${C.tag.gftb_db}:5432" ]
        , deny =
          [ "${C.tag.mi_portal_db}:22"
          , "${C.tag.mi_portal_db}:9187"
          , "${C.tag.gftb_db}:22"
          , "${C.tag.gftb_db}:9187"
          , "tinyland-honey:5432"
          , "tinyland-bumble:5432"
          , "tinyland-sting:5432"
          ]
        }
      , { src = C.tag.gcp_cold
        , proto = "tcp"
        , accept = [ "tinyland-honey:25" ]
        , deny =
          [ "tinyland-honey:22"
          , "tinyland-honey:443"
          , "tinyland-honey:465"
          , "tinyland-honey:587"
          , "tinyland-honey:993"
          , "tinyland-honey:5432"
          , "tinyland-honey:6443"
          , "tinyland-honey:9345"
          , "tinyland-honey:10250"
          , "tinyland-bumble:25"
          , "tinyland-sting:25"
          ]
        }
      ]

let sshDenyTests
    : List T.SSHDenyTest
    = [ { src = C.tag.mx_relay
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          ]
        , deny = [ "root", "jess", "jsullivan2", "admin" ]
        }
      , { src = "tinyland-relay-1"
        , dst = [ "tinyland-honey", "tinyland-bumble", "tinyland-sting" ]
        , deny = [ "root" ]
        }
      , { src = C.tag.sip_relay
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          ]
        , deny = [ "root", "jess", "jsullivan2", "admin" ]
        }
      , { src = C.tag.app_edge
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          ]
        , deny = sshUsers
        }
      , { src = C.user.jess_sulliwood
        , dst = [ C.tag.app_edge ]
        , deny = sshUsers
        }
      , { src = C.user.jsullivan2_gmail
        , dst = [ C.tag.app_edge ]
        , deny = sshUsers
        }
      , { src = "tinyland-neo", dst = [ C.tag.app_edge ], deny = sshUsers }
      , { src = "tinyland-sting", dst = [ C.tag.app_edge ], deny = sshUsers }
      , { src = C.tag.murmur_api
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          ]
        , deny = sshUsers
        }
      , { src = C.user.jess_sulliwood
        , dst = [ C.tag.murmur_api ]
        , deny = sshUsers
        }
      , { src = C.user.jsullivan2_gmail
        , dst = [ C.tag.murmur_api ]
        , deny = sshUsers
        }
      , { src = "tinyland-neo", dst = [ C.tag.murmur_api ], deny = sshUsers }
      , { src = "tinyland-sting", dst = [ C.tag.murmur_api ], deny = sshUsers }
      , { src = C.tag.murmur_prober
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          ]
        , deny = sshUsers
        }
      , { src = C.tag.murmur_console
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          ]
        , deny = sshUsers
        }
      , { src = C.user.jess_sulliwood
        , dst = [ C.tag.murmur_prober, C.tag.murmur_console ]
        , deny = sshUsers
        }
      , { src = C.user.jsullivan2_gmail
        , dst = [ C.tag.murmur_prober, C.tag.murmur_console ]
        , deny = sshUsers
        }
      , { src = "tinyland-neo"
        , dst = [ C.tag.murmur_prober, C.tag.murmur_console ]
        , deny = sshUsers
        }
      , { src = "tinyland-sting"
        , dst = [ C.tag.murmur_prober, C.tag.murmur_console ]
        , deny = sshUsers
        }
      , { src = C.tag.penguincam_dev
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          , C.tag.penguincam_prod
          ]
        , deny = sshUsers
        }
      , { src = C.tag.penguincam_prod
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          , C.tag.penguincam_dev
          ]
        , deny = sshUsers
        }
      , { src = C.user.jess_sulliwood
        , dst = [ C.tag.penguincam_dev, C.tag.penguincam_prod ]
        , deny = sshUsers
        }
      , { src = C.user.jsullivan2_gmail
        , dst = [ C.tag.penguincam_dev, C.tag.penguincam_prod ]
        , deny = sshUsers
        }
      , { src = "tinyland-neo"
        , dst = [ C.tag.penguincam_dev, C.tag.penguincam_prod ]
        , deny = sshUsers
        }
      , { src = "tinyland-sting"
        , dst = [ C.tag.penguincam_dev, C.tag.penguincam_prod ]
        , deny = sshUsers
        }
      , { src = C.tag.gf_developer
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          ]
        , deny = sshUsers
        }
      , { src = C.user.jess_sulliwood
        , dst = [ C.tag.gf_developer ]
        , deny = sshUsers
        }
      , { src = C.user.jsullivan2_gmail
        , dst = [ C.tag.gf_developer ]
        , deny = sshUsers
        }
      , { src = "tinyland-neo", dst = [ C.tag.gf_developer ], deny = sshUsers }
      , { src = "tinyland-sting"
        , dst = [ C.tag.gf_developer ]
        , deny = sshUsers
        }
      , { src = "tinyland-petting-zoo-mini"
        , dst = [ C.tag.gf_developer ]
        , deny = sshUsers
        }
      , { src = C.tag.stage_edge
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          ]
        , deny = sshUsers
        }
      , { src = C.user.jess_sulliwood
        , dst = [ C.tag.stage_edge ]
        , deny = sshUsers
        }
      , { src = C.user.jsullivan2_gmail
        , dst = [ C.tag.stage_edge ]
        , deny = sshUsers
        }
      , { src = "tinyland-neo", dst = [ C.tag.stage_edge ], deny = sshUsers }
      , { src = "tinyland-sting", dst = [ C.tag.stage_edge ], deny = sshUsers }
      , { src = "tinyland-petting-zoo-mini"
        , dst = [ C.tag.stage_edge ]
        , deny = sshUsers
        }
      , { src = C.tag.murmur_receiver
        , dst =
          [ "tinyland-honey"
          , "tinyland-bumble"
          , "tinyland-sting"
          , "tinyland-petting-zoo-mini"
          , C.tag.dollhouse
          , C.tag.dev
          , C.tag.switch
          , C.tag.murmur_receiver
          ]
        , deny = receiverSshUsers
        }
      , { src = "tinyland-neo"
        , dst = [ C.tag.murmur_receiver ]
        , deny = receiverSshUsers
        }
      , { src = "tinyland-sting"
        , dst = [ C.tag.murmur_receiver ]
        , deny = receiverSshUsers
        }
      ]

let denyRows =
      \(rows : List T.SSHDenyTest) ->
        List/fold
          T.SSHDenyTest
          rows
          (List T.SSHTest)
          ( \(row : T.SSHDenyTest) ->
            \(acc : List T.SSHTest) ->
              [ T.SSHTest.Deny row ] # acc
          )
          ([] : List T.SSHTest)

let sshCheckTests
    : List T.SSHTest
    = [ T.SSHTest.Check
          { src = C.user.jess_sulliwood
          , dst = [ C.tag.murmur_receiver ]
          , check = [ "penguin", "jess" ]
          , deny = [ "root", "jsullivan2", "admin" ]
          }
      , T.SSHTest.Check
          { src = C.user.jsullivan2_gmail
          , dst = [ C.tag.murmur_receiver ]
          , check = [ "penguin", "jess" ]
          , deny = [ "root", "jsullivan2", "admin" ]
          }
      ]

let sshTests = denyRows sshDenyTests # sshCheckTests

in  { tests, sshTests }
