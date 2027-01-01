-- Tailscale ACL Policy for tailnet taila4c78d.ts.net (sulliwood.org)
--
-- This file merges all fragments and adds top-level config (autoApprovers, nodeAttrs).
-- Grants are typed Dhall (types/Grant.dhall, fragments/grants.dhall) and rendered here.
--
-- To build: just build
-- To verify: just validate
--
-- Funnel for tag:gftb-idp (operator rulings 2026-10-03): Cloudflare Access
-- must reach tsidp's public /token and /.well-known/jwks.json. tsidp itself
-- refuses /authorize, its admin UI, /clients and DCR over Funnel. The tag is
-- new, so no existing device gains Funnel; tag:tsidp (held by several
-- existing devices) does not get it. No other tag gets funnel beyond
-- tag:dollhouse (tests/test_policy_contract.py).
--
-- 192.168 route approval (Linear TIN-5125, Jess 3b0a2687 row 3). Each key
-- is one /24 that a subnet router advertises and Tailscale had approved on
-- 2026-12-09: crs310 holds 10, 30, 40, 50 and 70, and honey holds 30, 40
-- and 70. Only tag:subnet-router approves them. honey and crs310 carry that
-- tag. sting and bumble do not, so neither can get a 192.168 route
-- auto-approved. On 2026-12-07 sting's 192.168.70.12/32 was auto-approved
-- through the old 192.168.0.0/16 key, and etcd lost its leader (ef553466).
-- A key also approves any smaller prefix inside it, per the Tailscale
-- policy file reference. A router could still get a /32 inside these /24s
-- approved. The policy language has no exact-match form, so
-- scripts/route_audit.py reads every approved route each hour and on each
-- push, and fails on a host route or any voter-LAN prefix but the /24.
-- tests/test_route_auto_approvers.py pins this list.
--
-- 10.x route approval (TIN-5125, Jess 246534f3 row 7). The old 10.0.0.0/8
-- key let tag:dollhouse and tag:k8s approve any 10.x prefix, pod and service
-- ranges included. No device approved by it held a route on
-- 2026-12-09T19:53Z. The only approved 10.x routes are honey-cluster's
-- 10.244.0.0/16 and 10.245.0.0/16, through their own keys.
let T = ./types/ACL.dhall

let C = ./constants.dhall

let core = ./fragments/core.dhall

let dollhouse = ./fragments/dollhouse.dhall

let kubernetes = ./fragments/kubernetes.dhall

let devEnvs = ./fragments/dev-envs.dhall

let lab = ./fragments/lab.dhall

let network = ./fragments/network.dhall

let aperture = ./fragments/aperture.dhall

let ssh = ./fragments/ssh.dhall

let grants = ./fragments/grants.dhall

let cadeMemory = ./fragments/cade-memory.dhall

let founders = ./fragments/founders.dhall

let tests = ./fragments/tests.dhall

let G = ./types/Grant.dhall

let allACLs =
        core.acls
      # devEnvs.aclsEarly
      # dollhouse.acls
      # kubernetes.aclsEarly
      # network.aclsEarly
      # kubernetes.aclsLate
      # devEnvs.aclsLate
      # lab.acls
      # network.aclsLate
      # aperture.acls

let allNodeAttrs
    : List T.NodeAttr
    = [ { target = [ C.tag.dollhouse ], attr = [ "funnel" ] }
      , { target = [ C.tag.gftb_idp ], attr = [ "funnel" ] }
      , { target = [ C.tag.anon_gateway ], attr = [ "mullvad" ] }
      ]

let lanRoute =
      \(prefix : Text) ->
        { mapKey = prefix, mapValue = [ C.tag.subnet_router ] }

let autoApprovers
    : T.AutoApprovers
    = { routes =
        [ lanRoute "192.168.10.0/24"
        , lanRoute "192.168.30.0/24"
        , lanRoute "192.168.40.0/24"
        , lanRoute "192.168.50.0/24"
        , lanRoute "192.168.70.0/24"
        , { mapKey = "10.244.0.0/16", mapValue = [ C.tag.k8s_operator ] }
        , { mapKey = "10.245.0.0/16", mapValue = [ C.tag.k8s_operator ] }
        ]
      , exitNode = [ C.tag.exit_node ]
      , services =
        [ { mapKey = C.service.o11y_loki, mapValue = [ C.tag.mcp_proxy ] }
        , { mapKey = C.service.o11y_tempo, mapValue = [ C.tag.mcp_proxy ] }
        , { mapKey = C.service.o11y_mimir, mapValue = [ C.tag.mcp_proxy ] }
        , { mapKey = C.service.o11y_pyroscope, mapValue = [ C.tag.mcp_proxy ] }
        , { mapKey = C.service.o11y_otlp, mapValue = [ C.tag.mcp_proxy ] }
        , { mapKey = C.service.o11y_grafana, mapValue = [ C.tag.mcp_proxy ] }
        , { mapKey = C.service.tubebrain_preview, mapValue = [ C.tag.pg_apps ] }
        , { mapKey = C.service.developer_identity_keycloak_ha
          , mapValue = [ C.tag.pg_apps ]
          }
        , { mapKey = C.service.gftb_member_db_ha, mapValue = [ C.tag.pg_apps ] }
        , { mapKey = C.service.gftb_keycloak_db_ha
          , mapValue = [ C.tag.pg_apps ]
          }
        , { mapKey = C.service.mi_portal_db_ha, mapValue = [ C.tag.pg_apps ] }
        ]
      }

in  { groups = core.groups
    , tagOwners = core.tagOwners # founders.tagOwners
    , acls = allACLs
    , grants = G.render (grants.grants # cadeMemory.grants # founders.grants)
    , ssh = ssh.ssh # founders.ssh
    , nodeAttrs = allNodeAttrs
    , autoApprovers
    , hosts = aperture.hosts # kubernetes.hosts
    , tests = tests.tests # founders.tests
    , sshTests = tests.sshTests
    }
