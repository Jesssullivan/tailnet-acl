-- Shared constants for the tailnet ACL.
-- All tag names, group names, and user emails are defined here
-- so that typos are caught by the Dhall type checker.

-- Users
let user =
      { jsullivan2_gmail = "jsullivan2@gmail.com"
      , jess_sulliwood = "jess@sulliwood.org"
      }

let group =
      { dollhouse_users = "group:dollhouse-users"
      , dollhouse_admins = "group:dollhouse-admins"
      , developers = "group:developers"
      , gftb_qa = "group:gftb-qa"
      , icebox_dev = "group:icebox-dev"
      , icebox_prod = "group:icebox-prod"
      , icebox_dispatchers = "group:icebox-dispatchers"
      , icebox_keyholders = "group:icebox-keyholders"
      }

let autogroup =
      { admin = "autogroup:admin"
      , member = "autogroup:member"
      , internet = "autogroup:internet"
      , nonroot = "autogroup:nonroot"
      }

let tag =
      { dollhouse = "tag:dollhouse"
      , services = "tag:services"
      , k8s = "tag:k8s"
      , k8s_operator = "tag:k8s-operator"
      , mcp_proxy = "tag:mcp-proxy"
      , k8s_egress_nodeexporter = "tag:k8s-egress-nodeexporter"
      , tsidp = "tag:tsidp"
      , gftb_probe = "tag:gftb-probe"
      , dev = "tag:dev"
      , staging = "tag:staging"
      , qa = "tag:qa"
      , anon_gateway = "tag:anon-gateway"
      , exit_node = "tag:exit-node"
      , switch = "tag:switch"
      , subnet_router = "tag:subnet-router"
      , tinyland_lab_common = "tag:tinyland-lab-common"
      , tinyland_lab_sunshine = "tag:tinyland-lab-sunshine"
      , tinyland_lab_moonlight = "tag:tinyland-lab-moonlight"
      , tinyland_lab_crush = "tag:tinyland-lab-crush"
      , tinyland_lab_runner = "tag:tinyland-lab-runner"
      , tinyland_lab_deploy = "tag:tinyland-lab-deploy"
      , tinyland_lab_ci_ephemeral = "tag:tinyland-lab-ci-ephemeral"
      , tinyland_lab_nix_target = "tag:tinyland-lab-nix-target"
      , ci_agent = "tag:ci-agent"
      , kvm_proxy = "tag:kvm-proxy"
      , tag_authority = "tag:tag-authority"
      , gftb_idp = "tag:gftb-idp"
      , tofu_state = "tag:tofu-state"
      , infra_idp = "tag:infra-idp"
      , interim_build = "tag:interim-build"
      , honey_relay = "tag:honey-relay"
      , mx_relay = "tag:mx-relay"
      , sip_relay = "tag:sip-relay"
      , gcp_cold = "tag:gcp-cold"
      , mi_portal_db = "tag:mi-portal-db"
      , app_edge = "tag:app-edge"
      , murmur_api = "tag:murmur-api"
      , murmur_prober = "tag:murmur-prober"
      , murmur_console = "tag:murmur-console"
      , murmur_receiver = "tag:murmur-receiver"
      , penguincam_dev = "tag:penguincam-dev"
      , penguincam_prod = "tag:penguincam-prod"
      , gf_reapi_cell_egress = "tag:gf-reapi-cell-egress"
      , gf_reapi_linux_worker = "tag:gf-reapi-linux-worker"
      , gf_reapi_rocm_worker = "tag:gf-reapi-rocm-worker"
      , gf_pool_cell_egress = "tag:gf-pool-cell-egress"
      , gf_developer = "tag:gf-developer"
      , stage_edge = "tag:stage-edge"
      , printstack = "tag:printstack"
      , softproxy = "tag:softproxy"
      , softproxy_edge = "tag:softproxy-edge"
      , softproxy_upstream = "tag:softproxy-upstream"
      , cade_hermes_front = "tag:cade-hermes-front"
      , cade_hermes_upstream = "tag:cade-hermes-upstream"
      , cade_memory_writer = "tag:cade-memory-writer"
      , annotate = "tag:annotate"
      , annotate_edge = "tag:annotate-edge"
      , annotate_upstream = "tag:annotate-upstream"
      , icebox_dev = "tag:icebox-dev"
      , icebox_prod = "tag:icebox-prod"
      , icebox_prober = "tag:icebox-prober"
      , icebox_console = "tag:icebox-console"
      , icebox_member = "tag:icebox-member"
      }

let service =
      { o11y_loki = "svc:o11y-loki"
      , o11y_tempo = "svc:o11y-tempo"
      , o11y_mimir = "svc:o11y-mimir"
      , o11y_pyroscope = "svc:o11y-pyroscope"
      , o11y_otlp = "svc:o11y-otlp"
      , o11y_grafana = "svc:o11y-grafana"
      }

let host =
      { ai = "100.108.97.127"
      , honey = "100.113.89.12"
      , bumble = "100.88.101.107"
      , sting = "100.85.46.118"
      , loki_observability = "100.64.15.87"
      , loki_push = "100.85.50.69"
      , grafana_observability = "100.74.127.80"
      , relay_1 = "100.102.229.122"
      , petting_zoo_mini = "100.111.5.80"
      , neo = "100.67.93.34"
      , yoga = "100.104.152.110"
      , mcp_arxiv = "100.75.221.65"
      , mcp_duckduckgo = "100.69.247.122"
      , mcp_fetch = "100.66.235.11"
      , mcp_paper_search = "100.77.215.50"
      , mcp_wikipedia = "100.78.235.88"
      , mbp_13 = "100.122.197.52"
      }

in  { user, group, autogroup, tag, service, host }
