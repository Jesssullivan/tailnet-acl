-- Kubernetes fragment: K8s cluster, operator, and tsidp access.
-- Split into two groups to match live ACL ordering.
let T = ../types/ACL.dhall

let C = ../constants.dhall

let aclsEarly
    : List T.ACLRule
    = [ { action = "accept", src = [ C.tag.k8s ], dst = [ "${C.tag.k8s}:*" ] }
      , { action = "accept"
        , src = [ C.tag.k8s_operator ]
        , dst =
          [ "${C.tag.k8s}:*"
          , "${C.tag.dollhouse}:*"
          , "${C.tag.services}:*"
          , "${C.tag.dev}:*"
          , "${C.tag.staging}:*"
          , "${C.tag.qa}:*"
          ]
        }
      ]

let aclsLate
    : List T.ACLRule
    = [ { action = "accept"
        , src = [ C.group.dollhouse_admins, C.tag.dollhouse ]
        , dst =
          [ "${C.tag.k8s}:6443"
          , "${C.tag.k8s}:9345"
          , "${C.tag.k8s}:30443"
          , "${C.tag.k8s}:10250"
          , "${C.tag.k8s}:2379-2380"
          ]
        }
      , { action = "accept"
        , src = [ C.tag.dollhouse ]
        , dst = [ "${C.tag.k8s}:443" ]
        }
      , { action = "accept"
        , src = [ C.group.dollhouse_admins, C.tag.k8s ]
        , dst = [ "${C.tag.tsidp}:*" ]
        }
      , { action = "accept"
        , src = [ C.group.dollhouse_admins, C.group.dollhouse_users ]
        , dst = [ "${C.tag.k8s_operator}:*" ]
        }
      , { action = "accept"
        , src = [ C.group.dollhouse_admins, C.group.dollhouse_users ]
        , dst = [ "${C.tag.k8s}:*" ]
        }
      , { action = "accept"
        , src =
          [ C.tag.tinyland_lab_common
          , C.tag.dollhouse
          , C.group.dollhouse_admins
          ]
        , dst =
          [ "${C.tag.k8s}:4222"
          , "${C.tag.k8s}:8333"
          , "${C.tag.k8s}:8888"
          , "${C.tag.k8s}:9333"
          ]
        }
      , { action = "accept"
        , src = [ "tinyland-honey", "tinyland-bumble", "tinyland-sting" ]
        , dst = [ "tinyland-loki-observability:3100" ]
        }
      , { action = "accept"
        , src = [ "tinyland-honey" ]
        , dst = [ "tinyland-grafana-observability:3000" ]
        }
      ]

let hosts
    : List T.Host
    = [ { mapKey = "tinyland-honey", mapValue = C.host.honey }
      , { mapKey = "tinyland-bumble", mapValue = C.host.bumble }
      , { mapKey = "tinyland-sting", mapValue = C.host.sting }
      , { mapKey = "tinyland-relay-1", mapValue = C.host.relay_1 }
      , { mapKey = "tinyland-petting-zoo-mini"
        , mapValue = C.host.petting_zoo_mini
        }
      , { mapKey = "tinyland-neo", mapValue = C.host.neo }
      , { mapKey = "tinyland-yoga", mapValue = C.host.yoga }
      , { mapKey = "tinyland-loki-observability"
        , mapValue = C.host.loki_observability
        }
      , { mapKey = "tinyland-loki-push", mapValue = C.host.loki_push }
      , { mapKey = "tinyland-grafana-observability"
        , mapValue = C.host.grafana_observability
        }
      , { mapKey = "tinyland-mcp-arxiv", mapValue = C.host.mcp_arxiv }
      , { mapKey = "tinyland-mcp-duckduckgo", mapValue = C.host.mcp_duckduckgo }
      , { mapKey = "tinyland-mcp-fetch", mapValue = C.host.mcp_fetch }
      , { mapKey = "tinyland-mcp-paper-search"
        , mapValue = C.host.mcp_paper_search
        }
      , { mapKey = "tinyland-mcp-wikipedia", mapValue = C.host.mcp_wikipedia }
      , { mapKey = "tinyland-mbp-13", mapValue = C.host.mbp_13 }
      , { mapKey = "tinyland-blahaj-dr-mail", mapValue = C.host.blahaj_dr_mail }
      ]

in  { aclsEarly, aclsLate, hosts }
