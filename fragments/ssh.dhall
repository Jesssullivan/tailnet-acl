-- SSH fragment: ALL SSH rules.
-- CRITICAL: These rules control SSH access. Changes here can lock users out.
-- Review carefully before applying.
--
-- icebox (IB-7, Linear TIN-7812): group:icebox-dev gets Tailscale SSH to
-- tag:icebox-dev with accept; group:icebox-prod gets it to tag:icebox-prod
-- with check, so each prod session re-authenticates on Tailscale's default
-- check period. Both admit non-root users only.
--
-- IB-10: tag:icebox-member gets accept to tag:icebox-dev and accept to
-- tag:icebox-prod, non-root users only. Tailscale rejects check for a
-- tagged source ("An SSH access rule from a tagged device cannot be in
-- check mode", tailscale.com/kb/1337/policy-syntax), so prod uses accept.
-- Its grant opens tcp:22 on tag:icebox-prod, and SSH needs no other port.
--
-- penguincam (Linear TIN-8188): Jess's two user identities get Tailscale SSH
-- to tag:penguincam-dev and tag:penguincam-prod as the user penguincam only,
-- with accept. Neo is a host alias, which an SSH source cannot name, so neo
-- reaches the nodes as one of those users' devices.
--
-- murmur-receiver (Linear TIN-8964; Jess, comment 7399cda0): admin SSH in
-- is allowed only while a box is on the bench. group:dollhouse-admins gets
-- Tailscale SSH to tag:murmur-receiver in check mode, as the box's one
-- login user (TIN-8964 b14ee5a6, "One named user, always"). That user is
-- penguin on every receiver (TIN-7811 e01aabb0 row -ac, "One fixed name,
-- `penguin` (Recommended)"). jess is listed only for the bench Pi, whose
-- seed set jess before -ac. Remove jess when the Murmur seat reports the
-- bench Pi re-flashed (TIN-8964, TIN-7811 e01aabb0 -ac). checkPeriod is
-- unset, so each
-- session re-authenticates on Tailscale's default period of 12 hours.
-- No tagged source and no other group has a rule to the tag. The bench
-- limit is procedure: this policy cannot tell where a box is.
let T = ../types/ACL.dhall

let C = ../constants.dhall

let ssh
    : List T.SSHRule
    = [ { action = "accept"
        , src = [ C.group.dollhouse_admins, C.autogroup.admin ]
        , dst = [ C.tag.dollhouse, C.tag.dev ]
        , users = [ "jess", "jsullivan2", "root", C.autogroup.nonroot ]
        }
      , { action = "accept"
        , src = [ C.group.dollhouse_users ]
        , dst = [ C.tag.dollhouse, C.tag.dev ]
        , users = [ "jess", "jsullivan2", C.autogroup.nonroot ]
        }
      , { action = "accept"
        , src = [ C.tag.dev, C.tag.dollhouse ]
        , dst = [ C.tag.dev, C.tag.dollhouse ]
        , users = [ "jess", "jsullivan2", "root", C.autogroup.nonroot ]
        }
      , { action = "accept"
        , src = [ C.group.dollhouse_admins ]
        , dst =
          [ C.tag.tinyland_lab_common
          , C.tag.tinyland_lab_sunshine
          , C.tag.tinyland_lab_moonlight
          , C.tag.tinyland_lab_crush
          , C.tag.tinyland_lab_runner
          , C.tag.tinyland_lab_nix_target
          ]
        , users = [ "jess", "jsullivan2", "root", C.autogroup.nonroot ]
        }
      , { action = "accept"
        , src = [ C.tag.tinyland_lab_common, C.tag.tinyland_lab_runner ]
        , dst =
          [ C.tag.tinyland_lab_common
          , C.tag.tinyland_lab_sunshine
          , C.tag.tinyland_lab_moonlight
          ]
        , users = [ "jess", "jsullivan2", C.autogroup.nonroot ]
        }
      , { action = "accept"
        , src = [ C.tag.tinyland_lab_ci_ephemeral, C.tag.tinyland_lab_deploy ]
        , dst = [ C.tag.dev, C.tag.tinyland_lab_common ]
        , users = [ "jsullivan2", "jess", C.autogroup.nonroot ]
        }
      , { action = "accept"
        , src = [ C.group.dollhouse_admins, C.tag.dev, C.tag.dollhouse ]
        , dst = [ C.tag.switch ]
        , users = [ "admin" ]
        }
      , { action = "accept"
        , src = [ C.tag.switch ]
        , dst = [ C.tag.dollhouse, C.tag.dev ]
        , users = [ "admin", "root", "jess", "jsullivan2" ]
        }
      , { action = "accept"
        , src = [ C.group.icebox_dev ]
        , dst = [ C.tag.icebox_dev ]
        , users = [ C.autogroup.nonroot ]
        }
      , { action = "check"
        , src = [ C.group.icebox_prod ]
        , dst = [ C.tag.icebox_prod ]
        , users = [ C.autogroup.nonroot ]
        }
      , { action = "accept"
        , src = [ C.tag.icebox_member ]
        , dst = [ C.tag.icebox_dev ]
        , users = [ C.autogroup.nonroot ]
        }
      , { action = "accept"
        , src = [ C.tag.icebox_member ]
        , dst = [ C.tag.icebox_prod ]
        , users = [ C.autogroup.nonroot ]
        }
      , { action = "accept"
        , src = [ C.user.jess_sulliwood, C.user.jsullivan2_gmail ]
        , dst = [ C.tag.penguincam_dev, C.tag.penguincam_prod ]
        , users = [ "penguincam" ]
        }
      , { action = "check"
        , src = [ C.group.dollhouse_admins ]
        , dst = [ C.tag.murmur_receiver ]
        , users = [ "penguin", "jess" ]
        }
      ]

in  T.emptyFragment // { ssh }
