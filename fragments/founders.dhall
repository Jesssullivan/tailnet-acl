-- Founders role (TIN-8604). tag:founder marks a founder's own device.
-- autogroup:admin alone owns it, so no person and no tagged device can
-- mint it. This file is public, so no founder address enters it. That is
-- the IB-10 shape in fragments/core.dhall.
--
-- The default is no access. The tag has no grant, ACL row, SSH rule, node
-- attribute or auto approval, so a device carrying it reaches nothing.
-- A later founder resource gets its own admin-owned tag named
-- tag:founder-<name> and one grant here with its exact ports.
--
-- policy.dhall appends every list here after the operator rows, so the
-- whole-list pins in tests/test_policy_contract.py keep their order.
-- tests/test_founders_contract.py pins every list here, and pins the
-- compiled policy minus these rows by digest.
let T = ../types/ACL.dhall

let C = ../constants.dhall

let G = ../types/Grant.dhall

let tagOwners
    : List T.TagOwner
    = [ { mapKey = C.tag.founder, mapValue = [ C.autogroup.admin ] } ]

let grants = [] : List G.Grant

let ssh = [] : List T.SSHRule

let tests = [] : List T.ACLTest

in  { tagOwners, grants, ssh, tests }
