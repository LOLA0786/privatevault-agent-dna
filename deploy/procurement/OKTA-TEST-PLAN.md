# Okta test plan: sign-in, provisioning and deactivation

**Live status: not run.** No Okta tenant has been connected. The local column
names tests that pass against a stand-in identity provider with generated RSA
keys. A local pass shows what PrivateVault does with a request. It does not
show what Okta sends or how soon.

Do not describe Okta as supported until every live result below is filled in
with evidence and reviewed by someone who did not run the test.

## Set up

1. Use an Okta test organisation with no real staff, and a deployment from
   [Pack 3](PACK-3-IDENTITY.md) with its own keys.
2. Create five test users: a maker, two checkers, an auditor and an admin. Add
   a second account for the first checker.
3. Create the web app and the SCIM app as Pack 3 describes. Turn password sync
   off. Require MFA for the web app.
4. Record the commit, the Okta app settings with secrets removed, the clock
   offset of each host (`chronyc tracking`), and the number of replicas.

## Cases

| ID | Do this | It passes when | Local evidence | Live result |
|---|---|---|---|---|
| O1 | Sign in as the maker | The desk opens. The export has a `login` event with the maker's `sub`. | `tests/test_procurement_pilot.py::test_portal_to_decision_and_signed_audit` | Not run |
| O2 | Sign in as a user with no binding | Refused with 401 | `tests/test_procurement_pilot.py::test_group_conflict_and_unmapped_identity` | Not run |
| O3 | Confirm a high-value action 3 minutes after sign-in, then authenticate again and confirm | The first try is refused. The second is accepted, and Okta's log shows an MFA prompt. | `tests/test_procurement_pilot.py::test_state_role_csrf_and_reauthentication` | Not run |
| P1 | Assign the users to the SCIM app | Okta shows no error. `GET /scim/v2/Users` lists each user once. | `tests/test_procurement_pilot.py::test_okta_shaped_lifecycle` | Not run |
| P2 | Push the role groups | Members match Okta | `tests/test_procurement_pilot.py::test_group_push_and_directory` | Not run |
| P3 | Rename a pushed group | Okta shows no error and roles do not change | `tests/test_procurement_pilot.py::test_okta_group_rename_keeps_roles` | Not run |
| P4 | Stop the identity database, change a user in Okta, start the database | PrivateVault answers 503. Okta retries and the change arrives. | `tests/test_procurement_pilot.py::test_secure_gate_holds_on_identity_store_outage` (503 only) | Not run |
| D1 | Get an approval from a checker, then deactivate the checker in Okta | After the change arrives, the action is held and the checker's session ends | `tests/test_procurement_pilot.py::test_deactivation_blocks_already_pending_and_revokes_session` | Not run |
| D2 | Repeat D1 with two replicas, sending the decision to the other replica | As D1 | `tests/multi_instance/test_identity_replicas.py::test_deactivation_on_one_replica_holds_on_the_other` | Not run |
| D3 | Remove a checker from the group without deactivating them | As D1 | `tests/test_procurement_pilot.py::test_group_push_and_directory` | Not run |
| D4 | Reactivate the checker | They can sign in again. The old approval stays invalid. | `tests/test_procurement_pilot.py::test_deactivation_blocks_already_pending_and_revokes_session` | Not run |
| D5 | Deactivate a user 20 times, at different times of day | The slowest delivery is within the limit agreed with the buyer | None. Only a live test can measure this. | Not run |
| A1 | Approve one action from both accounts of the first checker | Refused: one person cannot fill two seats | `tests/test_procurement_pilot.py::test_one_person_cannot_fill_two_seats` | Not run |

## Measure deactivation

Deactivation is not instant. Record three times in UTC for each D case:

1. when the administrator confirmed the change (Okta system log);
2. when PrivateVault committed it (the `revoked` event in the export);
3. the first refused action after it.

From 1 to 2 the user still has access. PrivateVault cannot see that delay. If
it is too long, also end access at the web app. A permit that was already
minted stays valid until it expires or is revoked separately.

```bash
unzip -p privatevault-pilot.zip identity.jsonl |
  jq -r 'select(.event=="revoked" or .event=="human_check_refused")
         | [.seq, (.at|todate), .event, .uid // .agent, .reason // ""] | @tsv'
```

## Evidence to keep

For each case keep the Okta system log entry, the HTTP status and the time,
and one signed export covering the whole run. Check the export with
`python -m deploy.procurement.audit` as Pack 3 describes, and store the result
with the public keys. Remove tokens, cookies and secrets first.

| Field | Value |
|---|---|
| Date and commit | |
| Okta organisation and app IDs | |
| Run by | |
| Reviewed by, who did not run it | |
| Cases failed or skipped, with reasons | |
