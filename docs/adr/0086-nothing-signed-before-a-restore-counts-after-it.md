# 0086: Nothing signed before a restore counts after it

Status:     accepted
Date:       2027-01-01
Pinned by:  tests/test_restore_point.py::test_an_approval_from_before_a_restore_is_not_used;
            tests/test_restore_point.py::test_a_person_who_approves_again_is_heard;
            tests/test_restore_point.py::test_the_restore_tool_needs_no_setting;
            tests/test_restore_point.py::test_a_paid_bill_is_not_paid_again_with_the_same_approval;
            tests/test_restore_point.py::test_a_decision_from_before_gets_no_permit;
            tests/test_restore_point.py::test_what_stores_took_back_does_not_come_back;
            tests/test_restore_point.py::test_a_vote_from_before_a_restore_counts_zero;
            tests/test_restore_point.py::test_a_setting_that_cannot_be_read_lets_nothing_count;
            tests/test_backup.py::test_postgres_backup_restores_and_proves_itself;
            tests/receiver/test_receiver_bills.py::test_a_ledger_from_a_backup_lets_no_older_permit_in

## What forces the decision
A database from a backup has forgotten what happened since, and what is left looks current. Tried
on 0.7.0 with `examples/mcp_refund`: an approval, a copy of the server's files, then one of three
things, then the copy put back. The provider's ledger stayed outside.

| Since the copy | After the restore, the same request | Should be |
|---|---|---|
| nothing | paid once | paid once |
| the approval was taken back | **paid** | not paid |
| the refund was paid | **paid again**, unless the provider knows the refund ID | not paid again |

The three cases are from a paired recovery test that Junseong Park published for the OWASP Top 10
for Personal AI Agents (issue 22). The server cannot tell them apart.

`PV_MINT_NOT_BEFORE` closed this for decisions, not for the approval behind them, and only when
somebody set it. A vote could be counted twice. What stores had taken back with a zero (ADR 0085)
was its word again.

## Rules
1. **Signed up to the restore means not signed.** That holds for decisions, approvals, votes and
   statements. They have to be made again. The second of the restore is before it.
2. **The restore tool writes the moment into the database** that it restores, after it has proved
   that it equals the backup. Nobody has to remember a setting.
3. **For a database that was restored in another way**, such as a snapshot of the disk,
   `PV_MINT_NOT_BEFORE` says it. The later of the two counts. If the setting is there and cannot
   be read, nothing counts.
4. **A receiver whose ledger was restored lets no older permit in**
   (`PV_RECEIVER_LEDGER_RESTORED_AT`). Before, it only said that it did not know.

## What this does not do
- It asks nobody outside whether an old approval still stands. An honest one has to be given
  again.
- A snapshot that is put back without the setting is not noticed.
- Revocations, stops and guards' findings that were made since the backup are gone. Somebody has
  to make them again ([BACKUP.md](../operations/BACKUP.md)).
- A bill that was paid since the backup looks unpaid, and a person can approve it again. Its
  receiver refuses it, when its own ledger is not restored with the server's (ADR 0082).
- The time is the signer's. One whose clock runs ahead can sign "after" a restore that has not
  happened yet.
