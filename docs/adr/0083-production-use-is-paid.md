# 0083: Production use is paid, and the code stays visible

Status:     accepted
Date:       2026-12-29
Pinned by:  tests/test_licence.py::test_every_place_names_the_same_licence;
            tests/test_licence.py::test_the_terms_are_word_for_word;
            tests/test_licence.py::test_what_is_open_stands_alone;
            tests/test_licence.py::test_what_was_published_before_stays_as_it_was

## What forces the decision
ADR 0013 made the runtime the product and the format of the records public. The licence never
followed: up to 0.7.0 the whole repository is under Apache-2.0, so anybody may run the runtime
in production, and sell it, without us. ADR 0013 calls that a debt.

Each version and each commit that is published under Apache-2.0 stays so for good. The debt
grows with every merge.

## The decision
1. From version 0.8.0, and from the commit that adds this record, the code is under the
   **Business Source License 1.1**, word for word. Everybody can read, change, test and pass
   it on. Production use needs a commercial licence from Pentaprime Solutions, Inc. There is
   no additional use grant.
2. Each version comes under Apache-2.0 four years after it is published. Four years is the
   longest that this licence allows.
3. The formats, the test vectors, the verifiers and the page that checks a report stay under
   Apache-2.0, and the two npm packages under MIT. An auditor needs nothing from us (ADR 0013).
4. What was published before keeps its licence.
5. The software does not check for a licence, and has no key for one.
6. Code from outside is merged only when its author has signed that it may be sold too.

## What this costs
- It is not open source, and we may not call it so. Some companies let their people install
  open-source packages only.
- Anybody can go on from 0.7.0 under Apache-2.0, without our later work.
- "Production use" is not defined in the licence. [LICENSING.md](../../LICENSING.md) says how
  we read it.
- Contributions get rarer.

## Rejected
- **A private repository.** A buyer's security team reads what stands in front of its
  payments. Claude Code installs our plugin from the public repository.
- **The Functional Source License.** It allows production use by everybody but competitors.
- **AGPL and a commercial licence beside it.** Its duties begin with offering a changed
  version over a network. A company that runs ours for itself would owe nothing.
- **Closing the verifier.** It would reverse ADR 0013: evidence that only its seller can check
  is worth less.
