# Release roadmap template

Before beginning implementation of a new SignalLayer OS release, create
`docs/milestones/<version>-plan.md` in the relevant repository, link it from
the product roadmap, and record the product owner's review. The roadmap is the
working plan for implementation, tests and stop/go decisions. Planning and
documentation can proceed before review; release implementation cannot.
A reviewed roadmap does not authorize publication or deployment.

## Copy into a new milestone

- **Version / goal:** Write one sentence describing what the release delivers.
- **Status / owners:** Draft, approved, in progress, paused, ready for release
  review, or released. Name the implementation owner and reviewer. Record the
  review decision, date and linked commit or issue.
- **Baseline / constraints:** Link the last verified release, exact source or
  artifact identities where known, contracts, test environment and assumptions.
- **Scope:** List must-haves, explicit non-goals and where deferred work goes.
- **Dependencies / blockers:** Name each blocking decision, its owner, and the
  smallest concrete step that can resolve it.

## Gates and evidence

| Gate, in order | Observable pass criteria | Evidence and exact revision/artifact | Owner | Status |
| --- | --- | --- | --- | --- |
| 1. Scope and plan review | Intended outcome, non-goals and safety/compatibility boundaries agreed | Link the reviewed roadmap and contracts |  | Draft |
| 2. Focused validation | First unresolved criterion reproduced or demonstrated independently | Link logs/test results; distinguish source, prototype and installed results |  | Not started |
| 3. Integrated candidate | Release-specific functional, failure, recovery and regression checks pass, as applicable | Link exact candidate, test environment and retained evidence |  | Not started |
| 4. Release decision | Evidence reconciled, limitations documented and publication separately authorized | Link checksums, provenance, release notes and decision |  | Not started |

Replace example rows with the release's actual checks. A check passes only with
evidence for the exact artifact or environment named by the check. Record
failed and skipped checks separately so neither can be mistaken for a pass.

## Stop, reflect and change course

- Stop at each gate. Review the result, unmet conditions and next test before
  advancing.
- If a result stalls, record the last verified result, the exact blocker,
  and the one question the next action will answer. No repeated builds or
  retries without new evidence, a bounded diagnostic or an approved correction.
- Update this file before changing scope, security boundaries or acceptance
  criteria. Record who approved the change, why, and what was deferred. Keep
  nonblocking work out of the release unless the roadmap is explicitly revised.
- At closure, record the release link or the no-go decision, exact artifacts,
  known limitations, and named carryovers.
