# CLAUDE.md — Standing rules for this repository

These rules apply to every turn and must survive context compaction.

## Audit log and timer
- Log every prompt the user sends to `prompts.md`, word for word and in chronological order, including approvals and bug reports. Never log your own responses as prompts. Never backfill or fabricate entries.
- The session start timestamp is recorded once in `prompts.md` and `.session_start`: **2026-12-13T18:23:05Z**. Never overwrite or reset it.
- End every response with **Elapsed Time**, computed from that recorded start timestamp using the system clock (`date`). Never estimate.

## Source of truth and scope
- `docs/REQUIREMENTS.md` v1.6.2 is the source of truth. Do not edit it.
- Never change P0 scope. Never weaken or skip tests. Never invent results. Never guess parser behaviour.
- When something is not specified, choose the more conservative outcome (INCONCLUSIVE over PASS), record the decision in `docs/ARCHITECTURE.md` and add a test.
- The user does not edit code manually. The agent supplies all code and fixes.

## Git
- Commit only when a step says to, using the exact commit message that step gives. Always include the updated `prompts.md`.
- Steps 2–4 (before the application test suite exists): perform and show the validation the step requires (parser-spike evidence and/or architecture review) before committing.
- From Step 5 onward, every implementation commit requires the full test suite to pass first.
- Step 13 requires a fresh full-suite run before committing demo evidence.
- Never push until Step 15's explicit gate. The remote is `origin` → https://github.com/shafitechx/enterprise_security_guardrail_auditor.git
- Never amend, rebase or squash commits.
- Never commit `.env`, `*.db`, uploads or real secrets. Fixture secrets use AWS documented example values or obviously fake strings only.
- Use the configured Git author identity. Do not add a `Co-Authored-By` trailer.

## Security invariants (from REQUIREMENTS §7.2, §15)
- Uploaded Terraform is never executed.
- Source text and `raw_block` stay in memory only. They are never logged, persisted, returned or placed in snapshots or exceptions.
- The dashboard talks to the backend only through the FastAPI HTTP API.
