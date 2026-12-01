# Security Finding: Sensitive Approval Resume Can Re-enter the Gate

## Severity
High — workflow correctness and approval lifecycle.

## Evidence
Reviewed on `feat/agents-hub-hardening-2026-11-27`:
- `maestro_engine.py`: the sensitive-action branch creates a pending approval and returns with the task in `BLOCKED`.
- `main.py`: after an approval is resolved, the API calls `MaestroOrchestrator.resume_blocked_task(...)`.
- `maestro_engine.py`: `resume_blocked_task` changes the task back to `RECEIVE` and starts the entire pipeline again.
- The rerun invokes `SecurityAgent.review(task)` again, which evaluates the original prompt and can create another pending approval. The approval decision is not passed into the pipeline as a one-time authorization for a specific action.

## Impact
A sensitive task can be approved, resume, hit the same security gate, and become blocked for another approval. This can repeat indefinitely. More importantly, the current workflow does not demonstrate that an approval authorizes exactly one immutable action payload.

## Implementation status on the independent-console branch\nThe branch now implements a one-time approval grant for the current task-level execution path:\n- Approval payloads receive a canonical SHA-256 fingerprint.\n- The approval row stores the fingerprint and a nullable consumption timestamp, with a backward-compatible SQLite migration.\n- Resume checks the approval ID, task ID, approved status, blocked task state, and unconsumed state.\n- The security gate atomically consumes a grant only when task ID, action type, and payload fingerprint match. Replays and mismatches are rejected and audited.\n- SQLite connections now close on context exit; readiness probes use a closing context.\n- Regression tests cover matching approval, replay, changed payload, wrong task, wrong action, concurrent consumption, and schema migration.\n\n**Residual limitation:** the current executor still receives a natural-language task prompt and may perform multiple underlying operations. This grant authorizes one exact task-level dispatch, not each individual shell/API side effect. Do not treat this as sufficient authorization for arbitrary multi-step destructive workflows until the executor exposes a structured action plan and gates each sensitive side effect separately.\n\n## Required remediation
1. Persist an approval grant bound to `task_id`, `action_type`, a canonical payload hash, reviewer, decision, and timestamp.
2. On resume, load the exact approval record and pass a narrowly scoped, one-time grant into the workflow state.
3. The security gate must compare the current action and payload hash with the grant; mismatch or missing grant must remain blocked.
4. Consume the grant atomically before the protected side effect so it cannot be replayed or used by a second task.
5. Preserve the audit trail for request, approval/rejection, grant consumption, and any mismatch.
6. Do not treat a generic `APPROVED` decision as authorization for all actions in the task.

## Regression tests required
- A sensitive task is blocked on first pass.
- Approving the matching pending approval allows exactly the matching action to pass once.
- The same approval cannot be replayed.
- Changing the action type or payload after approval remains blocked.
- An approval for task A cannot authorize task B.
- A rejected approval never resumes execution.
- Two concurrent resume requests cannot consume the same approval twice.
- The audit log records the approval decision and one-time grant consumption.

## Scope and safety
This is a review artifact only. No runtime code, database, running service, production environment, or `main` branch was changed by this finding.
