# Target Architecture — Independent Agents Hub

## Status
- Planning artifact on branch: `feat/agents-hub-independent-console-orchestration`.
- Based on `feat/agents-hub-hardening-2026-11-27`.
- This document does not change the running service, production environment, or `main`.

## Product decisions
1. The control panel is a fully independent application/repository boundary. It must not be served from the FastAPI backend's `static/` directory.
2. The existing FastAPI service remains the backend API during the migration. Keep its task store, audit trail, security gate, and approval endpoints unless a reviewed migration proves a replacement is safer.
3. OpenBot is not the target orchestration platform. Do not delete its source or stop any process as part of this change. Replace its registry entry only after the replacement is operational and mapped.
4. All external side effects (production deploys, destructive operations, secret changes, account permissions, and publication) require an explicit human approval recorded in the audit log.
5. Do not assume the WhatsApp assistant `@textinstinct` has a public API or MCP endpoint. Treat it separately from the verified Instinct engineering-gate MCP server.

## Runtime architecture

### Control plane — LangGraph
Use LangGraph as the outer stateful workflow runtime:
- Persist workflow checkpoints and task state.
- Model explicit stages: `RECEIVE → ANALYZE → PLAN → DISPATCH → EXECUTE → VERIFY → COMPLETE`.
- Support `BLOCKED`, `FAILED`, `CANCELLED`, retries, resume, and emergency stop.
- Pause at human-approval nodes; resume only against the matching approval record.
- Keep idempotency keys and durable task/audit IDs across retries.

LangGraph owns orchestration and state transitions; it does not replace the existing API or database in the first migration step.

### Worker layer — CrewAI
Use CrewAI crews/agents as bounded workers invoked by LangGraph nodes:
- Product/research: requirements, evidence gathering, task decomposition.
- Developer: implementation in an isolated workspace.
- Security: threat review, secret detection, permission/risk classification.
- Test: unit, integration, and regression tests.
- UX: browser-based visual and accessibility checks when a browser is configured; otherwise report NOT_RUN.
- Verifier: independently checks artifacts, test evidence, and acceptance criteria.

A worker must return structured output with status, evidence, artifact references, and errors. A role name or registry entry is not evidence that an agent is running.

### Engineering judgment gate — Instinct MCP
Use the verified `instinct_instructions` MCP prompt/tool as a development-time engineering judgment gate for coding and architecture decisions. It is not a substitute for automated security checks, tests, or human approval. Keep it scoped to engineering tasks rather than exposing it to every user-facing agent.

### Long-running assistant — Hermes
Hermes may provide an operator-facing assistant and invoke approved tools. It must use the same task API and approval policy as the dashboard; it must not bypass the security gate.

### Retrieval
Add LangChain components only if a concrete retrieval/RAG requirement exists (document loaders, embeddings, retrievers). LangGraph does not require LangChain.

## Independent dashboard and trust boundary
- Build the dashboard as a separate frontend application.
- Browser clients must never receive `HUB_AUTH_TOKEN` or other backend secrets.
- Put a server-side BFF/API gateway between the browser and FastAPI, or use an equivalent short-lived authenticated session design.
- Enforce an explicit origin allowlist, CSRF protection where cookie sessions are used, rate limits, and server-side authorization for every operation.
- Authenticate WebSocket sessions before subscribing or sending initial state.
- Dashboard views should distinguish `configured`, `reachable`, `healthy`, `busy`, `idle`, `failed`, and `not verified`; never infer liveness from `agents.json`.

## Migration sequence
1. Preserve the current backend and add contract tests for task lifecycle, approvals, audit events, WebSocket authentication, and emergency stop.
2. Introduce LangGraph behind the existing task-submission API, initially behind a feature flag and with a single workflow path.
3. Add CrewAI worker adapters one role at a time; keep the existing implementation available as a rollback path until parity tests pass.
4. Create the independent dashboard and secure BFF; do not embed dashboard assets in FastAPI.
5. Replace the OpenBot registry entry only after the new workers are observable and tested. Leave unrelated local tools untouched.
6. Add operational deployment, backup/restore, and monitoring only after staging validation.

## Acceptance gates
- No secrets in browser bundles, local storage, URLs, or WebSocket messages.
- Unauthenticated HTTP and WebSocket requests cannot read task, agent, or approval data.
- Approval is bound to a specific task, action, payload hash, reviewer, and decision; replay/duplicate approval is rejected.
- Restart recovery does not duplicate side effects; retries are idempotent.
- Every completed task has independently verifiable artifact and test evidence.
- A missing browser/test runner is reported as NOT_RUN, never as PASS.
- OpenBot is absent from the active registry only after replacement readiness is proven.
- CI and staging tests pass before any production rollout; production rollout remains a separate explicit approval.

## Known gaps from the current code review
- ProductAgent currently generates a fixed template plan rather than using a model/research worker.
- DeveloperAgent shells out to OpenCode; the local OpenCode CLI currently has a database/schema mismatch and has not been validated for execution.
- UXAgent explicitly reports that no browser/visual inspection tool is configured.
- The current registry contains an OpenBot entry and eleven tool/service definitions; these are not proof of eleven running AI agents.
- Current state documentation contains stale branch/phase details and should be reconciled after implementation work is validated.
