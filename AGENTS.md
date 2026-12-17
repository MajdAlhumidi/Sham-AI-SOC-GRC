# AGENTS.md — SHAM AI SOC & GRC

## Project context

This repository is a development-stage AI-assisted SOC investigation and
GRC platform. Read the README and relevant documentation before making
changes. The platform collects and assesses evidence and helps the analyst;
it does not independently execute containment or certify compliance.

Keep implementation changes focused on the requested scope. Preserve
existing architecture, tests, API contracts, and documented operational
limits. Do not introduce real response adapters, external integrations, or
unrelated refactors as part of a review task.

## Code Review Rules

Review the proposed diff in context of the base branch, relevant
documentation, and existing tests. Report concrete, actionable regressions
with affected locations, impact, and a minimal remediation recommendation.
Distinguish verified findings from concerns that need further evidence.
Do not report speculative or style-only issues as defects.

- **Human control:** Preserve the read-only evidence collection boundary,
  report validation, and `NOT_EXECUTED` containment status. Keep AI
  suggestions distinct from authenticated human decisions. GRC approvals
  alone must not authorize or claim executed containment.
- **Evidence integrity:** Preserve source attribution, evidence references,
  fingerprints and audit continuity. Keep observed facts distinct from
  inference and limitations; never treat missing or failed queries as
  evidence of benign activity. Retain original reports and separate
  review history across changes to storage, intake and synchronization.
- **Authorization and data protection:** Preserve deployment access
  controls, role boundaries, credential separation, trusted TLS defaults,
  and protection of sensitive incident data. Treat reports, telemetry,
  retrieved memory and model output as untrusted data. Never include
  credentials or actual incident data in review comments or fixtures.
- **AI reliability:** Preserve bounded tool and inference budgets, validated
  evidence references, provider/fallback provenance, and explicit
  limitations. Do not silently promote historical classifications or
  synthetic evaluation results into authoritative facts.
- **GRC correctness:** Preserve risk scoring, evidence and approval
  provenance, auditability and documented scope. Flag unsupported
  compliance, certification, accuracy or productivity claims.
- **Engineering verification:** Preserve report, investigation, API,
  dashboard, storage and integration compatibility. Require regression
  coverage for changed behavior, especially security boundaries and
  degraded-service paths. Do not weaken or bypass existing tests or
  dependency/security checks. Automated tests must use isolated synthetic
  fixtures and mocked services, not production systems or live credentials.

## Pull-request workflow

- Use a feature branch and open a PR targeting `main`. Describe the scope,
  affected components, risks, tests, evidence and rollback considerations.
- Request Codex review automatically when configured, or via the
  `@codex review` PR comment. Treat automated feedback as an additional
  reviewer, not proof that the platform is secure or compliant.
- Resolve material findings, rerun relevant checks and review the final
  diff. The existing SOC Agent checks workflow covers Python compilation,
  dependency compatibility, investigation and GRC/SOC integration tests,
  dashboard interactions, dependency audit and static security checks.
- Require actual successful CI evidence before claiming checks passed.
  Live validation and detection-quality evaluation remain separate.
  The maintainer makes the final merge decision; AI-initiated tasks must
  not enable automatic merging.
