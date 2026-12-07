# RUSTORA — Gate 2C.4 Independent Security Review

- **Scope:** Gate 2C.4 — Enrollment Approval Workflow (`enrollment.rs` state machine, `enrollment_store.rs` admin/poll APIs, `enrollment_routes.rs` OIDC/RBAC HTTP, OpenAPI contracts, `gate2c_enrollment_approval.rs`)
- **Date:** 2026-12-07
- **Reviewer Role:** Security Engineer (Independent Second-Pass Forensic Audit)
- **Verdict:** **PASS ON IMPLEMENTED CONTROLS (Windows + real `etcd v3.5.17`) — Ubuntu platform re-verification PENDING host WSL recovery**

---

## 1. Threat Model & Security Controls Verified

| Threat | Control Implemented | Verification Evidence |
| :--- | :--- | :--- |
| Unauthenticated / unauthorized admin mutation | OIDC required; RBAC `Approve`/`Reject`/`Update`/`List`/`Get` enforced before protected work | `real_etcd_http_authn_rbac_denials` |
| Insufficient RBAC (viewer) | Deny-by-default authorizer; viewer lacks `Approve`/`Reject` | Same test (`403`) |
| Admin-supplied forged node identity | Approval uses persisted enrollment `node_name`/`node_uid` + CSR revalidation; no admin identity override fields | `prepare_manual_approval` code review + Gate 2C.2 CSR guards |
| Duplicate certificate issuance | `assert_approvable` + `ModRevisionEquals` CAS + serial `KeyNotExists` | HTTP duplicate + concurrent Barrier race (exact 1 winner) |
| Approval of rejected / expired / completed enrollments | Explicit state machine denies (`Conflict` / `FailedPrecondition`) | unit + HTTP + expiry real-etcd tests |
| Concurrent admin race | Atomic txn conditioned on enrollment revision | `real_etcd_concurrent_approval_has_exactly_one_winner` |
| Un-audited issued certificate returned to worker | `IssuedPendingAudit` hides PEMs until `recover_issuance_audit` | recoverability unit test; poll view rules |
| Serial reuse during recovery | Recovery never re-issues; serial preserved | `auto_approve_post_commit_audit_failure_is_recoverable_without_serial_reuse` |
| Poll-token forgery / post-reject replay | Constant-time digest verify; rejected enrollments invalidate poll | HTTP invalid poll + reject-then-poll |
| Secret leakage (bootstrap/poll/private keys) | `Redacted`, digest-only storage, audit JSON assertions | HTTP secret non-leakage + Gate 2C.3 preservation |
| Auto-approve bypass of manual default | Unchanged Gate 2C.3 dual-gate policy | Preserved Gate 2C.3 suite 9/9 |
| Fail-open on authn/audit/`etcd` failure | Fail closed; disconnect leaves enrollment `Pending` without serial | disconnect/restart tests |

---

## 2. Second-Pass Forensic Findings & Remediations

| ID | Severity | Finding | Remediation | Re-Verification |
| :--- | :---: | :--- | :--- | :---: |
| **G2C4-SEC-F1** | **HIGH** (carry-forward) | Gate 2C.3 left auto-approved post-commit audit failure without an explicit recoverable state/procedure. | Introduced `IssuedPendingAudit` + authorized `recover_issuance_audit` (no serial reuse; cert PEMs withheld from poll). | **CLOSED** on Windows unit evidence |
| **G2C4-SEC-F2** | **HIGH** | Manual approval post-commit audit failure could leave `Issued` without recovery path. | `finalize_manual_approval` marks `IssuedPendingAudit` on audit failure after successful commit. | **CLOSED** (code path + shared recovery API) |
| **G2C4-SEC-F3** | **MEDIUM** | OpenAPI lacked `recover-issuance`, decision body schema, and `ISSUED_PENDING_AUDIT` state. | Extended `platform.openapi.yaml` contracts. | **CLOSED** (doc/contract review) |
| **G2C4-SEC-F4** | **LOW** | SSE integration tests could panic under `rustls-no-provider` if crypto provider not installed first (ordering flake / reliability). | Call `ensure_crypto_provider()` before `reqwest::Client::new()` in SSE tests. | **CLOSED** (8/8 control-plane tests) |

**Open Critical/High findings after second pass:** **NONE** (implementation). Platform coverage gap: Ubuntu suite not re-run this session.

---

## 3. Residual Security Considerations (Deferred by Authorization)

- Worker mTLS presentation, renewal, and revocation cache enforcement remain Gate 2C.5+ (explicitly not started).
- Bootstrap-token mint/submit HTTP exposure beyond approval/poll remains Gate 2C.5 where not required here.
- Rate limiting of unauthenticated poll endpoints can be tightened later; 256-bit poll secret entropy remains the primary online brute-force control.

---

## 4. Security Sign-Off

Security controls for Gate 2C.4 enrollment approval are implemented and verified on Windows against real `etcd v3.5.17` with zero open Critical/High code findings after second-pass remediations. **Formal Gate 2C.4 security acceptance remains contingent on successful native Ubuntu 24.04 re-verification after WSL recovery.**
