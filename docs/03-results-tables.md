# Experimental results tables

Status on 2026-12-19: **no live test has been executed yet.** Every live column says PENDING until the integrated system is available. Do not fill these in by hand from expectations.

How to fill them:

1. Copy each simulation result from the final paper into `config/simulation_results.csv` (leave blank if the paper did not simulate that test).
2. Run the suites (see `02-kali-guide.md`).
3. `python3 scripts/report.py` writes the filled table to `evidence/results/comparison.md`. Paste that into the paper and replace the table below.

## Simulation vs live comparison

| Test | Simulation result | Expected live result | Actual live result | Status |
|---|---|---|---|---|
| AUTH-01 Correct password, MFA disabled | *(from paper)* | Accepted | PENDING | PENDING |
| AUTH-02 Correct password without OTP, MFA enabled | *(from paper)* | Rejected | PENDING | PENDING |
| AUTH-03 Correct password with valid OTP | *(from paper)* | Accepted | PENDING | PENDING |
| AUTH-04 Incorrect password | *(from paper)* | Rejected | PENDING | PENDING |
| AUTH-05 OTP two time steps behind (T-60 s) | *(from paper)* | Rejected | PENDING | PENDING |
| AUTH-06 OTP one time step behind (T-30 s) | *(from paper)* | Accepted | PENDING | PENDING |
| AUTH-07 Current OTP | *(from paper)* | Accepted | PENDING | PENDING |
| AUTH-08 OTP one time step ahead (T+30 s) | *(from paper)* | Accepted | PENDING | PENDING |
| AUTH-09 OTP two time steps ahead (T+60 s) | *(from paper)* | Rejected | PENDING | PENDING |
| AUTH-10 Reused OTP | *(from paper)* | Rejected | PENDING | PENDING |
| RBAC-01 Administrator -> /admin/accounts | *(from paper)* | 200 | PENDING | PENDING |
| RBAC-02 Administrator -> /manager/reports | *(from paper)* | 403 | PENDING | PENDING |
| RBAC-03 Administrator -> /user/workspace | *(from paper)* | 403 | PENDING | PENDING |
| RBAC-04 Manager -> /admin/accounts | *(from paper)* | 403 | PENDING | PENDING |
| RBAC-05 Manager -> /manager/reports | *(from paper)* | 200 | PENDING | PENDING |
| RBAC-06 Manager -> /user/workspace | *(from paper)* | 403 | PENDING | PENDING |
| RBAC-07 Standard User -> /admin/accounts | *(from paper)* | 403 | PENDING | PENDING |
| RBAC-08 Standard User -> /manager/reports | *(from paper)* | 403 | PENDING | PENDING |
| RBAC-09 Standard User -> /user/workspace | *(from paper)* | 200 | PENDING | PENDING |
| RBAC-10 Anonymous -> /admin/accounts | *(from paper)* | 401 | PENDING | PENDING |
| RBAC-11 Anonymous -> /manager/reports | *(from paper)* | 401 | PENDING | PENDING |
| RBAC-12 Anonymous -> /user/workspace | *(from paper)* | 401 | PENDING | PENDING |
| TOK-01 Missing access token | *(from paper)* | 401 | PENDING | PENDING |
| TOK-02 Malformed bearer token | *(from paper)* | 401 | PENDING | PENDING |
| TOK-03 Expired access token | *(from paper)* | 401 | PENDING | PENDING |
| TOK-04 Invalid signature (tampered signature bytes) | *(from paper)* | 401 | PENDING | PENDING |
| TOK-05 Modified role claim, original signature | *(from paper)* | 401 | PENDING | PENDING |
| TOK-06 Unsigned token (alg=none) | *(from paper)* | 401 | PENDING | PENDING |
| TOK-07 Incorrect issuer | *(from paper)* | 401 | PENDING | PENDING |
| TOK-08 Incorrect audience (ID token, aud=security-web) | *(from paper)* | 401 | PENDING | PENDING |
| TOK-09 Unauthorized role (standard_user -> /admin/accounts) | *(from paper)* | 403 | PENDING | PENDING |
| TOK-10 Forged OAuth callback (random code and state) | *(from paper)* | Rejected, no session | PENDING | PENDING |
| TOK-11 Valid code with tampered state | *(from paper)* | Rejected | PENDING | PENDING |
| TOK-12 Unregistered redirect_uri | *(from paper)* | Rejected by Keycloak (400) | PENDING | PENDING |
| TOK-13 Authorization code replay | *(from paper)* | Rejected | PENDING | PENDING |
| TOK-14 401/403 bodies expose no protected data | *(from paper)* | No data, tokens or stack traces | PENDING | PENDING |
| REC-01 Reset email delivered for registered account | *(from paper)* | Email with reset link | PENDING | PENDING |
| REC-02 Registered vs unregistered email response | *(from paper)* | Same response, no email for unregistered | PENDING | PENDING |
| REC-03 Reset link used before expiration | *(from paper)* | Accepted, password changed | PENDING | PENDING |
| REC-04 Reset link used after five minutes | *(from paper)* | Rejected (expired) | PENDING | PENDING |
| REC-05 Reuse of consumed reset link | *(from paper)* | Rejected | PENDING | PENDING |
| REC-06 Old password after recovery | *(from paper)* | Rejected | PENDING | PENDING |
| REC-07 New password, MFA disabled | *(from paper)* | Accepted | PENDING | PENDING |
| REC-08 New password without OTP, MFA enabled | *(from paper)* | Rejected (OTP required) | PENDING | PENDING |
| REC-09 New password with valid OTP, MFA enabled | *(from paper)* | Accepted | PENDING | PENDING |
| REC-10 Role assignments after recovery | *(from paper)* | Unchanged | PENDING | PENDING |
| REC-11 Finishing the reset does not skip OTP | *(from paper)* | No session without OTP | PENDING | PENDING |
| NET-01 TCP port scan of lab host | *(from paper)* | Only documented ports open | PENDING | PENDING |
| NET-02 Service and version detection | *(from paper)* | Matches documented stack | PENDING | PENDING |
| NET-03 Keycloak admin console reachability | *(from paper)* | Documented (restrict in production) | PENDING | PENDING |
| NET-04 HTTP security headers | *(from paper)* | Present on web app and Keycloak | PENDING | PENDING |
| NET-05 TRACE method | *(from paper)* | Not allowed | PENDING | PENDING |
| NET-06 CORS with foreign Origin on API | *(from paper)* | Foreign origin not allowed | PENDING | PENDING |
| NET-07 Mailpit UI reachability | *(from paper)* | Lab only (finding if exposed) | PENDING | PENDING |
| NET-08 Transport encryption | *(from paper)* | Documented (lab uses HTTP) | PENDING | PENDING |
| NET-09 OIDC discovery issuer value | *(from paper)* | Matches configured issuer | PENDING | PENDING |

## Per-suite detail

Use these for the appendix: one row per execution, with the evidence file next to it.

### Authentication (password + TOTP)

| ID | Test | Expected | Actual | Status | Evidence | Date/time |
|---|---|---|---|---|---|---|
| AUTH-01 | Correct password, MFA disabled | Accepted | | PENDING | | |
| AUTH-02 | Correct password without OTP, MFA enabled | Rejected | | PENDING | | |
| AUTH-03 | Correct password with valid OTP | Accepted | | PENDING | | |
| AUTH-04 | Incorrect password | Rejected | | PENDING | | |
| AUTH-05 | OTP two time steps behind (T-60 s) | Rejected | | PENDING | | |
| AUTH-06 | OTP one time step behind (T-30 s) | Accepted | | PENDING | | |
| AUTH-07 | Current OTP | Accepted | | PENDING | | |
| AUTH-08 | OTP one time step ahead (T+30 s) | Accepted | | PENDING | | |
| AUTH-09 | OTP two time steps ahead (T+60 s) | Rejected | | PENDING | | |
| AUTH-10 | Reused OTP | Rejected | | PENDING | | |

### Authorization matrix

| ID | Test | Expected | Actual | Status | Evidence | Date/time |
|---|---|---|---|---|---|---|
| RBAC-01 | Administrator -> /admin/accounts | 200 | | PENDING | | |
| RBAC-02 | Administrator -> /manager/reports | 403 | | PENDING | | |
| RBAC-03 | Administrator -> /user/workspace | 403 | | PENDING | | |
| RBAC-04 | Manager -> /admin/accounts | 403 | | PENDING | | |
| RBAC-05 | Manager -> /manager/reports | 200 | | PENDING | | |
| RBAC-06 | Manager -> /user/workspace | 403 | | PENDING | | |
| RBAC-07 | Standard User -> /admin/accounts | 403 | | PENDING | | |
| RBAC-08 | Standard User -> /manager/reports | 403 | | PENDING | | |
| RBAC-09 | Standard User -> /user/workspace | 200 | | PENDING | | |
| RBAC-10 | Anonymous -> /admin/accounts | 401 | | PENDING | | |
| RBAC-11 | Anonymous -> /manager/reports | 401 | | PENDING | | |
| RBAC-12 | Anonymous -> /user/workspace | 401 | | PENDING | | |

### Token security

| ID | Test | Expected | Actual | Status | Evidence | Date/time |
|---|---|---|---|---|---|---|
| TOK-01 | Missing access token | 401 | | PENDING | | |
| TOK-02 | Malformed bearer token | 401 | | PENDING | | |
| TOK-03 | Expired access token | 401 | | PENDING | | |
| TOK-04 | Invalid signature (tampered signature bytes) | 401 | | PENDING | | |
| TOK-05 | Modified role claim, original signature | 401 | | PENDING | | |
| TOK-06 | Unsigned token (alg=none) | 401 | | PENDING | | |
| TOK-07 | Incorrect issuer | 401 | | PENDING | | |
| TOK-08 | Incorrect audience (ID token, aud=security-web) | 401 | | PENDING | | |
| TOK-09 | Unauthorized role (standard_user -> /admin/accounts) | 403 | | PENDING | | |
| TOK-10 | Forged OAuth callback (random code and state) | Rejected, no session | | PENDING | | |
| TOK-11 | Valid code with tampered state | Rejected | | PENDING | | |
| TOK-12 | Unregistered redirect_uri | Rejected by Keycloak (400) | | PENDING | | |
| TOK-13 | Authorization code replay | Rejected | | PENDING | | |
| TOK-14 | 401/403 bodies expose no protected data | No data, tokens or stack traces | | PENDING | | |

### Password recovery

| ID | Test | Expected | Actual | Status | Evidence | Date/time |
|---|---|---|---|---|---|---|
| REC-01 | Reset email delivered for registered account | Email with reset link | | PENDING | | |
| REC-02 | Registered vs unregistered email response | Same response, no email for unregistered | | PENDING | | |
| REC-03 | Reset link used before expiration | Accepted, password changed | | PENDING | | |
| REC-04 | Reset link used after five minutes | Rejected (expired) | | PENDING | | |
| REC-05 | Reuse of consumed reset link | Rejected | | PENDING | | |
| REC-06 | Old password after recovery | Rejected | | PENDING | | |
| REC-07 | New password, MFA disabled | Accepted | | PENDING | | |
| REC-08 | New password without OTP, MFA enabled | Rejected (OTP required) | | PENDING | | |
| REC-09 | New password with valid OTP, MFA enabled | Accepted | | PENDING | | |
| REC-10 | Role assignments after recovery | Unchanged | | PENDING | | |
| REC-11 | Finishing the reset does not skip OTP | No session without OTP | | PENDING | | |

### Network and HTTP exposure

| ID | Test | Expected | Actual | Status | Evidence | Date/time |
|---|---|---|---|---|---|---|
| NET-01 | TCP port scan of lab host | Only documented ports open | | PENDING | | |
| NET-02 | Service and version detection | Matches documented stack | | PENDING | | |
| NET-03 | Keycloak admin console reachability | Documented (restrict in production) | | PENDING | | |
| NET-04 | HTTP security headers | Present on web app and Keycloak | | PENDING | | |
| NET-05 | TRACE method | Not allowed | | PENDING | | |
| NET-06 | CORS with foreign Origin on API | Foreign origin not allowed | | PENDING | | |
| NET-07 | Mailpit UI reachability | Lab only (finding if exposed) | | PENDING | | |
| NET-08 | Transport encryption | Documented (lab uses HTTP) | | PENDING | | |
| NET-09 | OIDC discovery issuer value | Matches configured issuer | | PENDING | | |

## Summary (fill after testing)

| Suite | Tests | PASS | FAIL | INCONCLUSIVE | RECORDED | NOT RUN |
|---|---|---|---|---|---|---|
| Authentication (password + TOTP) | 10 | | | | | |
| Authorization matrix | 12 | | | | | |
| Token security | 14 | | | | | |
| Password recovery | 11 | | | | | |
| Network and HTTP exposure | 9 | | | | | |
| **Total** | **56** | | | | | |
