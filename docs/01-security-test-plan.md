# Security test plan

Project: User Accounts and Multi-Factor Login Security
Course: Information Security Systems
Version: 0.1, prepared before integration. No live results yet.

## 1. Scope and authorization

Every test runs against our own local project environment: the Keycloak realm `ISS-Security`, the web application, the protected service and Mailpit, all on the team's lab machine(s). No other system is scanned or tested. Test accounts are created for testing only and hold no real data.

In scope:

| Component | Port | ID / setting |
|---|---|---|
| Keycloak | 8080 | realm `ISS-Security` |
| Web application | 5000 | client `security-web` |
| Protected service | 5001 | client `security-api`, expected audience `security-api` |
| Mailpit UI/API | 8025 | catches all realm email |

Roles: `administrator`, `manager`, `standard_user`.

Out of scope: denial of service, password cracking against real users, anything outside the lab network.

## 2. Approach

1. Python simulation results already exist in the final paper. They stay as they are.
2. Each live test has an expected result taken from the project requirements (the tables in sections 4 to 8).
3. The live system is tested with the scripts in `scripts/`. Each result is recorded exactly as observed, with the HTTP status, Keycloak's message and a timestamp.
4. `scripts/report.py` puts simulation, expected and actual results side by side.

The live Keycloak may not behave like the simulation, for example in how it counts the OTP look-around window or what message it shows. When that happens we record what Keycloak did and explain the difference. We do not change the expected value after the fact.

### Result statuses

| Status | Meaning |
|---|---|
| PASS | actual matched expected |
| FAIL | actual differed from expected |
| INCONCLUSIVE | the test ran but the result can't be judged automatically (for example a 200 error page on a forged callback). Needs a manual look, with the reason written in notes |
| RECORDED | observation only (ports, headers, transport). The tester writes the conclusion |
| NOT RUN | a precondition was missing, reason in notes |
| ERROR | the script failed (network error, unexpected page) |
| PENDING | not executed yet |

A test only counts as passed once it has been executed against the integrated system and shows PASS in a saved result file.

## 3. Prerequisites from the infrastructure and application teammates

Confirm these before the first test session. Most failed test runs come from one of them being different.

**Keycloak realm `ISS-Security`**

- [ ] OTP policy: TOTP, SHA1, 6 digits, period 30 s, look-around window 1, reusable codes **off**
- [ ] Browser flow uses conditional OTP (users with OTP get asked, users without don't)
- [ ] "Forgot password" enabled, SMTP pointed at Mailpit
- [ ] Email action lifespan for reset credentials = 5 minutes
- [ ] Brute-force detection setting noted (it can lock test users during rejected-login tests)
- [ ] Hostname fixed, so tokens always carry the same `iss`
- [ ] Access token lifespan noted (needed for the expired-token test)

**Clients**

- [ ] `security-web`: redirect URI, confidential or public, PKCE. The test scripts log in through this client (or a separate test client) and need its redirect URI and, if confidential, its secret for the lab
- [ ] Audience mapper adds `security-api` to access tokens issued to `security-web`
- [ ] Role mapping: are the three roles realm roles or client roles of `security-api`?

**Web app and protected service**

- [ ] Web app login path and callback path (defaults in the kit: `/login`, `/callback`)
- [ ] Protected service validates signature, `exp`, `iss`, `aud` and role, and returns 401 for bad tokens and 403 for wrong role
- [ ] Endpoints `/admin/accounts`, `/manager/reports`, `/user/workspace` on port 5001

**Test accounts**

| Account | Role | MFA | Used by |
|---|---|---|---|
| test.admin | administrator | optional | RBAC, demo |
| test.manager | manager | optional | RBAC |
| test.user | standard_user | optional | RBAC, tokens |
| test.nomfa | standard_user | off | AUTH-01, AUTH-04 |
| test.mfa | standard_user | on | AUTH-02..10 |
| test.recovery | standard_user | off | REC tests (password gets changed) |
| test.recovery.mfa | manager | on | REC-08, 09, 11 (password gets changed) |

Each account needs an email address in the Mailpit domain. TOTP secrets are copied during OTP setup ("Unable to scan?").

## 4. Authentication tests

Script: `scripts/test_auth.py`. It drives the real Keycloak browser login form (HTML forms over HTTP), so it tests the same flow a user goes through. Accepted means Keycloak redirected to the client's callback with an authorization code. Rejected means no code was issued.

Time-step tests generate codes from the shared secret for counter `T + d`, where `T = floor(server_time / 30)`. The script measures clock offset against Keycloak and only starts a test with at least 6 s left in the current step. Each accepted code is used once, and the window tests start two steps after the last used code, so a reuse rejection can't be mistaken for a window rejection.

| ID | Test | Procedure | Expected |
|---|---|---|---|
| AUTH-01 | Correct password, MFA disabled | log in as test.nomfa | Accepted |
| AUTH-02 | Correct password without OTP, MFA enabled | test.mfa, correct password, submit the OTP form empty | Rejected |
| AUTH-03 | Correct password with valid OTP | test.mfa, current code | Accepted |
| AUTH-04 | Incorrect password | test.nomfa, wrong password | Rejected |
| AUTH-05 | OTP two steps behind | code for T-2 (60 s old) | Rejected |
| AUTH-06 | OTP one step behind | code for T-1 | Accepted |
| AUTH-07 | Current OTP | code for T | Accepted |
| AUTH-08 | OTP one step ahead | code for T+1 | Accepted |
| AUTH-09 | OTP two steps ahead | code for T+2 | Rejected |
| AUTH-10 | Reused OTP | second login with the AUTH-03 code in the same step | Rejected |

AUTH-06 and AUTH-08 depend on the look-around window being 1. With 0, both get rejected. That would be a configuration difference to note, not a script error.

Manual check (for screenshots): repeat AUTH-03 and AUTH-04 in the browser with an authenticator app.

## 5. Authorization tests

Script: `scripts/test_rbac.py`, curl version `scripts/curl/rbac_matrix.sh`.

Tokens come from a real login for each role user (authorization code + PKCE). Before the matrix runs, the script prints each token's roles and audience, so a mapping mistake shows up before it turns into 12 confusing results.

| ID | Caller | Endpoint | Expected |
|---|---|---|---|
| RBAC-01 | Administrator | /admin/accounts | 200 |
| RBAC-02 | Administrator | /manager/reports | 403 |
| RBAC-03 | Administrator | /user/workspace | 403 |
| RBAC-04 | Manager | /admin/accounts | 403 |
| RBAC-05 | Manager | /manager/reports | 200 |
| RBAC-06 | Manager | /user/workspace | 403 |
| RBAC-07 | Standard User | /admin/accounts | 403 |
| RBAC-08 | Standard User | /manager/reports | 403 |
| RBAC-09 | Standard User | /user/workspace | 200 |
| RBAC-10 | Anonymous | /admin/accounts | 401 |
| RBAC-11 | Anonymous | /manager/reports | 401 |
| RBAC-12 | Anonymous | /user/workspace | 401 |

A denied row passes only if the status matches **and** the body contains nothing from the protected response (see TOK-14).

curl example:

```bash
TOKEN=$(python3 scripts/get_token.py MANAGER)
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:5001/manager/reports
curl -i http://localhost:5001/manager/reports          # anonymous
```

## 6. Token security tests

Script: `scripts/test_tokens.py`, curl version `scripts/curl/token_checks.sh`.

| ID | Test | How the bad token is made | Expected |
|---|---|---|---|
| TOK-01 | Missing token | no Authorization header | 401 |
| TOK-02 | Malformed token | `Bearer not.a.jwt` | 401 |
| TOK-03 | Expired token | a real token saved by an earlier run, used after `exp` (or `--wait-expiry`) | 401 |
| TOK-04 | Invalid signature | one character of the signature changed | 401 |
| TOK-05 | Modified claims | `administrator` added to the roles, original signature kept, sent to /admin/accounts | 401 |
| TOK-06 | alg=none | header changed to `none`, signature removed | 401 |
| TOK-07 | Incorrect issuer | real token from the same Keycloak reached by another hostname (`KC_ALT_URL`), so it has a valid signature but a different `iss` | 401 |
| TOK-08 | Incorrect audience | the ID token (aud = security-web) used as a bearer token | 401 |
| TOK-09 | Unauthorized role | standard_user token on /admin/accounts | 403 |
| TOK-10 | Forged callback | `/callback?code=<random>&state=<random>` with no login | 4xx or redirect to login/error, no session |
| TOK-11 | Tampered state | real login started from the web app, callback replayed with `state` changed. Control: the original callback then still works | Rejected |
| TOK-12 | Unregistered redirect_uri | auth request with `redirect_uri=https://attacker.invalid/cb` | Keycloak 400, no login page |
| TOK-13 | Code replay | same authorization code exchanged twice | 2nd exchange rejected (`invalid_grant`) |
| TOK-14 | No leakage | every 401/403 above checked for content from the 200 responses, stack traces, framework debug pages and echoed tokens | clean |

Notes:

- TOK-07 only isolates the issuer check if Keycloak issues a different `iss` for the second hostname. If the hostname is fixed (which section 3 asks for), the script reports INCONCLUSIVE. The fallback is a token from a second realm, but that token also fails the signature check, so the paper has to say which check rejected it.
- TOK-05 returning 403 instead of 401 still denies access, but suggests the role is read before the signature is verified. It is marked INCONCLUSIVE and needs a look at the service code.

## 7. Password recovery tests

Script: `scripts/test_recovery.py`. Mail is read through the Mailpit API (`/api/v1/search`, `/api/v1/message/<id>`). The reset link is opened in a fresh session, as if clicked from the inbox.

| ID | Test | Expected |
|---|---|---|
| REC-01 | Reset email delivered for a registered account | email arrives with an action-token link |
| REC-02 | Registered vs unregistered email | same page and message for both, no email for the unregistered one. Response time noted |
| REC-03 | Link used before expiry | password form shown, new password accepted |
| REC-04 | Link used after 5 minutes | expired, password not changed |
| REC-05 | Consumed link used again | rejected |
| REC-06 | Old password after recovery | rejected |
| REC-07 | New password, MFA disabled | accepted |
| REC-08 | New password without OTP, MFA enabled | OTP still required |
| REC-09 | New password with valid OTP | accepted |
| REC-10 | Roles after recovery | same roles as before |
| REC-11 | Finishing the reset does not skip OTP | no app session without the OTP step |

REC-11 checks a real risk: if completing the reset logs the user straight into the app, then email access alone gets past MFA. Keycloak's behaviour here depends on the reset-credentials flow, so we record what happens and treat a bypass as a finding.

## 8. Network tests

Scripts: `scripts/nmap/scan.sh`, `scripts/curl/http_checks.sh`, `scripts/test_network.py`.

| ID | Test | Purpose | Expected |
|---|---|---|---|
| NET-01 | Full TCP scan | find every open port on the lab host | only documented ports |
| NET-02 | Version detection | match services to the documented stack | Keycloak, web app, API, Mailpit |
| NET-03 | Admin console | see who can reach `/admin/master/console/` | recorded, must be restricted in production |
| NET-04 | Security headers | X-Content-Type-Options, CSP, framing, Referrer-Policy | present on web app and Keycloak |
| NET-05 | TRACE | old cross-site tracing risk | not allowed |
| NET-06 | CORS | foreign origin on the API | not reflected |
| NET-07 | Mailpit | reachable without login | recorded |
| NET-08 | Transport | HTTP vs HTTPS | recorded (lab is HTTP) |
| NET-09 | Issuer | discovery `issuer` equals the expected realm URL | match |

## 9. Risks during testing

| Risk | Effect | Handling |
|---|---|---|
| Clock skew | wrong time-step results | chrony, offset measured and applied |
| Account lockout | later tests fail | separate accounts per suite, `--pause` |
| Step boundary during a test | code shifts window | 6 s margin, codes computed at submit time |
| Password changes | recovery reruns fail | new passwords saved to `.state/passwords.json` |
| Shared lab | teammates changing config mid-test | freeze config during the test window, note the Keycloak version |

## 10. Exit criteria

- Every test in sections 4 to 8 has a saved result file, or a NOT RUN with a reason.
- Every FAIL and INCONCLUSIVE has a note and, if it is a real weakness, an entry in the paper's security findings.
- `comparison.md` regenerated after the last run, and screenshots from the evidence checklist taken.
