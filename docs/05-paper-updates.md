# Draft updates for the final paper

These are drafts for the sections that change after integration testing. They are written so the existing simulation results stay in the paper and the live results are added next to them, clearly labelled.

Everything in `[[double brackets]]` must be replaced with real values from the test run. If a test was not run, say so in the paper. Don't leave a placeholder or write in an expected value.

I haven't seen the current paper, so section numbers, table numbers and wording need to be matched to it.

---

## Abstract (replace the last two or three sentences)

> ... The design was first evaluated with a Python simulation of TOTP verification, role-based authorization and token validation. We then implemented it with Keycloak, a web application and a protected service, and tested the integrated system from a Kali Linux host using Nmap, curl and automated Python tests. Of [[N]] live tests, [[P]] matched the expected result, [[F]] did not and [[I]] needed manual review. [[One sentence on the most important difference between simulation and live behaviour, or "The live system matched the simulation in every case that both covered."]] [[One sentence on the most important security finding.]]

## Implementation environment (new subsection)

> The live system was deployed on [[host OS, CPU/RAM]] using Docker [[version]]. Keycloak [[version]] hosted the realm `ISS-Security` on port 8080. The web application (client `security-web`) ran on port 5000 and the protected service (`security-api`) on port 5001. Mailpit [[version]] captured outgoing email and exposed its interface on port 8025.
>
> The realm OTP policy was TOTP with [[SHA1]], [[6]] digits, a [[30]]-second period and a look-around window of [[1]], with code reuse [[disabled]]. Password reset links expired after [[5]] minutes. Access tokens were valid for [[N]] minutes and carried the audience `security-api` through an audience mapper. The roles `administrator`, `manager` and `standard_user` were defined as [[realm / client]] roles.
>
> Testing was done from a Kali Linux [[version]] virtual machine on a [[host-only]] network, with Nmap [[version]], curl [[version]] and Python [[version]] scripts (Appendix [[X]]). The Kali clock was synchronised with chrony. The measured offset to Keycloak was [[±x s]].

## Experimental results (add after the simulation results; keep those as they are)

Suggested structure:

- **X.1 Simulation results**: the existing text and tables, unchanged. Add one sentence: "These results come from the Python simulation described in Section [[n]] and were obtained before the live system existed."
- **X.2 Live results**: new.

> **Authentication.** Table [[n]] lists the ten authentication tests. Logins used Keycloak's browser flow, driven by a script that submitted the login and OTP forms. A login counted as accepted when Keycloak redirected to the client callback with an authorization code. [[Describe the actual outcome, especially AUTH-05 to AUTH-09 and AUTH-10.]]
>
> **Authorization.** All twelve combinations of role and endpoint were tested with tokens obtained through a real login (Table [[n]]). [[Result.]] Denied responses were checked for content from the corresponding successful responses. [[Result.]]
>
> **Token validation.** [[Summarise TOK-01 to TOK-14. For TOK-07 state whether the token had a valid signature and a different issuer, or came from a second realm.]]
>
> **Password recovery.** [[Summarise REC-01 to REC-11, especially REC-02 (enumeration), REC-04 (expiry) and REC-11 (MFA after reset).]]
>
> **Network exposure.** Nmap found [[ports]] open on the lab host. [[Anything undocumented.]] [[Header, CORS and TRACE results.]]

Paste the per-suite tables from `evidence/results/comparison.md` here, or into an appendix if they are too long.

## Simulation versus live implementation (new section)

> Table [[n]] compares the simulation, the expected live behaviour and the observed live behaviour for every test.

Paste the 5-column table from `comparison.md`.

> In [[n]] of [[m]] tests covered by both, the live system behaved as the simulation predicted. The differences were:
>
> - [[Test ID: simulation said X, Keycloak did Y, because Z (for example a different look-around window, message, or status code).]]
>
> Some live tests have no simulation counterpart (for example OAuth state handling, redirect URI validation and email delivery). These are marked "Not simulated". The simulation modelled the algorithms. The live tests also exercise configuration, HTTP handling and integration between components, which is where most of the differences appeared.

Write this paragraph only from what was actually observed. If there were no differences, say that.

## Security findings (new or extended)

Use one entry per real finding, in this form:

| ID | Finding | Evidence | Severity | Recommendation |
|---|---|---|---|---|
| F-01 | [[e.g. reset completes with an app session and no OTP]] | REC-11, result file, screenshot S13 | [[High/Med/Low]] | [[e.g. add conditional OTP to the reset-credentials flow]] |

Likely candidates to check (include only if the tests confirm them):

- Plain HTTP between all components (NET-08). Expected in a lab, but passwords, OTPs and tokens are visible on the network.
- Admin console reachable from the test network (NET-03).
- Mailpit reachable without authentication (NET-07).
- Missing security headers (NET-04).
- Any FAIL or INCONCLUSIVE from the AUTH, RBAC, TOK or REC suites.

## Limitations (add to the existing list)

> - The live tests ran in a single-host lab with test accounts. They do not show how the system behaves under load, across several Keycloak nodes, or against a determined attacker.
> - Traffic was not encrypted (HTTP). A production deployment would need TLS on every service, and some tests (HSTS, secure cookies) could not be meaningfully run.
> - TOTP time-step tests depend on clock agreement between the tester and Keycloak. The offset was measured to about one second.
> - Email delivery was tested with Mailpit, which accepts all mail. Real-world deliverability, spam filtering and link-scanning mail gateways (which can open and consume a reset link) were not tested.
> - [[TOK-07 was / was not able to isolate the issuer check.]]
> - [[Any test that was NOT RUN and why.]]

## Conclusion (rewrite the last paragraph)

> The project combined password authentication, TOTP-based multi-factor authentication, role-based access control and email-based password recovery using Keycloak, and evaluated it twice: with a Python simulation and with a live integrated deployment. [[Main result in one sentence, e.g. "The live system enforced the role matrix and rejected every forged or expired token we tried."]] [[Main difference or finding in one sentence.]] Future work includes [[TLS everywhere, phishing-resistant factors such as WebAuthn/passkeys, rate limiting and alerting on failed logins, and testing in a multi-node deployment]].
