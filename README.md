# ISS security testing kit

Security testing for the Keycloak / TOTP / RBAC / password recovery project. Covers the test plan, the Kali setup, scripts, results tables, paper drafts, the deck and the demo plan.

Only run this against our own lab environment.

## Status (2026-12-19)

**Done, not depending on the integrated system**

- Test plan with 56 test cases (`docs/01-security-test-plan.md`)
- Kali Linux instructions (`docs/02-kali-guide.md`)
- Python tests for auth/TOTP, RBAC matrix, tokens and OAuth, password recovery, HTTP exposure (`scripts/`)
- curl scripts (`scripts/curl/`) and the Nmap scan (`scripts/nmap/scan.sh`)
- Results tables, all marked PENDING (`docs/03-results-tables.md`) and the report generator (`scripts/report.py`)
- Demo plan (`docs/04-demo-plan.md`), evidence checklist (`docs/06-evidence-checklist.md`)
- Draft text for the paper sections (`docs/05-paper-updates.md`)
- 12-slide deck with placeholders (`presentation/ISS-Security-Presentation.pptx`)
- Offline checks of the tooling itself (not of our system): the TOTP code matches the RFC 6238 test vectors. The AUTH, RBAC and TOK logic was run against a throwaway mock of Keycloak's login form and an API, and it classified accept/reject correctly, including the T-2..T+2 window and OTP reuse. With services down, the suites report ERROR/NOT RUN instead of passing. Not exercised yet: TOK-10/11 (needs the real web app), the recovery suite (needs Mailpit), and the real Keycloak HTML, which may need small selector tweaks

**Pending, waits for the integrated system**

- Every live test (AUTH, RBAC, TOK, REC, NET): nothing has been executed against Keycloak yet
- Simulation values copied from the paper into `config/simulation_results.csv`
- Screenshots, Nmap output and curl transcripts
- Filling in the paper drafts and the deck's result slides with real numbers
- Confirming the prerequisites in section 3 of the test plan with the other two teammates

## Steps once the system is integrated

1. Go through section 3 of the test plan with the infra and web app teammates (OTP policy, hostname, clients, test accounts).
2. Set up Kali (`docs/02-kali-guide.md`, sections 1 to 5).
3. `cp config/lab.env.example config/lab.env` and fill it in.
4. `python3 scripts/totp.py --selftest`
5. `scripts/nmap/scan.sh <host>`, then `scripts/curl/http_checks.sh`
6. `python3 scripts/run_all.py --include-expiry` (about 10 minutes)
7. A few minutes later, `python3 scripts/test_tokens.py` again for the expired-token test
8. `scripts/curl/rbac_matrix.sh` and `scripts/curl/token_checks.sh` for the curl evidence
9. Fill `evidence/results/manual.csv` (NET-01, NET-02) and `config/simulation_results.csv`
10. `python3 scripts/report.py` and check `evidence/results/comparison.md`
11. Take the screenshots, update the paper from `docs/05-paper-updates.md`, then put the results into slides 10 and 11

## Layout

```
config/       lab.env.example, simulation_results.csv
docs/         test plan, Kali guide, results tables, demo plan, paper drafts, evidence list
scripts/      lab.py (shared), catalogue.py (all test ids), test_*.py, report.py, run_all.py
  curl/       rbac_matrix.sh, token_checks.sh, http_checks.sh
  nmap/       scan.sh
evidence/     results/ (json + comparison), curl/, nmap/, screenshots/
presentation/ deck + build script
.state/       created at runtime: rotated passwords, used OTP counters, saved token
```

Gotchas:

- `test_recovery.py` changes two test users' passwords. The new ones are saved in `.state/passwords.json`. Don't delete it between runs.
- Rejected-login tests can trip brute-force lockout. Unlock the user in the admin console or use `--pause`.
- The Kali clock has to be in sync with Keycloak, or the TOTP window tests can't be trusted.
- `config/lab.env` and `.state/` hold test credentials and are git-ignored.
