# Screenshots and evidence

Save screenshots in `evidence/screenshots/` with these names so the paper and the slides can refer to them. Only take them once the integrated system runs. Don't mock them up.

| File | What to capture | Used in |
|---|---|---|
| S01-architecture-docker-ps.png | `docker ps` with all containers and ports | paper: environment, slide 5 |
| S02-keycloak-realm.png | Keycloak admin, realm ISS-Security overview | paper: environment |
| S03-otp-policy.png | Authentication > Policies > OTP policy | paper: MFA, slide 7 |
| S04-roles.png | realm/client roles administrator, manager, standard_user | slide 8 |
| S05-login-password.png | login page | slide 7 |
| S06-otp-prompt.png | OTP prompt after password | slide 7 |
| S07-otp-invalid.png | "Invalid authenticator code" | slide 7, AUTH tests |
| S08-auth-run.png | terminal: `test_auth.py` summary | slide 10 |
| S09-rbac-curl.png | terminal: `rbac_matrix.sh` output | slide 8, 10 |
| S10-token-tamper.png | terminal: `token_checks.sh` output | slide 10 |
| S11-forgot-password.png | "Forgot password" page + message | slide 9 |
| S12-mailpit-email.png | reset email in Mailpit | slide 9 |
| S13-reset-expired.png | expired / used link page | slide 9 |
| S14-nmap.png | terminal: nmap project ports with versions | slide 10 |
| S15-comparison.png | `comparison.md` rendered | slide 10 |

Also keep, untouched:

- `evidence/results/*.json`: raw results with timestamps
- `evidence/curl/*.txt`: curl transcripts
- `evidence/nmap/<time>/*`: nmap normal, grepable and XML output

Write the Keycloak version, Docker image tags, and the date and time of each test session in `evidence/session-log.md`.
