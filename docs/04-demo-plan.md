# Live demonstration plan

About 8 minutes, inside the presentation at slide 11. Two people: one drives the browser, one runs the Kali terminal and talks.

## Before the session (day before and 30 min before)

- [ ] Integrated stack running, `docker ps` shows Keycloak, web app, API, Mailpit
- [ ] Kali clock synced (`chronyc tracking`), `python3 scripts/totp.py --selftest` ok
- [ ] Test users unlocked, MFA user's authenticator on the presenter's phone
- [ ] Browser: one normal window, one private window, both zoomed to 125 % for the projector
- [ ] Mailpit open in a tab at `:8025`, inbox cleared of old mail
- [ ] Terminal font size large, `cd ~/iss-security-kit && . .venv/bin/activate`
- [ ] Backup: screen recording of the full demo plus the screenshots from `evidence/screenshots/`, in case the network or Docker fails on the day

## Script

| Time | Who | What | What the audience should see |
|---|---|---|---|
| 0:00 | A | Open web app, log in as `test.nomfa` | password only, lands on the workspace |
| 0:45 | A | Log out, log in as `test.mfa`, type the code from the phone | OTP prompt, then access |
| 1:45 | A | Log in again with a wrong code | "Invalid authenticator code" |
| 2:15 | B | `python3 scripts/totp.py <secret>` then try the T-2 code in the browser | old code rejected, explains the ±1 step window |
| 3:15 | B | `scripts/curl/rbac_matrix.sh` | 12 lines with expected/got, admin/manager/user/anonymous |
| 4:15 | B | `curl -i` with a tampered token (from `token_checks.sh`) | 401, and the body shows nothing protected |
| 5:00 | A | "Forgot password?" for `test.recovery`, open Mailpit, click the link, set a new password | email in Mailpit, password form, success |
| 6:15 | A | Click the same link again | link no longer valid |
| 6:45 | A | Log in with the old password, then the new one | old rejected, new accepted |
| 7:15 | B | Show `evidence/results/comparison.md` | simulation vs live side by side |
| 8:00 | | Questions | |

## If something breaks

- Login page doesn't load: switch to the recording, say what the step shows, keep going.
- OTP rejected unexpectedly: check the phone clock, wait for the next code. Don't retry more than twice (brute-force lockout).
- Reset email missing: show the Mailpit screenshot from the test run.

Don't run the full `run_all.py` live, it takes several minutes (the time-step and expiry tests wait on purpose). Show its saved output instead.
