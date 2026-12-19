# Sentinel • Person 2 implementation guide

This is the web application and protected service for User Accounts and Multi-Factor Login Security. Commands assume a macOS terminal, Python 3.12 and Docker Desktop with Compose. Run commands from the extracted ISS folder. The source is included in full. No Keycloak installation, realm export or real credentials are bundled.

## 1. Open the project and verify the API

Download the archive into Downloads. In Terminal run these commands once.

```bash
cd ~/Downloads
unzip ISS-Person2-8081.zip
cd ISS
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest tests/test_api.py -v
```

Expect 22 passing cases. Open this directory in VS Code using File → Open Folder. Read common.py for the three paths and api.py for the independent service. The API fetches keys only from the configured realm certificate endpoint. It selects a key by kid and checks the RS256 signature, issuer, audience, expiration, issued-at time, subject, token type and authorized client. Only then does it read realm_access.roles. A missing or invalid credential yields 401. An authenticated user without the exact role gets 403. Users with several explicit application roles get the union of only those grants. Use one application role per demo account.

## 2. Verify the web application locally

```bash
python -m pytest tests/test_web.py -v
python -m pytest -q
```

Expect 12 web cases and 34 total. See verification.txt for the recorded run. The test fixture in tests/conftest.py creates an ephemeral RSA key and loopback issuer. tests/test_api.py sends signed tokens directly to the API. tests/test_web.py runs the web client against an HTTP API, checks PKCE and exercises every route. Neither Dockerfile copies any test code. There is no runtime bypass switch.

| Identity | /admin/accounts | /manager/reports | /user/workspace |
|---|---:|---:|---:|
| administrator | 200 | 403 | 403 |
| manager | 403 | 200 | 403 |
| standard_user | 403 | 403 | 200 |
| Anonymous | 401 | 401 | 401 |

All 12 decisions passed both directly and through Flask with test identities. The seven PNGs in screenshots/ are browser captures from synthetic logins. They demonstrate the application UI only. To reproduce them without Keycloak, run the optional test below. It overwrites the PNGs.

```bash
python -m pip install playwright
python -m playwright install chromium
python -m pytest tests/capture.py -q
```

The web client in web.py requests an authorization code with Authlib and S256. A five-minute server-side record stores the state, nonce and verifier. The callback consumes the record, checks state, exchanges the code and verifies the ID token with Authlib. It calls /me on the API and checks that the access token belongs to the same subject. Each protected page makes a fresh API request. templates/page.html, static/style.css and static/app.js render the views, filter sample accounts and update the checklist.

The signed browser cookie carries an opaque identifier. Session data lives in SQLite on a temporary volume. Login rotates the identifier. Sessions end at the earliest of access-token expiry, ID-token expiry and 30 minutes. Sign in again after expiration. POST /logout checks CSRF, deletes the local record and redirects to Keycloak, which may ask for confirmation. A separately copied access token can remain valid until expiry. This demo uses offline JWT validation without token introspection or automatic refresh.

## 3. Agree on these settings with Person 1

These are the shared localhost settings. Confirm the issuer in the discovery document before starting the real login.

```bash
curl -fsS http://localhost:8081/realms/ISS-Security/.well-known/openid-configuration | python -m json.tool
```

| Person 1 setting | Required value |
|---|---|
| Realm and issuer | ISS-Security • http://localhost:8081/realms/ISS-Security |
| Confidential client | security-web, client authentication on, client secret via HTTP Basic |
| Flow | Direct access grants disabled, standard flow enabled, PKCE S256, openid and profile scopes, RS256 |
| Exact valid redirect URI | http://localhost:5000/callback |
| Exact valid post-logout URI | http://localhost:5000/ |
| Service and audience mapper | security-api, included in access-token aud for security-web |
| Access token | typ Bearer, azp security-web, realm_access.roles array |
| Test users | One each with the realm roles administrator, manager and standard_user |
| Authentication | Person 1 configures passwords, TOTP enrollment and enforcement, reset email and recovery |

Use the exact issuer string returned by Keycloak. The browser must reach that URL. KEYCLOAK_INTERNAL is the realm URL used by containers for token exchange and signing keys. Both must point to the same realm. The example assumes Keycloak is published on host port 8081 and reachable from Docker through host.docker.internal. If Keycloak is in a separate Compose network, make its port reachable through the host or coordinate a shared network and HTTPS address. Never replace the expected issuer with a different internal hostname just to fix connectivity.

## 4. Configure and start Docker

Open Docker Desktop. In the same terminal create a private configuration once. Do not overwrite an existing .env.

```bash
umask 077
cp -n .env.example .env
python - <<'PY'
from pathlib import Path
import secrets
p = Path(".env")
p.write_text(p.read_text().replace("APP_SECRET=\n", "APP_SECRET=" + secrets.token_hex(32) + "\n"))
PY
nano .env
```

Enter the actual security-web client secret after WEB_CLIENT_SECRET=. Save with Control+O, Return, Control+X. Never commit or share .env. The API receives neither the client secret nor the session secret.

```bash
docker compose config --quiet
docker compose up --build -d
docker compose ps
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:5000/
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:5001/admin/accounts
open http://localhost:5000/
```

Expect 200 then 401. Use localhost consistently. If macOS occupies port 5000, check System Settings → General → AirDrop & Handoff → AirPlay Receiver. If login fails, verify both realm URLs, the exact callback, secret, clock, audience and role mapper. Check service logs locally with `docker compose logs --tail=40 web api`. Keep codes, tokens and credentials out of shared logs.

HTTP is for local demonstration only. For deployment use HTTPS, restrict network access, protect proxy logs and configure the exact new redirect URLs. WEB_ORIGIN with HTTPS enables a Secure, HttpOnly, SameSite=Lax host-only session cookie. This example has one web container and temporary session storage. Restarting it clears the sessions.

## 5. Run the real integration checks

With the containers and Keycloak running, install the browser if you skipped the optional screenshot step.

```bash
python -m pip install playwright
python -m playwright install chromium
python verify_live.py
```

The script checks anonymous access first, then opens a fresh browser context for each role. Follow the terminal prompts. Enter credentials and TOTP only in Keycloak and confirm logout when requested. It checks all 12 HTTP results through port 5000 and exits on a mismatch. It uses no test issuer. For the presentation, sign in as the administrator, open Accounts, then type http://localhost:5000/manager/reports manually to show 403. Sign out and reopen Accounts to show 401. Repeat with the manager and standard user. Verify the recovery link and MFA separately with Person 1 using approved test accounts.

Stop the demo with `docker compose down`.

## Evidence boundary

The automated suite, local Gunicorn startup and Chromium UI were exercised without the team's Keycloak. Docker builds, live sign-in, actual TOTP, email recovery and the real logout confirmation require the team environment. Keep new evidence from the live run separate from the synthetic screenshots.

## Implementation references

- [Keycloak OpenID Connect endpoints](https://www.keycloak.org/securing-apps/oidc-layers)
- [PyJWT API](https://pyjwt.readthedocs.io/en/stable/api.html)
- [Authlib Flask integration](https://docs.authlib.org/en/latest/client/flask.html)

## Integration notes for port 8081

The screenshots and verification.txt are from the original simulated run. No live verification is implied. Keycloak is at http://localhost:8081. For an existing installation, update both KEYCLOAK_ISSUER and KEYCLOAK_INTERNAL in the private .env to match .env.example. Preserve the secrets. When running Flask directly on the host, set KEYCLOAK_INTERNAL to the same value as KEYCLOAK_ISSUER.

Person 1 owns password and mandatory TOTP verification (six digits, SHA1, 30 seconds, look-around window 1, reuse disabled). Reuse timing still requires confirmation. Mailpit runs at http://localhost:8025 with SMTP on 1025. Password recovery with a five-minute link is a team integration target. Neither Flask service needs SMTP credentials or an OTP secret.
