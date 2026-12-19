# Kali Linux testing instructions

All of this is run only against our own project machine. Nothing here should be pointed at university servers or any other host.

## 1. The VM

1. Import the Kali VM (VirtualBox or VMware image from kali.org).
2. Networking. Pick one:
   - **Host-only adapter** (recommended). The project host and Kali share a private network such as `192.168.56.0/24`. Nothing else can reach the lab.
   - **Kali on the same machine as Docker.** Then `localhost` works and no network change is needed.
3. The teammates' services have to listen on an address Kali can reach. If Docker publishes `127.0.0.1:8080:8080`, Kali in a VM will not see it. Ask for `0.0.0.0` (or the host-only IP) during the test window.

Find the project host's address from Kali:

```bash
ip -br addr
ping -c 2 192.168.56.1
```

## 2. Packages

```bash
sudo apt update
sudo apt install -y nmap curl jq python3-venv chrony
```

## 3. Clock sync (TOTP depends on it)

The time-step tests compare codes against Keycloak's clock. If Kali is off by 10 seconds, "one step behind" can quietly become "two steps behind".

```bash
sudo systemctl enable --now chrony
chronyc tracking | grep -E "System time|Leap"
timedatectl
```

`test_auth.py` also measures the offset from Keycloak's `Date` header and warns above 2 s. If the VM has no internet for NTP, sync the VM with the host instead (VirtualBox Guest Additions time sync), or set `CLOCK_OFFSET` in `lab.env`.

## 4. Hostname for Keycloak

Tokens carry the Keycloak URL as their issuer (`iss`). The protected service only accepts one issuer, so Kali must reach Keycloak by the **same hostname** the web app uses. If the team uses `http://localhost:8080` on the host and Kali is a VM, add a hosts entry and agree on a name, for example:

```bash
echo "192.168.56.1  keycloak.iss.test" | sudo tee -a /etc/hosts
```

and the team sets Keycloak's hostname to `keycloak.iss.test`. Check with the infra teammate before the test session. `KC_ALT_URL` (another name for the same server, for example the bare IP) is used only by the wrong-issuer test.

## 5. Kit setup

```bash
cd ~/iss-security-kit
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp config/lab.env.example config/lab.env
nano config/lab.env
python3 scripts/totp.py --selftest
```

The self test must print `ok` for all six RFC 6238 vectors. If it doesn't, stop, because the OTP numbers would be wrong.

Fill `lab.env` with the hosts, the test accounts and their TOTP secrets. To get a secret: log in as the MFA test user, and on the "Mobile Authenticator Setup" page click **Unable to scan?**. Copy the key shown into `MFA_TOTP_SECRET` and also add it to an authenticator app so the demo works by phone.

## 6. Order of a test session

| Step | Command | Output |
|---|---|---|
| 1 | `scripts/nmap/scan.sh <host>` | `evidence/nmap/<time>/` |
| 2 | `scripts/curl/http_checks.sh` | `evidence/curl/http-*.txt` |
| 3 | `python3 scripts/test_network.py` | `evidence/results/network-*.json` |
| 4 | `python3 scripts/test_rbac.py` | `evidence/results/rbac-*.json` |
| 5 | `scripts/curl/rbac_matrix.sh` | `evidence/curl/rbac-*.txt` |
| 6 | `python3 scripts/test_auth.py` | `evidence/results/auth-*.json` |
| 7 | `python3 scripts/test_tokens.py` | `evidence/results/tokens-*.json` |
| 8 | `scripts/curl/token_checks.sh` | `evidence/curl/tokens-*.txt` |
| 9 | `python3 scripts/test_recovery.py --include-expiry` | `evidence/results/recovery-*.json` |
| 10 | `python3 scripts/test_tokens.py` again after 5+ min | picks up the saved, now expired token for TOK-03 |
| 11 | `python3 scripts/report.py` | `evidence/results/comparison.md` |

`python3 scripts/run_all.py` runs steps 3, 4, 6, 7, 9 and 11 in one go.

Take screenshots while it runs (see `docs/06-evidence-checklist.md`). A terminal screenshot of each suite's summary line is good enough for the paper's appendix.

## 7. What each Nmap scan is for

| Scan | Command (inside `scan.sh`) | Why |
|---|---|---|
| Project ports | `nmap -Pn -sV -p 8080,5000,5001,8025 <host>` | confirms the four documented services and their versions |
| All TCP | `nmap -Pn -p- -T4 --open <host>` | finds ports nobody documented: database (5432/3306), Mailpit SMTP (1025), Keycloak management (9000), debug ports |
| HTTP scripts | `--script http-title,http-headers,http-methods,http-security-headers,http-cors` | headers, allowed methods and CORS from Nmap's point of view, cross-checked with curl |
| UDP top 20 | `sudo nmap -sU --top-ports 20 <host>` | optional, slow, needs root |

Record the result of the first two in `evidence/results/manual.csv` as NET-01 and NET-02, for example:

```
NET-01,"8080, 5000, 5001, 8025, 1025 open; nothing else",PASS,"1025 is Mailpit SMTP, documented"
```

## 8. If something goes wrong

- **Account locked**: brute-force detection may lock the test user after the rejected attempts. An admin unlocks it in Users > the user > "Brute force" or waits it out. Rerun with `--pause 5`.
- **"login form not found"**: wrong `KC_URL`/`REALM`, or the client's redirect URI doesn't match `TOKEN_REDIRECT_URI`. Open the printed URL in a browser to see Keycloak's error.
- **Token exchange 401 `unauthorized_client`**: the client is confidential and `TOKEN_CLIENT_SECRET` is missing, or ask for a separate public test client with PKCE.
- **Everything 401 in RBAC**: issuer mismatch (section 4) or the audience mapper for `security-api` is missing. `python3 scripts/get_token.py STD --claims` shows `iss` and `aud`.
- **Reset email never arrives**: realm SMTP must point at Mailpit (`mailpit:1025` inside Docker).
