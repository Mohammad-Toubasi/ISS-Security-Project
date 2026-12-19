# Sentinel — ISS Security Project

Local academic prototype by Mohammad Toubasi, Saif Abu-hammour and Mohammad Khalaf, PSUT.

## Setup
Clone the private repository (access required). Copy `.env.example` to `.env`, configure local database and Keycloak admin passwords, and generate APP_SECRET with `python3 -c "import secrets; print(secrets.token_hex(32))"`. Start infrastructure with `docker compose up -d postgres keycloak mailpit` (check service names with `docker compose config --services`). Open Keycloak at http://localhost:8081, select ISS-Security, copy the security-web client secret into WEB_CLIENT_SECRET in `.env`, and create test accounts with one application role each (administrator, manager, standard_user). Enroll OTP for each account. Run `docker compose up -d --build`. Open Sentinel at http://localhost:5000. Mailpit: http://localhost:8025. API: http://localhost:5001. Keep `.env` private.

## Verification
The application handoff reports 34 passing synthetic tests. The role matrix has 12 expected decisions. Manual Keycloak checks and integrated HTTP checks are separate from synthetic tests. The 56-case live catalogue is not a completed pass count. See application/README.md and docs/ for test instructions; do not overwrite the existing application README.

## Limitations
Local HTTP, test mailbox, synthetic accounts and no production assurance. Complete remaining live boundary tests before making broader claims. Screenshots in the submission evidence folder are labeled by provenance; no authentication secrets are included intentionally.
