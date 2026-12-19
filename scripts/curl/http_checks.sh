#!/usr/bin/env bash
# Raw HTTP responses from each service, saved as evidence.
# usage: scripts/curl/http_checks.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
. config/lab.env
LOG=evidence/curl/http-$(date +%Y%m%d-%H%M%S).txt
mkdir -p evidence/curl
REALM_URL="$KC_URL/realms/$REALM"

run() {
  echo "\$ $*" | tee -a "$LOG"
  "$@" 2>&1 | tee -a "$LOG"
  echo | tee -a "$LOG"
}

echo "== headers ==" | tee -a "$LOG"
run curl -sS -I "$WEB_URL/"
run curl -sS -I "$REALM_URL/account"
run curl -sS -I "$API_URL$EP_USER"

echo "== oidc discovery / issuer ==" | tee -a "$LOG"
run curl -sS "$REALM_URL/.well-known/openid-configuration" -o /dev/null -w "%{http_code}\n"
curl -sS "$REALM_URL/.well-known/openid-configuration" | python3 -c \
  'import sys,json; d=json.load(sys.stdin); print("issuer:", d["issuer"])' | tee -a "$LOG"

echo "== admin console ==" | tee -a "$LOG"
run curl -sS -o /dev/null -w "%{http_code} %{redirect_url}\n" "$KC_URL/admin/master/console/"

echo "== methods ==" | tee -a "$LOG"
run curl -sS -o /dev/null -w "TRACE web %{http_code}\n" -X TRACE "$WEB_URL/"
run curl -sS -o /dev/null -w "TRACE api %{http_code}\n" -X TRACE "$API_URL$EP_USER"
run curl -sS -i -X OPTIONS "$API_URL$EP_USER"

echo "== cors, foreign origin ==" | tee -a "$LOG"
run curl -sS -i -X OPTIONS "$API_URL$EP_USER" \
  -H "Origin: https://attacker.invalid" \
  -H "Access-Control-Request-Method: GET" \
  -H "Access-Control-Request-Headers: authorization"

echo "== mailpit ==" | tee -a "$LOG"
run curl -sS -o /dev/null -w "%{http_code}\n" "$MAILPIT_URL/api/v1/info"

echo "saved $LOG"
