#!/usr/bin/env bash
# The 12 role decisions with plain curl. Tokens come from scripts/get_token.py.
# usage: scripts/curl/rbac_matrix.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
. config/lab.env
LOG=evidence/curl/rbac-$(date +%Y%m%d-%H%M%S).txt
mkdir -p evidence/curl

echo "getting tokens..."
ADMIN_TOKEN=$(python3 scripts/get_token.py ADMIN) || exit 1
MANAGER_TOKEN=$(python3 scripts/get_token.py MANAGER) || exit 1
STD_TOKEN=$(python3 scripts/get_token.py STD) || exit 1

check() {   # role token endpoint expected
  local role=$1 tok=$2 ep=$3 want=$4 got auth=()
  [ -n "$tok" ] && auth=(-H "Authorization: Bearer $tok")
  got=$(curl -sS -o /tmp/rbac_body.$$ -w "%{http_code}" "${auth[@]}" "$API_URL$ep")
  local res=PASS
  [ "$got" = "$want" ] || res=FAIL
  printf "%-14s %-18s expected %s got %s  %s\n" "$role" "$ep" "$want" "$got" "$res" | tee -a "$LOG"
  if [ "$got" != "200" ]; then
    echo "    body: $(head -c 160 /tmp/rbac_body.$$)" | tee -a "$LOG"
  fi
}

echo "# curl -H 'Authorization: Bearer <token>' $API_URL<endpoint>" | tee "$LOG"
check administrator "$ADMIN_TOKEN"   "$EP_ADMIN"   200
check administrator "$ADMIN_TOKEN"   "$EP_MANAGER" 403
check administrator "$ADMIN_TOKEN"   "$EP_USER"    403
check manager       "$MANAGER_TOKEN" "$EP_ADMIN"   403
check manager       "$MANAGER_TOKEN" "$EP_MANAGER" 200
check manager       "$MANAGER_TOKEN" "$EP_USER"    403
check standard_user "$STD_TOKEN"     "$EP_ADMIN"   403
check standard_user "$STD_TOKEN"     "$EP_MANAGER" 403
check standard_user "$STD_TOKEN"     "$EP_USER"    200
check anonymous     ""               "$EP_ADMIN"   401
check anonymous     ""               "$EP_MANAGER" 401
check anonymous     ""               "$EP_USER"    401
rm -f /tmp/rbac_body.$$
echo "saved $LOG"
