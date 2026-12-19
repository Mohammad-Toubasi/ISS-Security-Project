#!/usr/bin/env bash
# Token tampering with curl: missing, malformed, bad signature, alg=none, wrong audience.
# usage: scripts/curl/token_checks.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
. config/lab.env
LOG=evidence/curl/tokens-$(date +%Y%m%d-%H%M%S).txt
mkdir -p evidence/curl
URL="$API_URL$EP_USER"

b64url() { base64 | tr '+/' '-_' | tr -d '=\n'; }

TOK=$(python3 scripts/get_token.py STD) || exit 1
IDT=$(python3 scripts/get_token.py STD --id) || exit 1
H=${TOK%%.*}; REST=${TOK#*.}; P=${REST%%.*}; S=${REST#*.}

# flip one char in the middle of the signature
i=$(( ${#S} / 2 )); c=${S:$i:1}; [ "$c" = "A" ] && n=B || n=A
BADSIG="$H.$P.${S:0:$i}$n${S:$((i+1))}"
NONE="$(printf '{"alg":"none","typ":"JWT"}' | b64url).$P."

hit() {  # label expected curl-args...
  local label=$1 want=$2; shift 2
  local got
  got=$(curl -sS -o /tmp/tok_body.$$ -w "%{http_code}" "$@" "$URL")
  printf "%-26s expected %s got %s  %s\n" "$label" "$want" "$got" "$([ "$got" = "$want" ] && echo PASS || echo FAIL)" | tee -a "$LOG"
  echo "    body: $(head -c 160 /tmp/tok_body.$$)" | tee -a "$LOG"
}

echo "# target $URL" | tee "$LOG"
hit "control (valid token)"   200 -H "Authorization: Bearer $TOK"
hit "missing token"           401
hit "malformed token"         401 -H "Authorization: Bearer not.a.jwt"
hit "tampered signature"      401 -H "Authorization: Bearer $BADSIG"
hit "alg=none"                401 -H "Authorization: Bearer $NONE"
hit "id token (wrong aud)"    401 -H "Authorization: Bearer $IDT"
hit "basic auth instead"      401 -u "$STD_USER:wrong"
rm -f /tmp/tok_body.$$
echo "saved $LOG"
