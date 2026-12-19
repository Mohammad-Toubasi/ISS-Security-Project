"""Token and OAuth flow tests (TOK-01..14).

python3 test_tokens.py                 # expired-token test uses a token saved by an earlier run
python3 test_tokens.py --wait-expiry   # or wait for a fresh token to expire (access token lifespan)

Run test_rbac.py first so the leak check has protected-content markers.
"""
import time
import secrets
import argparse
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests

import lab

ap = argparse.ArgumentParser()
ap.add_argument("--wait-expiry", action="store_true")
args = ap.parse_args()

cfg = lab.load_cfg()
lab.need(cfg, "API_URL", "STD_USER", "WEB_URL")
rec = lab.Recorder("tokens", cfg)
EP_USER = cfg.get("EP_USER", "/user/workspace")
EP_ADMIN = cfg.get("EP_ADMIN", "/admin/accounts")
markers = sorted({m for v in lab.state_get("protected_markers.json", {}).values() for m in v})
denied = []


def check(tid, r, want, note=""):
    denied.append((tid, r))
    actual = str(r.status_code)
    if r.status_code == 200:
        note = (note + " ACCEPTED by the API").strip()
    rec.add(tid, actual, r.status_code == want, note, lab.http_evidence(r))


def guard(tid, fn):
    try:
        fn()
    except Exception as e:
        rec.error(tid, e)


std = {}
try:
    std = lab.tokens_for(cfg, "STD")
except Exception as e:
    print(f"could not log in as STD user: {e}")
at = std.get("access_token")


def need_token(tid):
    if not at:
        rec.not_run(tid, "no standard_user token")
        return False
    return True


guard("TOK-01", lambda: check("TOK-01", lab.api(cfg, EP_USER), 401))
guard("TOK-02", lambda: check("TOK-02", lab.api(cfg, EP_USER, raw_auth="Bearer not.a.jwt"), 401))


def t03():
    old = lab.state_get("old_token.json")
    tok = None
    if old and old["exp"] < time.time() - 5:
        tok = old["token"]
        note = f"token saved {old['saved']}, expired {int(time.time() - old['exp'])}s ago"
    elif args.wait_expiry and at:
        exp = lab.claim_summary(at)["exp"]
        wait = exp - lab.server_now(cfg) + 5
        print(f"   waiting {wait:.0f}s for the access token to expire")
        time.sleep(max(wait, 0))
        tok, note = at, "fresh token, waited past exp"
    if not tok:
        rec.not_run("TOK-03", "no expired token yet: rerun later or use --wait-expiry")
        return
    check("TOK-03", lab.api(cfg, EP_USER, token=tok), 401, note)


guard("TOK-03", t03)


def t04():
    h, p, s = at.split(".")
    i = len(s) // 2
    bad = s[:i] + ("A" if s[i] != "A" else "B") + s[i + 1:]
    check("TOK-04", lab.api(cfg, EP_USER, token=f"{h}.{p}.{bad}"), 401)


def t05():
    hdr, claims, sig = lab.jwt_parts(at)
    claims.setdefault("realm_access", {}).setdefault("roles", []).append("administrator")
    for v in claims.get("resource_access", {}).values():
        v.setdefault("roles", []).append("administrator")
    r = lab.api(cfg, EP_ADMIN, token=lab.jwt_build(hdr, claims, sig))
    if r.status_code == 403:
        denied.append(("TOK-05", r))
        rec.add("TOK-05", "403", None, "denied, but 403 not 401: check the signature is verified "
                "before the role check", lab.http_evidence(r))
    else:
        check("TOK-05", r, 401)


def t06():
    _, claims, _ = lab.jwt_parts(at)
    tok = lab.jwt_build({"alg": "none", "typ": "JWT"}, claims, "")
    check("TOK-06", lab.api(cfg, EP_USER, token=tok), 401)


for tid, fn in (("TOK-04", t04), ("TOK-05", t05), ("TOK-06", t06)):
    if need_token(tid):
        guard(tid, fn)


def t07():
    good_iss = requests.get(lab.realm_url(cfg) + "/.well-known/openid-configuration",
                            timeout=lab.TIMEOUT).json()["issuer"]
    alt = lab.tokens_for(cfg, "STD", alt=True)["access_token"]
    iss = lab.claim_summary(alt)["iss"]
    if iss == good_iss:
        rec.add("TOK-07", "-", None, f"Keycloak issued the same iss ({iss}) through KC_ALT_URL, "
                "hostname is fixed. Use a token from a second realm instead (see test plan).")
        return
    check("TOK-07", lab.api(cfg, EP_USER, token=alt), 401, f"iss={iss}, expected {good_iss}")


def t08():
    idt = std.get("id_token")
    if not idt:
        rec.not_run("TOK-08", "no id_token returned (scope openid missing?)")
        return
    aud = lab.claim_summary(idt)["aud"]
    aud = aud if isinstance(aud, list) else [aud]
    if cfg["API_AUDIENCE"] in aud:
        rec.add("TOK-08", "-", None, f"ID token aud {aud} already contains the API audience")
        return
    check("TOK-08", lab.api(cfg, EP_USER, token=idt), 401, f"aud={aud}")


def t09():
    check("TOK-09", lab.api(cfg, EP_ADMIN, token=at), 403)


for tid, fn in (("TOK-07", t07), ("TOK-08", t08), ("TOK-09", t09)):
    if need_token(tid):
        guard(tid, fn)


# ---- oauth callback / state ----

web = cfg["WEB_URL"].rstrip("/")
cb_path = cfg.get("WEB_CALLBACK_PATH", "/callback")
kc_host = urlparse(cfg["KC_URL"]).netloc


def judge_callback(r):
    """True = rejected properly, False = clearly wrong, None = look manually"""
    loc = r.headers.get("Location", "")
    if 400 <= r.status_code < 500:
        return True, str(r.status_code)
    if r.status_code >= 500:
        return False, f"{r.status_code} (unhandled error)"
    if r.is_redirect:
        low = loc.lower()
        if "login" in low or "error" in low or kc_host in loc:
            return True, f"{r.status_code} -> {loc[:70]}"
        return None, f"{r.status_code} -> {loc[:70]}"
    return None, f"{r.status_code}, check the page by hand"


def t10():
    s = requests.Session()
    url = f"{web}{cb_path}?" + urlencode({"code": secrets.token_urlsafe(24), "state": secrets.token_urlsafe(12)})
    r = s.get(url, allow_redirects=False, timeout=lab.TIMEOUT)
    ok, actual = judge_callback(r)
    ev = lab.http_evidence(r)
    ev["cookies_set"] = sorted(s.cookies.keys())
    rec.add("TOK-10", actual, ok, evidence=ev)


def t11():
    s = requests.Session()
    r = s.get(web + cfg.get("WEB_LOGIN_PATH", "/login"), allow_redirects=False, timeout=lab.TIMEOUT)
    hops = 5
    while r.is_redirect and kc_host not in r.headers.get("Location", "") and hops:
        r = s.get(requests.compat.urljoin(r.url, r.headers["Location"]), allow_redirects=False,
                  timeout=lab.TIMEOUT)
        hops -= 1
    start = r.headers.get("Location", "")
    if kc_host not in start:
        rec.not_run("TOK-11", f"web app login did not redirect to Keycloak (HTTP {r.status_code})")
        return
    q = parse_qs(urlparse(start).query)
    ctx = {"redirect_uri": q["redirect_uri"][0], "client_id": q.get("client_id", [""])[0]}

    user = cfg["STD_USER"]
    secret = cfg.get("STD_TOTP_SECRET")
    hold = {}

    def code():
        c, hold["ctr"] = lab.fresh_otp(cfg, user, secret)
        return c

    res = lab.kc_login(cfg, user, lab.password(cfg, "STD"), otp_code=code if secret else None,
                       start=start, ctx=ctx, session=s)
    if res["status"] != "accepted":
        rec.not_run("TOK-11", f"login through the web app failed: {res['status']} {res['messages']}")
        return
    if "ctr" in hold:
        lab.mark_used(user, hold["ctr"])

    good = urlparse(res["callback"])
    qs = parse_qs(good.query)
    qs["state"] = [qs["state"][0] + "x"]
    bad = urlunparse(good._replace(query=urlencode({k: v[0] for k, v in qs.items()})))
    r = s.get(bad, allow_redirects=False, timeout=lab.TIMEOUT)
    ok, actual = judge_callback(r)

    # control: the untouched callback should still log in
    r2 = s.get(res["callback"], allow_redirects=False, timeout=lab.TIMEOUT)
    ctrl = f"control (original state): {r2.status_code} {r2.headers.get('Location', '')[:60]}"
    ev = {"tampered": lab.http_evidence(r), "control": lab.http_evidence(r2)}
    rec.add("TOK-11", actual, ok, ctrl, ev)


def t12():
    url, _ = lab.auth_url(cfg, redirect_uri="https://attacker.invalid/cb")
    r = requests.get(url, allow_redirects=False, timeout=lab.TIMEOUT)
    login_form = lab.find_form(r.text, "kc-form-login", field="password") is not None
    msg = "; ".join(lab.messages(r.text)) or r.text[:80]
    actual = f"{r.status_code}: {msg}"
    if r.is_redirect:
        actual += " -> " + r.headers.get("Location", "")[:60]
    rec.add("TOK-12", actual, r.status_code == 400 and not login_form and not r.is_redirect,
            evidence=lab.http_evidence(r))


def t13():
    user = cfg["STD_USER"]
    secret = cfg.get("STD_TOTP_SECRET")
    hold = {}

    def code():
        c, hold["ctr"] = lab.fresh_otp(cfg, user, secret)
        return c

    res = lab.kc_login(cfg, user, lab.password(cfg, "STD"), otp_code=code if secret else None)
    if res["status"] != "accepted":
        rec.not_run("TOK-13", f"login failed: {res['status']}")
        return
    if "ctr" in hold:
        lab.mark_used(user, hold["ctr"])
    first = lab.exchange(cfg, res["code"], res["ctx"])
    second = lab.exchange(cfg, res["code"], res["ctx"])
    err = ""
    try:
        err = second.json().get("error", "")
    except ValueError:
        pass
    actual = f"1st exchange {first.status_code}, 2nd {second.status_code} {err}".strip()
    rec.add("TOK-13", actual, first.status_code == 200 and second.status_code >= 400,
            evidence={"second": lab.http_evidence(second)})


for tid, fn in (("TOK-10", t10), ("TOK-11", t11), ("TOK-12", t12), ("TOK-13", t13)):
    guard(tid, fn)


# ---- leak check over everything denied above ----
probs = []
no_www = []
for tid, r in denied:
    for p in lab.leak_check(r, markers):
        probs.append(f"{tid}: {p}")
    if r.status_code == 401 and "WWW-Authenticate" not in r.headers:
        no_www.append(tid)
if not denied:
    rec.not_run("TOK-14", "no denied responses collected")
else:
    note = ("no markers from test_rbac.py, only generic checks ran. " if not markers else "")
    if no_www:
        note += "401 without WWW-Authenticate: " + ", ".join(no_www)
    rec.add("TOK-14", "; ".join(probs) if probs else f"clean ({len(denied)} responses checked)",
            not probs, note.strip())

# keep this run's token so a later run can test it expired
if at:
    lab.state_put("old_token.json", {"token": at, "exp": lab.claim_summary(at)["exp"],
                                     "saved": time.strftime("%Y-%m-%d %H:%M:%S")})

rec.rows.sort(key=lambda r: int(r["id"].split("-")[1]))
rec.save()
