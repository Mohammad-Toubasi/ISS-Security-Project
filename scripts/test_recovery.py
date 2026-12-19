"""Password recovery tests (REC-01..11) using Keycloak's "Forgot Password?" flow and Mailpit.

python3 test_recovery.py                    # everything except the 5 minute expiry test
python3 test_recovery.py --include-expiry   # adds REC-04, about 6 extra minutes

This CHANGES the passwords of RECOVERY_USER and RECOVERY_MFA_USER.
New passwords are written to .state/passwords.json and used by later runs.
"""
import re
import time
import secrets
import argparse
from html import unescape

import requests

import lab

ap = argparse.ArgumentParser()
ap.add_argument("--include-expiry", action="store_true")
args = ap.parse_args()

cfg = lab.load_cfg()
lab.need(cfg, "MAILPIT_URL", "RECOVERY_USER", "RECOVERY_EMAIL", "UNREGISTERED_EMAIL")
rec = lab.Recorder("recovery", cfg)
MP = cfg["MAILPIT_URL"].rstrip("/")
CB = cfg["TOKEN_REDIRECT_URI"]
LINK_RE = re.compile(r'https?://[^\s"<>]+/login-actions/action-token\?[^\s"<>]+')


def new_pw():
    return "Rc" + secrets.token_hex(4) + "A!9" + secrets.token_urlsafe(6)


# ---- mailpit ----

def mail_ids(addr):
    r = requests.get(MP + "/api/v1/search", params={"query": f'to:"{addr}"', "limit": 50},
                     timeout=lab.TIMEOUT)
    r.raise_for_status()
    return {m["ID"] for m in r.json().get("messages") or []}


def wait_mail(addr, before, secs=30):
    end = time.time() + secs
    while time.time() < end:
        fresh = mail_ids(addr) - before
        if fresh:
            mid = sorted(fresh)[0]
            return requests.get(f"{MP}/api/v1/message/{mid}", timeout=lab.TIMEOUT).json()
        time.sleep(2)
    return None


def reset_link(msg):
    for body in (msg.get("Text") or "", msg.get("HTML") or ""):
        m = LINK_RE.search(body)
        if m:
            return unescape(m.group(0))
    return None


# ---- keycloak pages ----

def request_reset(email):
    s = requests.Session()
    start, _ = lab.auth_url(cfg)
    r = s.get(start, timeout=lab.TIMEOUT)
    links = [l for l in lab.parse(r.text).links if "reset-credentials" in l]
    if not links:
        raise RuntimeError("no Forgot Password link on the login page (enable it in realm settings)")
    r = s.get(requests.compat.urljoin(r.url, unescape(links[0])), timeout=lab.TIMEOUT)
    f = lab.find_form(r.text, "kc-reset-password-form", field="username")
    if not f:
        raise RuntimeError(f"reset form not found (HTTP {r.status_code})")
    data = dict(f["fields"])
    data["username"] = email
    t0 = time.time()
    r = s.post(requests.compat.urljoin(r.url, f["action"]), data=data, timeout=lab.TIMEOUT)
    return {"status": r.status_code, "messages": lab.messages(r.text), "ms": int((time.time() - t0) * 1000)}


def use_link(link, pw):
    """open the reset link in a fresh browser session and try to set pw"""
    s = requests.Session()
    out = {"form": False, "result": "", "messages": [], "code": None}
    r = lab._follow(s, s.get(link, allow_redirects=False, timeout=lab.TIMEOUT), CB)
    f = None
    for _ in range(4):
        f = lab.find_form(r.text, "kc-passwd-update-form", field="password-new")
        if f:
            break
        # "click here to proceed" style info pages
        nxt = [l for l in lab.parse(r.text).links if "login-actions" in l]
        if not nxt:
            break
        r = lab._follow(s, s.get(requests.compat.urljoin(r.url, unescape(nxt[0])),
                                 allow_redirects=False, timeout=lab.TIMEOUT), CB)
    if not f:
        out["messages"] = lab.messages(r.text)
        out["result"] = "no password form"
        return out
    out["form"] = True
    data = dict(f["fields"])
    data["password-new"] = pw
    data["password-confirm"] = pw
    act = requests.compat.urljoin(r.url, f["action"])
    r = lab._follow(s, s.post(act, data=data, allow_redirects=False, timeout=lab.TIMEOUT), CB)
    loc = r.headers.get("Location", "")
    if r.is_redirect and lab._is_callback(loc, CB):
        out["result"] = "logged in (redirected to app with code)" if "code=" in loc else "callback without code"
        out["code"] = "code=" in loc
    elif lab.find_form(r.text, "kc-otp-login-form", field="otp"):
        out["result"] = "OTP prompt"
    elif lab.find_form(r.text, "kc-passwd-update-form", field="password-new"):
        out["result"] = "password form again (rejected)"
    else:
        out["result"] = "info page"
    out["messages"] = lab.messages(r.text)
    return out


def roles(prefix):
    t = lab.tokens_for(cfg, prefix)
    return set(lab.claim_summary(t["access_token"])["roles"])


def fmt(o):
    m = "; ".join(o.get("messages", [])[:2])
    return o.get("result", "") + (f": {m}" if m else "")


def changed_ok(o):
    return o["form"] and o["result"] not in ("password form again (rejected)", "no password form")


# ---------------- account without MFA ----------------
user = cfg["RECOVERY_USER"]
old = lab.password(cfg, "RECOVERY")
before_roles = None
try:
    before_roles = roles("RECOVERY")
    print(f"{user} roles before: {sorted(before_roles)}")
except Exception as e:
    print(f"!! cannot log in as {user} before the test: {e}")

link = None
try:
    reg_before = mail_ids(cfg["RECOVERY_EMAIL"])
    unreg_before = mail_ids(cfg["UNREGISTERED_EMAIL"])
    r_unreg = request_reset(cfg["UNREGISTERED_EMAIL"])
    r_reg = request_reset(cfg["RECOVERY_EMAIL"])

    msg = wait_mail(cfg["RECOVERY_EMAIL"], reg_before)
    link = reset_link(msg) if msg else None
    if msg:
        rec.add("REC-01", f"email '{msg.get('Subject')}' received, link {'found' if link else 'NOT found'}",
                bool(link), evidence={"subject": msg.get("Subject"), "to": cfg["RECOVERY_EMAIL"]})
    else:
        rec.add("REC-01", "no email within 30 s", False)

    stray = mail_ids(cfg["UNREGISTERED_EMAIL"]) - unreg_before
    same = r_reg["status"] == r_unreg["status"] and r_reg["messages"] == r_unreg["messages"]
    actual = ("identical response" if same else "responses differ") + \
             (", email sent to unregistered address" if stray else ", no email for unregistered")
    rec.add("REC-02", actual, same and not stray,
            f"timing reg {r_reg['ms']} ms / unreg {r_unreg['ms']} ms",
            {"registered": r_reg, "unregistered": r_unreg})
except Exception as e:
    rec.missing(["REC-01", "REC-02"], e)

if link:
    pw = new_pw()
    o = use_link(link, pw)
    if changed_ok(o):
        lab.save_password(user, pw)
    rec.add("REC-03", fmt(o), changed_ok(o), evidence=o)

    pw2 = new_pw()
    o2 = use_link(link, pw2)
    if changed_ok(o2):
        lab.save_password(user, pw2)  # reuse worked, so this is the password now
    rec.add("REC-05", fmt(o2), not changed_ok(o2), evidence=o2)

    if changed_ok(o):
        r = lab.kc_login(cfg, user, old)
        rec.add("REC-06", r["status"] + (": " + "; ".join(r["messages"][:1]) if r["messages"] else ""),
                r["status"] != "accepted")
        r = lab.kc_login(cfg, user, lab.password(cfg, "RECOVERY"))
        rec.add("REC-07", r["status"], r["status"] == "accepted",
                "OTP was asked, is MFA off for this user?" if r["otp_prompt"] else "")
    else:
        for t in ("REC-06", "REC-07"):
            rec.not_run(t, "password was not changed in REC-03")
else:
    for t in ("REC-03", "REC-05", "REC-06", "REC-07"):
        rec.not_run(t, "no reset link")

after = {}
try:
    if before_roles is not None:
        after["RECOVERY"] = (before_roles, roles("RECOVERY"))
except Exception as e:
    print(f"!! roles after recovery for {user}: {e}")


# ---------------- account with MFA ----------------
if cfg.get("RECOVERY_MFA_USER") and cfg.get("RECOVERY_MFA_TOTP_SECRET"):
    muser = cfg["RECOVERY_MFA_USER"]
    msecret = cfg["RECOVERY_MFA_TOTP_SECRET"]
    mbefore = None
    try:
        mbefore = roles("RECOVERY_MFA")
        print(f"{muser} roles before: {sorted(mbefore)}")
    except Exception as e:
        print(f"!! cannot log in as {muser} before the test: {e}")
    try:
        ids = mail_ids(cfg["RECOVERY_MFA_EMAIL"])
        request_reset(cfg["RECOVERY_MFA_EMAIL"])
        msg = wait_mail(cfg["RECOVERY_MFA_EMAIL"], ids)
        mlink = reset_link(msg) if msg else None
        if not mlink:
            raise RuntimeError("no reset email for the MFA account")
        pw = new_pw()
        o = use_link(mlink, pw)
        if changed_ok(o):
            lab.save_password(muser, pw)
        bypass = o.get("code")
        rec.add("REC-11", fmt(o), not bypass,
                "reset finished with an app login and no OTP step" if bypass else "", o)

        r = lab.kc_login(cfg, muser, lab.password(cfg, "RECOVERY_MFA"), otp_code="")
        if r["status"] == "required_action":
            rec.add("REC-08", "required action: " + "; ".join(r["messages"][:1]), None,
                    "OTP may have been reset by the recovery flow, check 'Reset OTP' in the reset flow")
        else:
            rec.add("REC-08", ("OTP prompt, empty OTP -> " if r["otp_prompt"] else "no OTP prompt, ")
                    + r["status"], r["otp_prompt"] and r["status"] != "accepted")

        def code():
            c, code.ctr = lab.fresh_otp(cfg, muser, msecret)
            return c
        code.ctr = None
        r = lab.kc_login(cfg, muser, lab.password(cfg, "RECOVERY_MFA"), otp_code=code)
        if r["status"] == "accepted" and code.ctr is not None:
            lab.mark_used(muser, code.ctr)
        rec.add("REC-09", r["status"], r["status"] == "accepted")
        if mbefore is not None:
            after["RECOVERY_MFA"] = (mbefore, roles("RECOVERY_MFA"))
    except Exception as e:
        rec.missing(["REC-11", "REC-08", "REC-09"], e)
else:
    for t in ("REC-08", "REC-09", "REC-11"):
        rec.not_run(t, "RECOVERY_MFA_USER / RECOVERY_MFA_TOTP_SECRET not set")

if after:
    bits, ok = [], True
    for prefix, (b, a) in after.items():
        bits.append(f"{cfg[prefix + '_USER']}: {sorted(b)} -> {sorted(a)}")
        want = cfg.get(prefix + "_ROLE")
        ok = ok and a == b and (not want or want in a)
    rec.add("REC-10", " | ".join(bits), ok)
else:
    rec.not_run("REC-10", "could not read roles before/after")


# ---------------- expiry (slow) ----------------
if args.include_expiry:
    try:
        ids = mail_ids(cfg["RECOVERY_EMAIL"])
        request_reset(cfg["RECOVERY_EMAIL"])
        msg = wait_mail(cfg["RECOVERY_EMAIL"], ids)
        xlink = reset_link(msg) if msg else None
        if not xlink:
            raise RuntimeError("no reset email for the expiry test")
        wait = int(cfg.get("RESET_LINK_LIFESPAN", 300)) + 20
        print(f"   link received, waiting {wait}s for it to expire")
        time.sleep(wait)
        pw = new_pw()
        o = use_link(xlink, pw)
        if changed_ok(o):
            lab.save_password(user, pw)
        note = "form was shown, check whether submit was refused" if o["form"] else ""
        rec.add("REC-04", fmt(o), not changed_ok(o), note, o)
    except Exception as e:
        rec.error("REC-04", e)
else:
    rec.not_run("REC-04", "slow test, rerun with --include-expiry")

rec.rows.sort(key=lambda r: int(r["id"].split("-")[1]))
rec.save()
