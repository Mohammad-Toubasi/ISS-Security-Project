"""Password + TOTP login tests (AUTH-01..10) against the real Keycloak browser flow.

python3 test_auth.py [--pause 2]

Needs NOMFA_* and MFA_* (with MFA_TOTP_SECRET) in config/lab.env.
Takes about 2 minutes because the window tests wait for a clean time step.
"""
import time
import argparse

import lab

ap = argparse.ArgumentParser()
ap.add_argument("--pause", type=float, default=1.0, help="seconds between attempts")
args = ap.parse_args()

cfg = lab.load_cfg()
lab.need(cfg, "KC_URL", "REALM", "NOMFA_USER", "MFA_USER", "MFA_TOTP_SECRET")
rec = lab.Recorder("auth", cfg)

off = lab.clock_offset(cfg)
print(f"clock offset vs Keycloak: {off:+.1f}s, period {lab.step(cfg)}s\n")

nomfa, nomfa_pw = cfg["NOMFA_USER"], lab.password(cfg, "NOMFA")
mfa, mfa_pw = cfg["MFA_USER"], lab.password(cfg, "MFA")
secret = cfg["MFA_TOTP_SECRET"]


def say(res):
    if res["status"] == "accepted":
        s = "Accepted (auth code issued)"
    elif res["status"] == "otp_required":
        s = "OTP prompt shown"
    else:
        s = res["status"].replace("_", " ").capitalize()
    if res["messages"]:
        s += ": " + "; ".join(res["messages"][:2])
    low = " ".join(res["messages"]).lower()
    if "disabled" in low or "locked" in low or "temporarily" in low:
        s += " [account lockout?]"
    return s


def ev(res, ctr=None):
    e = {"status": res["status"], "otp_prompt": res["otp_prompt"], "messages": res["messages"]}
    if ctr is not None:
        e["server_counter"] = ctr
    return e


def run(tid, fn):
    try:
        fn()
    except Exception as e:
        rec.error(tid, e)
    time.sleep(args.pause)


def t01():
    res = lab.kc_login(cfg, nomfa, nomfa_pw, otp_code=None)
    note = "OTP was requested, check MFA is really off for this user" if res["otp_prompt"] else ""
    rec.add("AUTH-01", say(res), res["status"] == "accepted", note, ev(res))


def t04():
    res = lab.kc_login(cfg, nomfa, nomfa_pw + "x9!", otp_code=None)
    rec.add("AUTH-04", say(res), res["status"] != "accepted", evidence=ev(res))


def t02():
    # password ok, then the OTP step is submitted empty
    res = lab.kc_login(cfg, mfa, mfa_pw, otp_code="")
    if not res["otp_prompt"]:
        rec.add("AUTH-02", "No OTP prompt. " + say(res), False,
                "user should have OTP configured", ev(res))
        return
    rec.add("AUTH-02", "OTP prompt shown, empty OTP -> " + say(res),
            res["status"] != "accepted", evidence=ev(res))


used = {}


def t03_t10():
    lab.wait_margin(cfg, 15)
    c = lab.counter(cfg)
    code = lab.otp(cfg, secret, c)
    res = lab.kc_login(cfg, mfa, mfa_pw, otp_code=code)
    if res["status"] == "accepted":
        lab.mark_used(mfa, c)
    rec.add("AUTH-03", say(res), res["status"] == "accepted", evidence=ev(res, c))
    used["ctr"] = c
    time.sleep(args.pause)

    # same code, new login, same time step
    res2 = lab.kc_login(cfg, mfa, mfa_pw, otp_code=code)
    c2 = lab.counter(cfg)
    note = "" if c2 == c else "time step changed during the test, rerun"
    if res["status"] != "accepted":
        note = "AUTH-03 did not succeed, so this reuse result proves nothing"
        rec.add("AUTH-10", say(res2), None, note, ev(res2, c2))
    else:
        rec.add("AUTH-10", say(res2), res2["status"] != "accepted", note, ev(res2, c2))


WINDOW = [("AUTH-05", -2, False), ("AUTH-06", -1, True), ("AUTH-07", 0, True),
          ("AUTH-08", 1, True), ("AUTH-09", 2, False)]


def window():
    # start two steps after the last used code so T-1 and T-2 were never spent
    last = max(used.get("ctr", -1), lab.state_get("otp_used.json", {}).get(mfa, -1))
    p = lab.step(cfg)
    while lab.counter(cfg) < last + 3:
        left = p - lab.server_now(cfg) % p
        print(f"   waiting {left:.0f}s so T-2..T+2 are unused codes")
        time.sleep(left + 0.5)
    for tid, d, should in WINDOW:
        lab.wait_margin(cfg, 6)
        sent = {}

        def code():
            sent["ctr"] = lab.counter(cfg)
            return lab.otp(cfg, secret, sent["ctr"] + d)

        try:
            res = lab.kc_login(cfg, mfa, mfa_pw, otp_code=code)
        except Exception as e:
            rec.error(tid, e)
            continue
        acc = res["status"] == "accepted"
        if acc:
            lab.mark_used(mfa, sent["ctr"] + d)
        if not res["otp_prompt"]:
            rec.add(tid, say(res), None, "never reached the OTP step", ev(res))
        else:
            rec.add(tid, f"T{d:+d}: " + say(res), acc == should, evidence=ev(res, sent.get("ctr")))
        time.sleep(args.pause)


run("AUTH-01", t01)
run("AUTH-04", t04)
run("AUTH-02", t02)
run("AUTH-03", t03_t10)
run("AUTH-05", window)

# report in catalogue order
rec.rows.sort(key=lambda r: r["id"])
rec.save()
