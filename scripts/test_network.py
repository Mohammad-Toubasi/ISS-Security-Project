"""HTTP-level exposure checks (NET-03..09). NET-01/02 come from nmap/scan.sh.

python3 test_network.py
"""
from urllib.parse import urlparse

import requests

import lab

cfg = lab.load_cfg()
rec = lab.Recorder("network", cfg)
T = lab.TIMEOUT
kc = cfg["KC_URL"].rstrip("/")
services = {
    "keycloak": lab.realm_url(cfg) + "/account",
    "web": cfg["WEB_URL"].rstrip("/") + "/",
    "api": cfg["API_URL"].rstrip("/") + cfg.get("EP_USER", "/user/workspace"),
}


def get(url, **kw):
    kw.setdefault("timeout", T)
    kw.setdefault("allow_redirects", False)
    return requests.request(kw.pop("method", "GET"), url, **kw)


# NET-03 admin console
try:
    r = get(kc + "/admin/master/console/")
    rec.info("NET-03", f"{r.status_code} from {urlparse(kc).netloc}",
             "reachable from the tester machine" if r.status_code < 400 else "",
             lab.http_evidence(r, 120))
except Exception as e:
    rec.error("NET-03", e)

# NET-04 security headers
WANT = ["X-Content-Type-Options", "Content-Security-Policy", "Referrer-Policy"]
missing, ev = {}, {}
for nm, url in services.items():
    try:
        r = get(url)
        h = r.headers
        miss = [x for x in WANT if x not in h]
        csp = h.get("Content-Security-Policy", "")
        if "X-Frame-Options" not in h and "frame-ancestors" not in csp:
            miss.append("X-Frame-Options/frame-ancestors")
        if url.startswith("https") and "Strict-Transport-Security" not in h:
            miss.append("Strict-Transport-Security")
        missing[nm] = miss
        ev[nm] = {k: v for k, v in h.items() if k.lower().startswith(("x-", "content-security", "referrer",
                                                                     "strict-transport", "server"))}
    except Exception as e:
        missing[nm] = [f"unreachable: {type(e).__name__}"]
down = [k for k, v in missing.items() if any(x.startswith("unreachable") for x in v)]
if missing:
    actual = "; ".join(f"{k}: " + (", ".join(v) if v else "all present") for k, v in missing.items())
    # api returns json, so framing headers matter less there
    ok = not missing.get("web") and not missing.get("keycloak")
    if down:
        ok = None
    rec.add("NET-04", "missing -> " + actual, ok, "unreachable: " + ", ".join(down) if down else "", ev)

# NET-05 TRACE
res = []
bad = False
errs = 0
for nm, url in services.items():
    try:
        r = get(url, method="TRACE", headers={"X-Trace-Probe": "iss-kit"})
        echoed = "iss-kit" in r.text
        bad = bad or (r.status_code == 200 and echoed)
        res.append(f"{nm} {r.status_code}" + (" (echoed)" if echoed else ""))
    except Exception as e:
        errs += 1
        res.append(f"{nm} error {type(e).__name__}")
rec.add("NET-05", ", ".join(res), False if bad else (None if errs else True))

# NET-06 CORS
evil = "https://attacker.invalid"
try:
    r = get(services["api"], method="OPTIONS",
            headers={"Origin": evil, "Access-Control-Request-Method": "GET",
                     "Access-Control-Request-Headers": "authorization"})
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    cred = r.headers.get("Access-Control-Allow-Credentials", "")
    actual = f"preflight {r.status_code}, ACAO='{acao or '-'}', credentials='{cred or '-'}'"
    if acao == evil:
        rec.add("NET-06", actual, False, "foreign origin reflected", lab.http_evidence(r))
    elif acao == "*":
        rec.add("NET-06", actual, None, "wildcard origin, acceptable only for public data",
                lab.http_evidence(r))
    else:
        rec.add("NET-06", actual, True, evidence=lab.http_evidence(r))
except Exception as e:
    rec.error("NET-06", e)

# NET-07 mailpit
try:
    r = get(cfg["MAILPIT_URL"].rstrip("/") + "/api/v1/info")
    rec.info("NET-07", f"{r.status_code}, reachable without login" if r.status_code == 200 else str(r.status_code),
             "fine for the lab, never expose a real mail catcher")
except Exception as e:
    rec.info("NET-07", f"not reachable ({type(e).__name__})")

# NET-08 transport
schemes = {k: urlparse(cfg[k]).scheme for k in ("KC_URL", "WEB_URL", "API_URL", "MAILPIT_URL")}
plain = [k for k, v in schemes.items() if v != "https"]
rec.info("NET-08", ", ".join(f"{k}={v}" for k, v in schemes.items()),
         "plain HTTP: tokens and passwords travel unencrypted on the lab network" if plain else "")

# NET-09 issuer
try:
    want = lab.realm_url(cfg)
    iss = get(want + "/.well-known/openid-configuration").json()["issuer"]
    note = ""
    try:
        alt_iss = get(lab.realm_url(cfg, alt=True) + "/.well-known/openid-configuration").json()["issuer"]
        note = "alt URL gives a different issuer (hostname not fixed)" if alt_iss != iss else \
               "alt URL gives the same issuer (hostname fixed)"
    except Exception:
        pass
    rec.add("NET-09", iss, iss == want, note)
except Exception as e:
    rec.error("NET-09", e)

rec.save()
