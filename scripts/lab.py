"""Shared helpers for the live tests: config, Keycloak login, tokens, results."""
import os
import re
import sys
import json
import time
import base64
import hashlib
import secrets
import datetime
from html import unescape
from html.parser import HTMLParser
from email.utils import parsedate_to_datetime
from urllib.parse import urlencode, urlparse, parse_qs, urljoin

import requests

import catalogue
from totp import totp_at

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(KIT, ".state")
RESULTS = os.path.join(KIT, "evidence", "results")
TIMEOUT = 10


# ---------- config / state ----------

def load_cfg(path=None):
    path = path or os.environ.get("LAB_ENV") or os.path.join(KIT, "config", "lab.env")
    if not os.path.exists(path):
        sys.exit(f"config not found: {path}\ncopy config/lab.env.example to config/lab.env first")
    cfg = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip().strip("'").strip('"')
    for k in cfg:
        if k in os.environ:
            cfg[k] = os.environ[k]
    return cfg


def state_get(name, default=None):
    p = os.path.join(STATE, name)
    if not os.path.exists(p):
        return default
    with open(p) as f:
        return json.load(f)


def state_put(name, obj):
    os.makedirs(STATE, exist_ok=True)
    with open(os.path.join(STATE, name), "w") as f:
        json.dump(obj, f, indent=2)


def password(cfg, prefix):
    # recovery tests rotate passwords, so the saved one wins
    saved = state_get("passwords.json", {})
    user = cfg[prefix + "_USER"]
    return saved.get(user) or cfg.get(prefix + "_PASSWORD", "")


def save_password(user, pw):
    saved = state_get("passwords.json", {})
    saved[user] = pw
    state_put("passwords.json", saved)


def need(cfg, *keys):
    missing = [k for k in keys if not cfg.get(k)]
    if missing:
        sys.exit("missing in lab.env: " + ", ".join(missing))


# ---------- clock ----------

def clock_offset(cfg):
    """server minus local, in seconds. Date header only has 1 s resolution."""
    if "_offset" in cfg:
        return cfg["_offset"]
    if cfg.get("CLOCK_OFFSET"):
        cfg["_offset"] = float(cfg["CLOCK_OFFSET"])
        return cfg["_offset"]
    samples = []
    for _ in range(3):
        t0 = time.time()
        r = requests.get(realm_url(cfg) + "/.well-known/openid-configuration", timeout=TIMEOUT)
        t1 = time.time()
        if "Date" in r.headers:
            srv = parsedate_to_datetime(r.headers["Date"]).timestamp() + 0.5
            samples.append(srv - (t0 + t1) / 2)
    off = sorted(samples)[len(samples) // 2] if samples else 0.0
    if abs(off) > 2:
        print(f"!! clock differs from Keycloak by {off:+.1f}s, sync the VM clock (see Kali guide)")
    cfg["_offset"] = off
    return off


def server_now(cfg):
    return time.time() + clock_offset(cfg)


def step(cfg):
    return int(cfg.get("TOTP_PERIOD", 30))


def counter(cfg):
    return int(server_now(cfg) // step(cfg))


def wait_margin(cfg, need_s=12):
    """make sure at least need_s seconds are left in the current time step"""
    p = step(cfg)
    left = p - (server_now(cfg) % p)
    if left < need_s:
        print(f"   waiting {left:.0f}s for the next time step")
        time.sleep(left + 0.5)


def otp(cfg, secret, ctr):
    return totp_at(secret, ctr, int(cfg.get("TOTP_DIGITS", 6)), cfg.get("TOTP_ALGO", "SHA1"))


def mark_used(user, ctr):
    used = state_get("otp_used.json", {})
    used[user] = max(ctr, used.get(user, -1))
    state_put("otp_used.json", used)


def fresh_otp(cfg, user, secret):
    """current code that this kit hasn't already spent for the user"""
    last = state_get("otp_used.json", {}).get(user, -1)
    c = counter(cfg)
    if c <= last:
        p = step(cfg)
        wait = (last + 1) * p - server_now(cfg) + 0.5
        print(f"   OTP for {user} already used this step, waiting {wait:.0f}s")
        time.sleep(max(wait, 0))
        c = counter(cfg)
    return otp(cfg, secret, c), c


# ---------- html ----------

class Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.links = []
        self.cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.cur = {"id": a.get("id") or "", "action": a.get("action") or "", "fields": {}}
            self.forms.append(self.cur)
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "input" and self.cur is not None and a.get("name"):
            t = (a.get("type") or "text").lower()
            nm = a["name"]
            if t == "submit" and nm != "login":
                return  # skip cancel buttons
            if t in ("radio", "checkbox"):
                if "checked" in a:
                    self.cur["fields"][nm] = a.get("value") or "on"
                elif t == "radio":
                    self.cur["fields"].setdefault(nm, a.get("value") or "")
                return
            self.cur["fields"][nm] = a.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "form":
            self.cur = None


def parse(html):
    p = Forms()
    p.feed(html or "")
    return p


MSG_RE = re.compile(
    r'<(span|div|p|h1)\b[^>]*(?:id="(?:input-error[\w-]*|kc-page-title|kc-error-message|kc-info-message)"'
    r'|class="[^"]*(?:kc-feedback-text|instruction)[^"]*")[^>]*>(.*?)</\1>', re.S)


def messages(html):
    out = []
    for m in MSG_RE.finditer(html or ""):
        txt = " ".join(unescape(re.sub(r"<[^>]+>", " ", m.group(2))).split())
        if txt and txt not in out:
            out.append(txt)
    return out


def find_form(html, *ids, field=None):
    for f in parse(html).forms:
        if f["id"] in ids or (field and field in f["fields"]):
            return f
    return None


# ---------- keycloak ----------

def realm_url(cfg, alt=False):
    base = cfg["KC_ALT_URL"] if alt else cfg["KC_URL"]
    return f"{base.rstrip('/')}/realms/{cfg['REALM']}"


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def auth_url(cfg, alt=False, redirect_uri=None, client_id=None):
    verifier = b64url(secrets.token_bytes(32))
    ctx = {
        "client_id": client_id or cfg["TOKEN_CLIENT_ID"],
        "redirect_uri": redirect_uri or cfg["TOKEN_REDIRECT_URI"],
        "state": secrets.token_urlsafe(16),
        "verifier": verifier,
        "alt": alt,
    }
    q = {
        "response_type": "code",
        "client_id": ctx["client_id"],
        "redirect_uri": ctx["redirect_uri"],
        "scope": "openid",
        "state": ctx["state"],
        "nonce": secrets.token_urlsafe(12),
        "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest()),
        "code_challenge_method": "S256",
    }
    return realm_url(cfg, alt) + "/protocol/openid-connect/auth?" + urlencode(q), ctx


def _is_callback(loc, redirect_uri):
    if not loc:
        return False
    a, b = urlparse(loc), urlparse(redirect_uri)
    return (a.scheme, a.netloc, a.path) == (b.scheme, b.netloc, b.path)


def _follow(s, r, redirect_uri, hops=6):
    # follow redirects that stay inside keycloak, stop at the app callback
    while r.is_redirect and hops:
        loc = r.headers.get("Location", "")
        if _is_callback(loc, redirect_uri):
            break
        r = s.get(urljoin(r.url, loc), allow_redirects=False, timeout=TIMEOUT)
        hops -= 1
    return r


def _outcome(out, r, redirect_uri):
    loc = r.headers.get("Location", "")
    if r.is_redirect and _is_callback(loc, redirect_uri):
        q = parse_qs(urlparse(loc).query)
        out["callback"] = loc
        if "code" in q:
            out["status"] = "accepted"
            out["code"] = q["code"][0]
            out["state"] = q.get("state", [""])[0]
        else:
            out["status"] = "rejected"
            out["messages"].append("callback error: " + q.get("error", ["?"])[0])
        return True
    return False


def kc_login(cfg, user, pw, otp_code=None, start=None, ctx=None, session=None, alt=False):
    """Drive the Keycloak browser login form like a user would.

    otp_code: None = stop at the OTP prompt, "" = submit it empty,
              str or callable = submit that code.
    start/ctx let the caller begin from its own authorization URL (web app flow).
    Returns dict with status accepted / otp_required / rejected / required_action / error.
    """
    s = session or requests.Session()
    if start is None:
        start, ctx = auth_url(cfg, alt=alt)
    redirect_uri = ctx["redirect_uri"]
    out = {"status": "error", "messages": [], "code": None, "ctx": ctx, "session": s, "otp_prompt": False}

    try:
        r = s.get(start, timeout=TIMEOUT)
        form = find_form(r.text, "kc-form-login", field="password")
        if not form:
            out["messages"] = [f"login form not found (HTTP {r.status_code})"] + messages(r.text)
            out["html"] = r.text
            return out
        data = dict(form["fields"])
        data.update(username=user, password=pw)
        r = s.post(urljoin(r.url, form["action"]), data=data, allow_redirects=False, timeout=TIMEOUT)
        r = _follow(s, r, redirect_uri)
        if _outcome(out, r, redirect_uri):
            return out

        f2 = find_form(r.text, "kc-otp-login-form", field="otp")
        if f2 is None:
            out["html"] = r.text
            out["messages"] += messages(r.text)
            if find_form(r.text, "kc-totp-settings-form", "kc-passwd-update-form", "kc-update-profile-form"):
                out["status"] = "required_action"
            else:
                out["status"] = "rejected"
            return out

        out["otp_prompt"] = True
        if otp_code is None:
            out["status"] = "otp_required"
            return out
        code = otp_code() if callable(otp_code) else otp_code
        out["otp_sent"] = code
        data = dict(f2["fields"])
        data["otp"] = code
        r = s.post(urljoin(r.url, f2["action"]), data=data, allow_redirects=False, timeout=TIMEOUT)
        r = _follow(s, r, redirect_uri)
        if _outcome(out, r, redirect_uri):
            return out
        out["html"] = r.text
        out["messages"] += messages(r.text)
        out["status"] = "rejected"
        return out
    except requests.RequestException as e:
        out["messages"].append(f"{type(e).__name__}: {e}")
        return out


def exchange(cfg, code, ctx):
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": ctx["redirect_uri"],
        "client_id": ctx["client_id"],
        "code_verifier": ctx["verifier"],
    }
    auth = None
    if cfg.get("TOKEN_CLIENT_SECRET"):
        auth = (ctx["client_id"], cfg["TOKEN_CLIENT_SECRET"])
    url = realm_url(cfg, ctx.get("alt")) + "/protocol/openid-connect/token"
    return requests.post(url, data=data, auth=auth, timeout=TIMEOUT)


def tokens_for(cfg, prefix, alt=False):
    """log in as one of the configured users (ADMIN, MANAGER, STD, ...) and return the token json"""
    user = cfg[prefix + "_USER"]
    secret = cfg.get(prefix + "_TOTP_SECRET")

    def code():
        c, ctr = fresh_otp(cfg, user, secret)
        code.ctr = ctr
        return c
    code.ctr = None

    res = kc_login(cfg, user, password(cfg, prefix), otp_code=code if secret else None, alt=alt)
    if res["status"] != "accepted":
        raise RuntimeError(f"login as {user} failed: {res['status']} {res['messages']}")
    if code.ctr is not None:
        mark_used(user, code.ctr)
    r = exchange(cfg, res["code"], res["ctx"])
    if r.status_code != 200:
        raise RuntimeError(f"token exchange for {user} failed: HTTP {r.status_code} {r.text[:200]}")
    return r.json()


# ---------- jwt / http ----------

def jwt_parts(tok):
    h, p, s = tok.split(".")
    dec = lambda x: json.loads(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)))
    return dec(h), dec(p), s


def jwt_build(header, payload, sig):
    enc = lambda o: b64url(json.dumps(o, separators=(",", ":")).encode())
    return f"{enc(header)}.{enc(payload)}.{sig}"


def roles_of(claims, client=None):
    r = set(claims.get("realm_access", {}).get("roles", []))
    for cid, v in claims.get("resource_access", {}).items():
        if client is None or cid == client:
            r |= set(v.get("roles", []))
    return r


def claim_summary(tok):
    try:
        _, c, _ = jwt_parts(tok)
    except Exception:
        return {"note": "not a decodable JWT"}
    return {
        "iss": c.get("iss"), "aud": c.get("aud"), "azp": c.get("azp"),
        "sub": c.get("sub"), "user": c.get("preferred_username"),
        "roles": sorted(roles_of(c)), "exp": c.get("exp"), "typ": c.get("typ"),
    }


def api(cfg, path, token=None, raw_auth=None, method="GET", headers=None):
    h = dict(headers or {})
    if token:
        h["Authorization"] = "Bearer " + token
    if raw_auth is not None:
        h["Authorization"] = raw_auth
    return requests.request(method, cfg["API_URL"].rstrip("/") + path, headers=h,
                            allow_redirects=False, timeout=TIMEOUT)


def http_evidence(r, limit=300):
    return {
        "request": f"{r.request.method} {r.request.url}",
        "status": r.status_code,
        "headers": {k: v for k, v in r.headers.items()
                    if k.lower() in ("content-type", "www-authenticate", "location", "server")},
        "body": r.text[:limit],
    }


LEAK_RE = re.compile(
    r"Traceback \(most recent call last\)|Werkzeug Debugger|\bat (?:org|java|com)\.[\w.$]+\(|"
    r"NullPointerException|SQLSTATE|sqlalchemy\.exc|jinja2\.exceptions|eyJ[\w-]{10,}\.eyJ")


def leak_check(r, markers=()):
    """problems found in a denied response, empty list = clean"""
    probs = []
    body = r.text or ""
    m = LEAK_RE.search(body)
    if m:
        probs.append("debug/stack/token text: " + m.group(0)[:40])
    for mk in markers:
        if mk and mk in body:
            probs.append(f"protected content '{mk[:30]}'")
    return probs


def markers_from(body):
    """strings from a 200 body that must never show up in a 401/403"""
    out = set()
    try:
        stack = [json.loads(body)]
        while stack:
            x = stack.pop()
            if isinstance(x, dict):
                stack.extend(x.values())
            elif isinstance(x, list):
                stack.extend(x)
            elif isinstance(x, str) and len(x) >= 8:
                out.add(x)
    except ValueError:
        for line in body.splitlines():
            line = re.sub(r"<[^>]+>", "", line).strip()
            if len(line) >= 12:
                out.add(line)
    # skip generic words that also appear in error pages
    return sorted(m for m in out if m.lower() not in ("application/json", "unauthorized", "forbidden"))[:40]


# ---------- results ----------

class Recorder:
    def __init__(self, suite, cfg):
        self.suite = suite
        self.rows = []
        self.started = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        self.target = {k: cfg.get(k) for k in ("KC_URL", "REALM", "WEB_URL", "API_URL", "MAILPIT_URL")}

    def add(self, tid, actual, ok, notes="", evidence=None):
        status = {True: "PASS", False: "FAIL", None: "INCONCLUSIVE"}[ok]
        self._row(tid, actual, status, notes, evidence)

    def info(self, tid, actual, notes="", evidence=None):
        # observation only, the tester writes the conclusion
        self._row(tid, actual, "RECORDED", notes, evidence)

    def missing(self, tids, err):
        # mark ids an exception skipped, so they don't silently stay PENDING
        done = {r["id"] for r in self.rows}
        for t in tids:
            if t not in done:
                self.error(t, err)

    def not_run(self, tid, why):
        self._row(tid, "-", "NOT RUN", why, None)

    def error(self, tid, err):
        self._row(tid, "-", "ERROR", str(err)[:300], None)

    def _row(self, tid, actual, status, notes, evidence):
        row = {
            "id": tid, "name": catalogue.name(tid), "expected": catalogue.expected(tid),
            "actual": actual, "status": status, "notes": notes,
            "time": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        }
        if evidence is not None:
            row["evidence"] = evidence
        self.rows.append(row)
        print(f"[{status:<12}] {tid:<8} {row['name']}\n{'':15}expected: {row['expected']} | actual: {actual}"
              + (f"\n{'':15}{notes}" if notes else ""))

    def save(self):
        os.makedirs(RESULTS, exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        path = os.path.join(RESULTS, f"{self.suite}-{stamp}.json")
        with open(path, "w") as f:
            json.dump({"suite": self.suite, "started": self.started, "target": self.target,
                       "results": self.rows}, f, indent=2)
        cnt = {}
        for r in self.rows:
            cnt[r["status"]] = cnt.get(r["status"], 0) + 1
        print(f"\n{self.suite}: " + ", ".join(f"{v} {k}" for k, v in sorted(cnt.items())))
        print(f"saved {os.path.relpath(path, KIT)}")
        return path
