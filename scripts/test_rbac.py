"""Role matrix (RBAC-01..12): 4 callers x 3 endpoints on the protected service.

python3 test_rbac.py

Logs in as ADMIN, MANAGER and STD users, then calls each endpoint with the
access token. Bodies of the 200 responses are kept as "markers" so the
denied responses can be checked for leaked content (also used by test_tokens.py).
"""
import lab

cfg = lab.load_cfg()
lab.need(cfg, "API_URL", "ADMIN_USER", "MANAGER_USER", "STD_USER")
rec = lab.Recorder("rbac", cfg)

eps = [cfg.get("EP_ADMIN", "/admin/accounts"), cfg.get("EP_MANAGER", "/manager/reports"),
       cfg.get("EP_USER", "/user/workspace")]

# caller, env prefix, keycloak role, expected codes in endpoint order
MATRIX = [
    ("Administrator", "ADMIN", "administrator", [200, 403, 403]),
    ("Manager", "MANAGER", "manager", [403, 200, 403]),
    ("Standard User", "STD", "standard_user", [403, 403, 200]),
    ("Anonymous", None, None, [401, 401, 401]),
]

tokens = {}
for who, prefix, role, _ in MATRIX:
    if not prefix:
        continue
    try:
        t = lab.tokens_for(cfg, prefix)
        tokens[prefix] = t["access_token"]
        c = lab.claim_summary(t["access_token"])
        aud = c["aud"] if isinstance(c["aud"], list) else [c["aud"]]
        print(f"{who}: user={c['user']} roles={c['roles']} aud={aud}")
        if role not in c["roles"]:
            print(f"   !! token has no '{role}' role, matrix results for {who} will be off")
        if cfg["API_AUDIENCE"] not in aud:
            print(f"   !! '{cfg['API_AUDIENCE']}' missing from aud, check the audience mapper")
    except Exception as e:
        print(f"{who}: {e}")

# first pass: collect 200 bodies so denied ones can be compared against them
resp = {}
for who, prefix, _, _ in MATRIX:
    for ep in eps:
        if prefix and prefix not in tokens:
            continue
        try:
            resp[(who, ep)] = lab.api(cfg, ep, token=tokens.get(prefix))
        except Exception as e:
            resp[(who, ep)] = e

markers = {}
for (who, ep), r in resp.items():
    if not isinstance(r, Exception) and r.status_code == 200:
        markers[ep] = lab.markers_from(r.text)
if markers:
    lab.state_put("protected_markers.json", markers)
all_markers = sorted({m for v in markers.values() for m in v})

n = 0
for who, prefix, _, want in MATRIX:
    for ep, code in zip(eps, want):
        n += 1
        tid = f"RBAC-{n:02d}"
        if prefix and prefix not in tokens:
            rec.not_run(tid, f"no token for {who} (login failed)")
            continue
        r = resp[(who, ep)]
        if isinstance(r, Exception):
            rec.error(tid, r)
            continue
        actual = str(r.status_code)
        if r.is_redirect:
            actual += " -> " + r.headers.get("Location", "")[:60]
        probs = [] if r.status_code == 200 else lab.leak_check(r, all_markers)
        notes = ("LEAK: " + "; ".join(probs)) if probs else ""
        ev = lab.http_evidence(r)
        if prefix:
            ev["token"] = lab.claim_summary(tokens[prefix])
        rec.add(tid, actual, r.status_code == code and not probs, notes, ev)

rec.save()
