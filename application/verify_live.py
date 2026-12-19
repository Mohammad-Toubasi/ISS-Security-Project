"""Run against an already configured local web client. No token export or test issuer."""
from playwright.sync_api import sync_playwright

base = "http://localhost:5000"
paths = ["/admin/accounts", "/manager/reports", "/user/workspace"]
expected = {
    "anonymous": [401, 401, 401],
    "administrator": [200, 403, 403],
    "manager": [403, 200, 403],
    "standard_user": [403, 403, 200],
}

with sync_playwright() as pw:
    browser = pw.chromium.launch(headless=False)
    for role, statuses in expected.items():
        context = browser.new_context()
        page = context.new_page()
        if role != "anonymous":
            print(f"Sign in as {role} in the browser. Complete Keycloak MFA.", flush=True)
            page.goto(base + "/login")
            page.wait_for_url(base + "/dashboard", timeout=240000)
        for path, wanted in zip(paths, statuses):
            response = context.request.get(base + path, max_redirects=0)
            print(role, path, response.status, "expected", wanted, flush=True)
            if response.status != wanted:
                raise SystemExit("Unexpected permission decision")
        if role != "anonymous":
            page.get_by_text("Log out", exact=True).click()
            print("Confirm logout in Keycloak if prompted.", flush=True)
            page.wait_for_url(base + "/", timeout=120000)
            if context.request.get(base + "/dashboard").status != 401:
                raise SystemExit("Local session still active")
        context.close()
    browser.close()
    print("All 12 live decisions passed.")
