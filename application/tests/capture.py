"""Optional browser verification. Only the test process starts an ephemeral issuer."""

import os
from urllib.parse import urlencode
from flask import redirect

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server
from threading import Thread

import web
from conftest import setup, provider, serve


def test_pages(setup, monkeypatch):
    with serve(setup.api) as api, sync_playwright() as pw:
        monkeypatch.setenv("API_URL", api)
        server = make_server(
            "127.0.0.1", 0, lambda env, respond: app(env, respond), threaded=True
        )
        origin = f"http://127.0.0.1:{server.server_port}"
        monkeypatch.setenv("WEB_ORIGIN", origin)
        app = web.create_app()
        Thread(target=server.serve_forever, daemon=True).start()
        browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH"))
        try:
            for role, name, area in [
                ("administrator", "Alex Morgan", "Accounts"),
                ("manager", "Rana Ali", "Reports"),
                ("standard_user", "Omar Sami", "Workspace"),
            ]:
                page = browser.new_page(viewport={"width": 1366, "height": 900})
                page.set_default_timeout(3500)

                def authorize(params):
                    setup.response = dict(
                        token_type="Bearer",
                        access_token=setup.sign(role),
                        id_token=setup.sign(
                            role,
                            typ="ID",
                            aud="security-web",
                            nonce=params["nonce"],
                            name=name,
                        ),
                    )
                    target = (
                        origin
                        + "/callback?"
                        + urlencode(dict(state=params["state"], code="test"))
                    )
                    return redirect(target)

                def shot(file):
                    page.screenshot(path=f"screenshots/{file}.png", full_page=True)

                setup.authorize = authorize
                page.goto(origin)
                if area == "Accounts":
                    shot("01-landing")
                page.get_by_text("Log in with Keycloak").click()
                page.wait_for_url(origin + "/dashboard")
                if area == "Accounts":
                    shot("02-dashboard")
                    page.set_viewport_size({"width": 390, "height": 844})
                    assert page.evaluate("document.documentElement.scrollWidth") <= 390
                    shot("07-mobile")
                    page.set_viewport_size({"width": 1366, "height": 900})
                    page.locator("nav").get_by_text("Reports").click()
                    page.get_by_role("heading", name="Access denied").wait_for()
                    shot("06-denied")
                page.locator("nav").get_by_text(area).click()
                page.get_by_role("heading", name=area, exact=True).wait_for()
                if area == "Accounts":
                    shot("03-accounts")
                    page.locator("#filter").fill("manager")
                    assert page.locator("tbody tr:visible").count() == 1
                elif area == "Reports":
                    shot("04-reports")
                else:
                    page.get_by_role("checkbox").first.check()
                    assert page.locator("#count").inner_text() == "1 of 3 done"
                    shot("05-workspace")
                page.get_by_text("Log out").click()
                page.get_by_text("Signed out").wait_for()
                page.close()
        finally:
            browser.close()
            server.shutdown()
            server.server_close()
