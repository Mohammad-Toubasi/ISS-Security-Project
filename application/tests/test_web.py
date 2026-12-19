import os
from urllib.parse import parse_qs, urlsplit

import pytest
from authlib.oauth2.rfc7636 import create_s256_code_challenge

import web
from conftest import serve
from test_api import matrix, paths


@pytest.fixture
def browser(setup, monkeypatch):
    with serve(setup.api) as api:
        monkeypatch.setenv("API_URL", api)
        yield web.create_app().test_client()


def start(browser, setup, role="manager", **overrides):
    response = browser.get("/login")
    args = {k: v[0] for k, v in parse_qs(urlsplit(response.location).query).items()}
    assert args["response_type"] == "code" and args["code_challenge_method"] == "S256"
    assert args["redirect_uri"] == os.environ["WEB_ORIGIN"] + "/callback"
    claims = dict(aud="security-web", typ="ID", nonce=args["nonce"], name="Alex Morgan")
    claims.update(overrides)
    setup.response = dict(
        access_token=setup.sign(role),
        token_type="Bearer",
        id_token=setup.sign(**claims),
    )
    return args


def finish(browser, args):
    return browser.get(
        "/callback", query_string={"code": "example", "state": args["state"]}
    )


@pytest.mark.parametrize("role", matrix)
def test_browser_matrix(browser, setup, role):
    if role != "anonymous":
        args = start(browser, setup, role)
        assert finish(browser, args).location == "/dashboard"
        assert (
            setup.auth.username == "security-web" and setup.auth.password == "fixture"
        )
        assert (
            create_s256_code_challenge(setup.form["code_verifier"])
            == args["code_challenge"]
        )
        assert finish(browser, args).status_code == 400
        with browser.session_transaction() as cookie:
            assert list(cookie) == ["sid"]
    for path, status in zip(paths, matrix[role]):
        assert browser.get(path).status_code == status


@pytest.mark.parametrize(
    "changes",
    [
        dict(nonce="wrong"),
        dict(aud="other"),
        dict(iss="other"),
        dict(exp=1),
        dict(sub="different"),
        dict(omit=["nonce"]),
    ],
)
def test_id_rejected(browser, setup, changes):
    assert finish(browser, start(browser, setup, **changes)).status_code == 400
    assert browser.get("/dashboard").status_code == 401


def test_state(browser, setup):
    args = start(browser, setup)
    assert finish(browser, dict(args, state="wrong")).status_code == 400
    assert setup.form is None
    assert finish(browser, args).status_code == 400


def test_logout(browser, setup):
    import re

    finish(browser, start(browser, setup))
    old = browser.get_cookie("iss_demo")
    assert old.http_only and old.same_site == "Lax"
    assert browser.post("/logout").status_code == 403
    html = browser.get("/dashboard").text
    assert setup.response["access_token"] not in html
    csrf = re.search('name="csrf" value="([^"]+)"', html)[1]
    result = browser.post("/logout", data={"csrf": csrf})
    assert result.status_code == 303 and "/logout?" in result.location
    browser.set_cookie("iss_demo", old.value)
    assert browser.get("/manager/reports").status_code == 401
