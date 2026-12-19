import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import timedelta
from urllib.parse import urlencode

import requests
from authlib.integrations.flask_client import OAuth
from flask import Flask, redirect, render_template, request, session

from common import ROUTES, endpoints, harden, url


def create_app():
    app = Flask(__name__)
    issuer, public, internal = endpoints()
    harden(app, public + "/logout")
    origin = url("WEB_ORIGIN")
    api = url("API_URL", True)
    callback = origin + "/callback"
    client = os.environ["WEB_CLIENT_ID"]
    secret = os.environ["WEB_CLIENT_SECRET"]
    key = os.environ["APP_SECRET"]
    if len(key) < 32 or not secret.strip() or not client.strip():
        raise ValueError(
            "Set client credentials and a random APP_SECRET (32+ characters)"
        )
    secure = origin.startswith("https://")
    app.config.update(
        SECRET_KEY=key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=secure,
        SESSION_COOKIE_NAME="__Host-iss" if secure else "iss_demo",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=4096,
    )
    kc = OAuth(app).register(
        "keycloak",
        client_id=client,
        client_secret=secret,
        authorize_url=public + "/auth",
        access_token_url=internal + "/token",
        issuer=issuer,
        jwks_uri=internal + "/certs",
        id_token_signing_alg_values_supported=["RS256"],
        client_kwargs={
            "scope": "openid profile",
            "code_challenge_method": "S256",
            "token_endpoint_auth_method": "client_secret_basic",
            "default_timeout": 5,
        },
    )
    # Only an opaque random identifier enters Flask's signed browser cookie.
    db = os.environ["SESSION_DB"]
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY, expires INTEGER, data TEXT)"
        )
    os.chmod(db, 0o600)

    def read(consume=False):
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("DELETE FROM sessions WHERE expires <= ?", (time.time(),))
            sql = (
                "DELETE FROM sessions WHERE sid=? RETURNING data"
                if consume
                else "SELECT data FROM sessions WHERE sid=?"
            )
            row = conn.execute(sql, (session.get("sid"),)).fetchone()
        if consume or not row:
            session.clear()
        return json.loads(row[0]) if row else {}

    def store(data, expires):
        read(consume=True)
        sid = secrets.token_urlsafe(32)
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute(
                "INSERT INTO sessions VALUES (?,?,?)", (sid, expires, json.dumps(data))
            )
        session["sid"] = sid

    def page(title, user=None, status=200, **kwargs):
        return (
            render_template(
                "page.html",
                title=title,
                user=user,
                routes=ROUTES,
                status=status,
                **kwargs
            ),
            status,
        )

    def call(path, access):
        return requests.get(
            api + path,
            headers={"Authorization": "Bearer " + access},
            timeout=5,
            allow_redirects=False,
        )

    @app.get("/")
    def home():
        return redirect("/dashboard") if "access" in read() else page("Welcome")

    @app.get("/login")
    def login():
        if "access" in read():
            return redirect("/dashboard")
        pending = kc.create_authorization_url(redirect_uri=callback)
        target = pending.pop("url")
        store(pending, time.time() + 300)
        return redirect(target)

    @app.get("/callback")
    def complete():
        if "state" not in read():
            return page("Sign-in failed", status=400)
        pending = read(consume=True)
        args = request.args
        if (
            "state" not in pending
            or "error" in args
            or not args.get("code")
            or len(args.getlist("code")) != 1
            or len(args.getlist("state")) != 1
            or args.get("iss", issuer) != issuer
            or not secrets.compare_digest(
                args["state"].encode(), pending["state"].encode()
            )
        ):
            return page("Sign-in failed", status=400)
        try:
            tokens = kc.fetch_access_token(
                redirect_uri=callback,
                code=args["code"],
                code_verifier=pending["code_verifier"],
                timeout=5,
            )
            identity = kc.parse_id_token(
                tokens,
                nonce=pending["nonce"],
                leeway=0,
                claims_options={"iss": {"value": issuer}, "aud": {"values": [client]}},
            )
            if (
                not identity
                or not identity["sub"]
                or identity.get("azp", client) != client
            ):
                raise ValueError("Invalid identity")
            access = tokens["access_token"]
            response = call("/me", access)
            response.raise_for_status()
            info = response.json()
            if response.status_code != 200 or info["sub"] != identity["sub"]:
                raise ValueError("Invalid access token")
            expires = min(time.time() + 1800, info["expires"], identity["exp"])
            name = (
                identity.get("name")
                or identity.get("preferred_username")
                or identity["sub"]
            )
        except requests.RequestException:
            return page("Service unavailable", status=503)
        except Exception as error:
            # Never include the authorization code, token or provider response in logs.
            app.logger.warning("Login rejected (%s)", type(error).__name__)
            return page("Sign-in failed", status=400)
        store(
            dict(
                access=access,
                name=name,
                roles=info["roles"],
                csrf=secrets.token_urlsafe(32),
            ),
            expires,
        )
        return redirect("/dashboard")

    @app.post("/logout")
    def logout():
        user = read()
        if not user.get("csrf") or not secrets.compare_digest(
            user["csrf"].encode(), request.form.get("csrf", "").encode()
        ):
            return page("Access denied", status=403)
        read(consume=True)
        params = urlencode(
            dict(client_id=client, post_logout_redirect_uri=origin + "/")
        )
        return redirect(public + "/logout?" + params, code=303)

    @app.get("/dashboard")
    def dashboard():
        user = read()
        return (
            page("Dashboard", user)
            if "access" in user
            else page("Sign in required", status=401)
        )

    def resource():
        user = read()
        if "access" not in user:
            return page("Sign in required", status=401)
        try:
            response = call(request.path, user["access"])
            if response.status_code == 401:
                read(consume=True)
                return page("Sign in required", status=401)
            if response.status_code == 403:
                return page(
                    "Access denied", user, 403, required=ROUTES[request.path][0]
                )
            if response.status_code == 200:
                return page(response.json()["resource"], user)
        except requests.RequestException:
            pass
        return page("Service unavailable", user, 503)

    for path in ROUTES:
        app.add_url_rule(path, view_func=resource)
    return app
