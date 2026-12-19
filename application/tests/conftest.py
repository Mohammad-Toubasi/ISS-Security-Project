import json
import secrets
import threading
import time
from contextlib import contextmanager
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask, request
from werkzeug.serving import make_server

import api


@contextmanager
def serve(app):
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


@pytest.fixture(scope="session")
def provider():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    stub = Flask("test-issuer")
    ctx = SimpleNamespace(key=key)

    @stub.get("/realms/ISS-Security/protocol/openid-connect/certs")
    def certs():
        return {"keys": [dict(jwk, kid="test", alg="RS256", use="sig")]}

    @stub.get("/realms/ISS-Security/protocol/openid-connect/auth")
    def authorize():
        return ctx.authorize(request.args)

    @stub.get("/realms/ISS-Security/protocol/openid-connect/logout")
    def logout():
        return "Signed out"

    @stub.post("/realms/ISS-Security/protocol/openid-connect/token")
    def exchange():
        ctx.form = request.form
        ctx.auth = request.authorization
        return ctx.response

    with serve(stub) as origin:
        ctx.issuer = origin + "/realms/ISS-Security"
        yield ctx


@pytest.fixture
def setup(provider, monkeypatch, tmp_path):
    ctx = provider
    env = dict(
        KEYCLOAK_ISSUER=ctx.issuer,
        KEYCLOAK_INTERNAL=ctx.issuer,
        API_AUDIENCE="security-api",
        WEB_CLIENT_ID="security-web",
        WEB_CLIENT_SECRET="fixture",
        APP_SECRET=secrets.token_hex(32),
        SESSION_DB=str(tmp_path / "sessions.db"),
        WEB_ORIGIN="http://localhost:5000",
    )
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    def sign(role="administrator", *, signing_key=None, omit=(), **updates):
        now = int(time.time())
        claims = dict(
            iss=ctx.issuer,
            aud=["account", "security-api"],
            sub="student",
            exp=now + 300,
            iat=now,
            typ="Bearer",
            azp="security-web",
            realm_access={"roles": [role, "offline_access"]},
        )
        claims.update(updates)
        return jwt.encode(
            {k: v for k, v in claims.items() if k not in omit},
            signing_key or ctx.key,
            algorithm="RS256",
            headers={"kid": "test"},
        )

    ctx.sign = sign
    ctx.api = api.create_app()
    ctx.form = None
    return ctx
