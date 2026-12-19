import os
from urllib.parse import urlsplit

ROUTES = {
    "/admin/accounts": ("administrator", "Accounts"),
    "/manager/reports": ("manager", "Reports"),
    "/user/workspace": ("standard_user", "Workspace"),
}


def url(name, internal=False):
    value = os.environ[name].rstrip("/")
    parts = urlsplit(value)
    local = {"localhost", "127.0.0.1"}
    if internal:
        local.update({"host.docker.internal", "api", "keycloak"})
    if (
        not parts.hostname
        or parts.username
        or parts.query
        or parts.fragment
        or not (
            parts.scheme == "https"
            or (parts.scheme == "http" and parts.hostname in local)
        )
    ):
        raise ValueError(f"Check {name}. Use HTTPS outside the local demo.")
    return value


def endpoints():
    issuer = url("KEYCLOAK_ISSUER")
    internal = url("KEYCLOAK_INTERNAL", True)
    suffix = "/protocol/openid-connect"
    return issuer, issuer + suffix, internal + suffix


def harden(app, logout_url=""):
    @app.after_request
    def secure(response):
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": f"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self' {logout_url}",
            }
        )
        return response
