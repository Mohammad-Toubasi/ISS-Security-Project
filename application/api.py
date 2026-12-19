import os

import jwt
from flask import Flask, request

from common import ROUTES, endpoints, harden


def create_app():
    app = Flask(__name__, static_folder=None)
    harden(app)
    issuer, _, internal = endpoints()
    keys = jwt.PyJWKClient(internal + "/certs", timeout=4, lifespan=300)
    audience = os.environ["API_AUDIENCE"]
    client = os.environ["WEB_CLIENT_ID"]

    def unauthorized():
        return {"error": "Unauthorized"}, 401, {"WWW-Authenticate": "Bearer"}

    def resource():
        auth = request.headers.get("Authorization", "").split()
        if len(auth) != 2 or auth[0].lower() != "bearer" or len(auth[1]) > 16384:
            return unauthorized()
        token = auth[1]
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
                return unauthorized()
            key = keys.get_signing_key(header["kid"])
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                issuer=issuer,
                audience=audience,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
            if (
                claims.get("typ") != "Bearer"
                or claims.get("azp") != client
                or not claims["sub"]
            ):
                return unauthorized()
        except jwt.PyJWKClientConnectionError:
            return {"error": "Signing keys unavailable"}, 503
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
            return unauthorized()

        realm = claims.get("realm_access")
        roles = realm.get("roles") if isinstance(realm, dict) else None
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            roles = []
        assigned = [role for role, _ in ROUTES.values() if role in roles]
        if request.path == "/me":
            return {
                "sub": claims["sub"],
                "roles": assigned,
                "expires": int(claims["exp"]),
            }
        required, title = ROUTES[request.path]
        if required not in assigned:
            return {"error": "Forbidden"}, 403
        return {"resource": title, "role": required, "sub": claims["sub"]}

    for path in ["/me", *ROUTES]:
        app.add_url_rule(path, view_func=resource, provide_automatic_options=False)
    return app
