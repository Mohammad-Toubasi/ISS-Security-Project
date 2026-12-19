# every test id with its name and expected live result.
# the docs tables and report.py are built from this list, keep it the single source.

TESTS = [
    # authentication
    ("AUTH-01", "auth", "Correct password, MFA disabled", "Accepted"),
    ("AUTH-02", "auth", "Correct password without OTP, MFA enabled", "Rejected"),
    ("AUTH-03", "auth", "Correct password with valid OTP", "Accepted"),
    ("AUTH-04", "auth", "Incorrect password", "Rejected"),
    ("AUTH-05", "auth", "OTP two time steps behind (T-60 s)", "Rejected"),
    ("AUTH-06", "auth", "OTP one time step behind (T-30 s)", "Accepted"),
    ("AUTH-07", "auth", "Current OTP", "Accepted"),
    ("AUTH-08", "auth", "OTP one time step ahead (T+30 s)", "Accepted"),
    ("AUTH-09", "auth", "OTP two time steps ahead (T+60 s)", "Rejected"),
    ("AUTH-10", "auth", "Reused OTP", "Rejected"),

    # authorization matrix
    ("RBAC-01", "rbac", "Administrator -> /admin/accounts", "200"),
    ("RBAC-02", "rbac", "Administrator -> /manager/reports", "403"),
    ("RBAC-03", "rbac", "Administrator -> /user/workspace", "403"),
    ("RBAC-04", "rbac", "Manager -> /admin/accounts", "403"),
    ("RBAC-05", "rbac", "Manager -> /manager/reports", "200"),
    ("RBAC-06", "rbac", "Manager -> /user/workspace", "403"),
    ("RBAC-07", "rbac", "Standard User -> /admin/accounts", "403"),
    ("RBAC-08", "rbac", "Standard User -> /manager/reports", "403"),
    ("RBAC-09", "rbac", "Standard User -> /user/workspace", "200"),
    ("RBAC-10", "rbac", "Anonymous -> /admin/accounts", "401"),
    ("RBAC-11", "rbac", "Anonymous -> /manager/reports", "401"),
    ("RBAC-12", "rbac", "Anonymous -> /user/workspace", "401"),

    # token security
    ("TOK-01", "tokens", "Missing access token", "401"),
    ("TOK-02", "tokens", "Malformed bearer token", "401"),
    ("TOK-03", "tokens", "Expired access token", "401"),
    ("TOK-04", "tokens", "Invalid signature (tampered signature bytes)", "401"),
    ("TOK-05", "tokens", "Modified role claim, original signature", "401"),
    ("TOK-06", "tokens", "Unsigned token (alg=none)", "401"),
    ("TOK-07", "tokens", "Incorrect issuer", "401"),
    ("TOK-08", "tokens", "Incorrect audience (ID token, aud=security-web)", "401"),
    ("TOK-09", "tokens", "Unauthorized role (standard_user -> /admin/accounts)", "403"),
    ("TOK-10", "tokens", "Forged OAuth callback (random code and state)", "Rejected, no session"),
    ("TOK-11", "tokens", "Valid code with tampered state", "Rejected"),
    ("TOK-12", "tokens", "Unregistered redirect_uri", "Rejected by Keycloak (400)"),
    ("TOK-13", "tokens", "Authorization code replay", "Rejected"),
    ("TOK-14", "tokens", "401/403 bodies expose no protected data", "No data, tokens or stack traces"),

    # password recovery
    ("REC-01", "recovery", "Reset email delivered for registered account", "Email with reset link"),
    ("REC-02", "recovery", "Registered vs unregistered email response", "Same response, no email for unregistered"),
    ("REC-03", "recovery", "Reset link used before expiration", "Accepted, password changed"),
    ("REC-04", "recovery", "Reset link used after five minutes", "Rejected (expired)"),
    ("REC-05", "recovery", "Reuse of consumed reset link", "Rejected"),
    ("REC-06", "recovery", "Old password after recovery", "Rejected"),
    ("REC-07", "recovery", "New password, MFA disabled", "Accepted"),
    ("REC-08", "recovery", "New password without OTP, MFA enabled", "Rejected (OTP required)"),
    ("REC-09", "recovery", "New password with valid OTP, MFA enabled", "Accepted"),
    ("REC-10", "recovery", "Role assignments after recovery", "Unchanged"),
    ("REC-11", "recovery", "Finishing the reset does not skip OTP", "No session without OTP"),

    # network / http
    ("NET-01", "network", "TCP port scan of lab host", "Only documented ports open"),
    ("NET-02", "network", "Service and version detection", "Matches documented stack"),
    ("NET-03", "network", "Keycloak admin console reachability", "Documented (restrict in production)"),
    ("NET-04", "network", "HTTP security headers", "Present on web app and Keycloak"),
    ("NET-05", "network", "TRACE method", "Not allowed"),
    ("NET-06", "network", "CORS with foreign Origin on API", "Foreign origin not allowed"),
    ("NET-07", "network", "Mailpit UI reachability", "Lab only (finding if exposed)"),
    ("NET-08", "network", "Transport encryption", "Documented (lab uses HTTP)"),
    ("NET-09", "network", "OIDC discovery issuer value", "Matches configured issuer"),
]

BY_ID = {t[0]: t for t in TESTS}


def expected(tid):
    return BY_ID[tid][3]


def name(tid):
    return BY_ID[tid][2]
