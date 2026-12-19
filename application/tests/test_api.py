import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

paths = ["/admin/accounts", "/manager/reports", "/user/workspace"]
matrix = {
    "administrator": [200, 403, 403],
    "manager": [403, 200, 403],
    "standard_user": [403, 403, 200],
    "anonymous": [401, 401, 401],
}


@pytest.mark.parametrize(
    "role,path,expected",
    [
        (role, path, status)
        for role, statuses in matrix.items()
        for path, status in zip(paths, statuses)
    ],
)
def test_matrix(setup, role, path, expected):
    headers = (
        {} if role == "anonymous" else {"Authorization": "Bearer " + setup.sign(role)}
    )
    response = setup.api.test_client().get(path, headers=headers)
    assert response.status_code == expected


@pytest.mark.parametrize(
    "changes,status",
    [
        (dict(iss="https://wrong.example"), 401),
        (dict(aud="security-web"), 401),
        (dict(exp=1), 401),
        (dict(omit=["exp"]), 401),
        (dict(typ="ID"), 401),
        (dict(azp="other"), 401),
        (dict(realm_access={"roles": "administrator"}), 403),
        (dict(omit=["realm_access"]), 403),
        (dict(role="unknown"), 403),
    ],
)
def test_claims(setup, changes, status):
    token = setup.sign(**changes)
    assert (
        setup.api.test_client()
        .get(paths[0], headers={"Authorization": "Bearer " + token})
        .status_code
        == status
    )


def test_bad_signature_and_malformed(setup):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for token in [setup.sign(signing_key=key), "invalid"]:
        assert (
            setup.api.test_client()
            .get(paths[0], headers={"Authorization": "Bearer " + token})
            .status_code
            == 401
        )
