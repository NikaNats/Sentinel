import base64
import json
from pathlib import Path
import secrets
import subprocess


def provision(root, run, openssl, hosts=("issuer", "api", "cache"), revocation=False):
    run(openssl, "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "1",
        "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Disposable Demo CA",
        "-addext", "basicConstraints=critical,CA:TRUE")
    for host in hosts:
        folder = root / host
        folder.mkdir(exist_ok=True)
        (root / "extensions").write_text(f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n")
        run(openssl, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", folder / "key.pem",
            "-out", "request", "-subj", f"/CN={host}")
        run(openssl, "x509", "-req", "-in", "request", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-days", "1", "-extfile", "extensions", "-out", folder / "cert.pem")
        (folder / "key.pem").chmod(0o644)  # private temp parent, different container UIDs
    secret = secrets.token_hex(32)
    (root / "client").mkdir(exist_ok=True)
    (root / "client/secret").write_text(secret)
    realm = dict(realm="demo", enabled=True, defaultSignatureAlgorithm="PS256", clients=[dict(
        clientId="probe", secret=secret, serviceAccountsEnabled=True, standardFlowEnabled=False,
        directAccessGrantsEnabled=False, attributes={"dpop.bound.access.tokens": "true",
        "access.token.signed.response.alg": "PS256", "client_credentials.use_refresh_token": "true"},
        protocolMappers=[dict(name="api", protocol="openid-connect", protocolMapper="oidc-audience-mapper",
                              config={"included.custom.audience": "api", "access.token.claim": "true"})])])
    user_password = secrets.token_urlsafe(30)
    (root / "client/password").write_text(user_password)
    realm["clients"].append(dict(clientId="browser", publicClient=True,
        standardFlowEnabled=True, directAccessGrantsEnabled=False,
        redirectUris=["https://client/callback"],
        attributes={"pkce.code.challenge.method": "S256", "dpop.bound.access.tokens": "true",
                    "access.token.signed.response.alg": "PS256"},
        protocolMappers=realm["clients"][0]["protocolMappers"]))
    realm["clients"].append(dict(clientId="legacy", secret=secret,
        serviceAccountsEnabled=True, standardFlowEnabled=False, directAccessGrantsEnabled=False,
        attributes={"access.token.signed.response.alg": "PS256"},
        protocolMappers=realm["clients"][0]["protocolMappers"]))
    realm["users"] = [dict(username="demo", firstName="Demo", lastName="User",
        email="demo@example.test", emailVerified=True, enabled=True,
        credentials=[dict(type="password", value=user_password, temporary=False)])]
    if revocation:
        # Scenario of revocation.py: two users, an admin service account, and back-channel logout for the browser
        # client, delivered to api1 only so that the other replicas can only learn about it through Redis.
        realm["accessTokenLifespan"] = 900
        realm["clients"][1]["attributes"].update({
            "backchannel.logout.url": "https://api1:8443/v1/auth/backchannel-logout",
            "backchannel.logout.session.required": "true",
            "backchannel.logout.revoke.offline.tokens": "false"})
        realm["clients"].append(dict(clientId="admin", secret=secret, serviceAccountsEnabled=True,
            standardFlowEnabled=False, directAccessGrantsEnabled=False))
        for name in ("alice", "bob"):
            realm["users"].append(dict(username=name, enabled=True, emailVerified=True,
                email=f"{name}@example.test", firstName=name.title(), lastName="Demo",
                credentials=[dict(type="password", value=user_password, temporary=False)]))
        realm["users"].append(dict(username="service-account-admin", enabled=True, serviceAccountClientId="admin",
            clientRoles={"realm-management": ["manage-users", "view-users"]}))
    (root / "issuer/demo-realm.json").write_text(json.dumps(realm))
    password = secrets.token_hex(32)
    (root / "cache/redis.conf").write_text(
        "port 0\ntls-port 6379\ntls-auth-clients no\ntls-cert-file /cache/cert.pem\n"
        f"tls-key-file /cache/key.pem\ntls-ca-cert-file /cache/cert.pem\nrequirepass {password}\n")
    sentinel = dict(
        Authority="https://issuer:8443/realms/demo", Audience="api",
        PrivacyPepper=base64.b64encode(secrets.token_bytes(32)).decode(),
        Redis=dict(EndPoint="cache:6379", Password=password, UseSsl=True, KeyPrefix="demo:"))
    if revocation:
        # Keycloak addresses the logout token to the browser client, which holds the session.
        sentinel["Logout"] = dict(Audience="browser")
    (root / "api/settings.json").write_text(json.dumps({"Sentinel": sentinel}))


if __name__ == "__main__":
    def execute(*args):
        subprocess.run(args, check=True, timeout=30)

    provision(Path.cwd(), execute, "openssl")
    Path("trust/ca.pem").write_bytes(Path("ca.pem").read_bytes())
