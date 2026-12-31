"""Live checks for the local FAPI fixture. Run after make fapi-up."""
import http.client
import json
from pathlib import Path
import socket
import ssl
import unittest

CERTS = Path(__file__).resolve().parents[2] / "infra/certs"
REALM = "/realms/sentinel-fapi"
TOKEN = REALM + "/protocol/openid-connect/token"


def request(cert=None, method="POST", path=TOKEN, host="mtls-token", port=8446):
    ctx = ssl.create_default_context(cafile=CERTS / "ca.crt")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert:
        ctx.load_cert_chain(CERTS / f"{cert}.crt", CERTS / f"{cert}.key")
    with socket.create_connection(("127.0.0.1", port), timeout=10) as tcp:
        with ctx.wrap_socket(tcp, server_hostname=host) as tls:
            tls.sendall((
                f"{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                "Content-Type: application/x-www-form-urlencoded\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n"
            ).encode("ascii"))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                return response.status, response.read()


class TokenAliasTests(unittest.TestCase):
    def test_discovery(self):
        status, body = request(None, "GET", REALM + "/.well-known/openid-configuration",
                               "keycloak", 8445)
        self.assertEqual(status, 200)
        config = json.loads(body)
        self.assertEqual(config["token_endpoint"], "https://keycloak:8445" + TOKEN)
        self.assertEqual(config["mtls_endpoint_aliases"]["token_endpoint"],
                         "https://mtls-token:8446" + TOKEN)

    def test_missing_certificate(self):
        status, body = request()
        self.assertEqual(status, 400)
        self.assertIn(b"No required SSL certificate", body)

    def test_server_certificate(self):
        status, body = request("resource")
        self.assertEqual(status, 400)
        self.assertIn(b"SSL certificate error", body)

    def test_client_certificate_reaches_keycloak(self):
        status, body = request("mtls-client")
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"], "invalid_request")

    def test_token_post_only(self):
        self.assertEqual(request("mtls-client", "GET")[0], 403)
        self.assertEqual(request("mtls-client", path="/admin/")[0], 404)


if __name__ == "__main__":
    unittest.main()
