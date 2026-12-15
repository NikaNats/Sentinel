import base64
import hashlib
import json
import unittest

from verify_fapi_binding import verify


def event(cert):
    thumbprint = base64.urlsafe_b64encode(hashlib.sha256(cert).digest()).decode().rstrip("=")
    payload = json.dumps({"cnf": {"x5t#S256": thumbprint}}).encode()
    encoded = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    return {"src": "CallTokenEndpoint", "body_json": {"access_token": f"a.{encoded}.b"}}


class BindingTests(unittest.TestCase):
    def test_two_clients(self):
        verify([event(b"a"), event(b"b")], [b"a", b"b"])

    def test_swapped_missing_or_repeated_binding(self):
        for responses in ([b"b", b"a"], [b"a"], [b"a", b"a"], [b"a", b"b", b"b"]):
            with self.subTest(responses=responses), self.assertRaises(ValueError):
                verify(list(map(event, responses)), [b"a", b"b"])

    def test_duplicate_certificates(self):
        with self.assertRaises(ValueError):
            verify([event(b"a"), event(b"a")], [b"a", b"a"])
