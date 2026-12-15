"""Cross-check local OIDF happy-flow evidence after the suite validates the exchange."""
import base64
import hashlib
import json
from pathlib import Path
import ssl
import sys


def verify(events, certificates):
    expected = [base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")
                for der in certificates]
    if len(set(expected)) != 2 or len(expected) != 2:
        raise ValueError("Two distinct client certificates required")
    observed = []
    for event in events:
        if not event.get("src", "").startswith("CallTokenEndpoint"):
            continue
        token = (event.get("body_json") or {}).get("access_token")
        if not token:
            continue
        _, encoded, _ = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
        observed.append(claims.get("cnf", {}).get("x5t#S256"))
    if observed != expected:
        raise ValueError("Missing or unexpected client certificate binding")
    print("Verified both certificate-bound token responses")


if __name__ == "__main__":
    verify(json.loads(Path(sys.argv[1]).read_bytes())["results"],
           [ssl.PEM_cert_to_DER_cert(Path(cert).read_text()) for cert in sys.argv[2:]])
