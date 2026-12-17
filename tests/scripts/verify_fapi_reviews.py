"""Match local browser evidence to exported OIDF logs without regrading results."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import parse_qs, urlsplit


EXPECTED = {
    "state-only-outside-request-object-not-used": "state-outside-par",
    "ensure-unsigned-authorization-request-without-using-par-fails": "missing-request-uri",
    "par-attempt-reuse-request_uri": "par-unavailable",
    "par-attempt-to-use-expired-request_uri": "par-unavailable",
    "par-attempt-to-use-request_uri-for-different-client": "invalid-request",
}


def check_request(scenario, events):
    redirects = [(i, parse_qs(urlsplit(event["redirect_to_authorization_endpoint"]).query,
                              keep_blank_values=True))
                 for i, event in enumerate(events) if "redirect_to_authorization_endpoint" in event]
    if not redirects:
        return False
    index, query = redirects[-1]
    if scenario == "ensure-unsigned-authorization-request-without-using-par-fails":
        return not {"request", "request_uri"}.intersection(query)
    handles = query.get("request_uri", [])
    if len(handles) != 1 or not handles[0]:
        return False
    if scenario == "state-only-outside-request-object-not-used":
        return bool(query.get("state", [""])[0])
    if scenario == "par-attempt-to-use-request_uri-for-different-client":
        return query.get("client_id") == ["sentinel-fapi-conformance-mixup"]
    if scenario == "par-attempt-to-use-expired-request_uri":
        waits = [e["time"] for e in events[:index] if e.get("src") == "WaitForExpiry"]
        return len(waits) == 2 and waits[1] - waits[0] >= 60000
    if scenario == "par-attempt-reuse-request_uri":
        first, original = redirects[0]
        return (len(redirects) == 2 and original.get("request_uri") == handles
                and any((e.get("body_json") or {}).get("access_token")
                        for e in events[first + 1:index]))
    return False


PREFIX = "fapi2-security-profile-final-"
HOLDER = PREFIX + "ensure-holder-of-key-required-at-non-alias-token-endpoint"
SKIP_REASON = (
    "The test was skipped: The client does not present a TLS certificate at the token endpoint "
    "in this configuration: DPoP is used for sender constraining, the client authentication "
    "method is not MTLS, and the profile does not require MTLS on every endpoint."
)
CLIENT = "sentinel-fapi-conformance"


def check_par(scenario, events):
    """Tie the browser redirect to the original client and actual PAR response."""
    redirects = [(i, urlsplit(e["redirect_to_authorization_endpoint"]))
                 for i, e in enumerate(events) if "redirect_to_authorization_endpoint" in e]
    if not redirects:
        return False
    for i, url in redirects:
        if (url.scheme, url.netloc, url.path) != (
                "https", "keycloak:8445", "/realms/sentinel-fapi/protocol/openid-connect/auth"):
            return False
        query = parse_qs(url.query, keep_blank_values=True)
        client = CLIENT + "-mixup" if scenario.endswith("-different-client") else CLIENT
        if query.get("client_id") != [client]:
            return False
    par = [e for e in events[:redirects[0][0]] if e.get("src") == "CallPAREndpoint"]
    if EXPECTED[scenario] == "missing-request-uri":
        return not par and query.get("response_type") == ["code"]
    requests = [parse_qs(e["request_body"], keep_blank_values=True)
                for e in par if e.get("request_body")]
    issued = [e for e in par if e.get("result") == "SUCCESS"]
    if (len(requests) != 1 or requests[0].get("client_id") != [CLIENT]
            or len(issued) != 1 or not issued[0].get("request_uri")
            or query.get("request_uri") != [issued[0]["request_uri"]]):
        return False
    if EXPECTED[scenario] == "state-outside-par":
        return "state" not in requests[0]
    if scenario == "par-attempt-to-use-expired-request_uri":
        ttl = int(issued[0]["expires_in"])
        return ttl > 0 and events[i]["time"] - issued[0]["time"] >= ttl * 1000
    return True


def verify(root):
    results = json.loads((root / "fapi-result.json").read_bytes())
    seen = set()
    plan = None
    for runner in results:
        identifier, module = runner["id"], runner["module"]
        if (not re.fullmatch(r"[a-zA-Z0-9_-]+", identifier)
                or not re.fullmatch(r"fapi2-[a-zA-Z0-9_-]+", module)
                or module in seen or runner["status"] != "FINISHED"):
            raise ValueError("Invalid or duplicate runner")
        seen.add(module)
        if runner["result"] == "PASSED":
            continue
        log = root / "report" / f"test-log-{module}-{identifier}.json"
        report = json.loads(log.read_bytes())
        info, events = report["testInfo"], report["results"]
        plan = plan or info["planId"]
        if (not plan or info["planId"] != plan or info["_id"] != identifier
                or info["testName"] != module or info["result"] != runner["result"]
                or info["status"] != runner["status"]
                or info["variant"]["sender_constrain"] != "dpop"
                or info["variant"]["client_auth_type"] != "private_key_jwt"):
            raise ValueError("Wrong plan, variant or result")
        if module == HOLDER and runner["result"] == "SKIPPED":
            if not any(e.get("testId") == identifier and e.get("src") == HOLDER
                       and e.get("result") == "SKIPPED" and e.get("msg") == SKIP_REASON
                       for e in events):
                raise ValueError("Missing certificate-specific skip reason")
            print("SKIPPED", HOLDER, "DPoP with private_key_jwt, see separate mTLS probe")
            continue
        scenario = module.removeprefix(PREFIX)
        if runner["result"] != "REVIEW" or scenario not in EXPECTED:
            raise ValueError("Unexpected non-passing result")
        capture = json.loads((root / f"review-{identifier}.json").read_bytes())
        if capture["module"] != module or capture["observation"] != EXPECTED[scenario]:
            raise ValueError(f"Unexpected error page for {module}")
        images = [(i, e["img"]) for i, e in enumerate(events)
                  if e.get("testId") == identifier and e.get("result") == "REVIEW"
                  and e.get("img", "").startswith("data:image/png;base64,")]
        if len(images) != 1:
            raise ValueError(f"Expected one screenshot for {module}")
        index, image = images[0]
        png = base64.b64decode(image.split(",", 1)[1], validate=True)
        if hashlib.sha256(png).hexdigest() != capture["screenshot_sha256"]:
            raise ValueError(f"Unmatched screenshot for {module}")
        if not check_request(scenario, events[:index]) or not check_par(scenario, events[:index]):
            raise ValueError(f"Missing request evidence for {module}")
        print("REVIEW", module, capture["observation"], capture["screenshot_sha256"])
    if not {HOLDER, *(PREFIX + key for key in EXPECTED)} <= seen:
        raise ValueError("Missing mandatory FAPI runners")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    verify(parser.parse_args().artifacts)
