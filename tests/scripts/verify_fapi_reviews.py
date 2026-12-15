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


def verify(root):
    results = json.loads((root / "fapi-result.json").read_bytes())
    seen = set()
    for runner in results:
        if runner["result"] != "REVIEW":
            continue
        identifier, module = runner["id"], runner["module"]
        if (not re.fullmatch(r"[a-zA-Z0-9_-]+", identifier)
                or not re.fullmatch(r"fapi2-[a-zA-Z0-9_-]+", module)
                or identifier in seen):
            raise ValueError("Invalid review runner")
        seen.add(identifier)
        capture = json.loads((root / f"review-{identifier}.json").read_bytes())
        log = root / "report" / f"test-log-{module}-{identifier}.json"
        events = json.loads(log.read_bytes())["results"]
        if capture["module"] != module or not any(
            hashlib.sha256(base64.b64decode(image.split(",", 1)[1], validate=True))
            .hexdigest() == capture["screenshot_sha256"]
            for event in events
            if (image := event.get("img", "")).startswith("data:image/png;base64,")
        ):
            raise ValueError(f"Unmatched screenshot for {module}")
        scenario = module.removeprefix("fapi2-security-profile-final-")
        if scenario not in EXPECTED or capture["observation"] != EXPECTED[scenario]:
            raise ValueError(f"Unexpected error page for {module}")
        if not check_request(scenario, events):
            raise ValueError(f"Missing request evidence for {module}")
        print(module, capture["observation"])
    if not seen:
        raise ValueError("No reviews to verify")
    print(f"Matched {len(seen)} screenshots. Manual review still required.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    verify(parser.parse_args().artifacts)
