"""Match local browser evidence to exported OIDF logs without regrading results."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re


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
        print(module, capture["observation"])
    if not seen:
        raise ValueError("No reviews to verify")
    print(f"Matched {len(seen)} screenshots. Manual review still required.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    verify(parser.parse_args().artifacts)
