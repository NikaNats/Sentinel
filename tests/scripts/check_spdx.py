"""Reject malformed or dependency-free inventories before publishing them."""
import json
from pathlib import Path
import sys


def validate(data):
    if data.get("spdxVersion") not in {"SPDX-2.2", "SPDX-2.3"} or not data.get("documentNamespace"):
        raise ValueError("Expected an SPDX document with a namespace")
    seen = set()
    nuget = set()
    for package in data["packages"]:
        identifier = package["SPDXID"]
        if not package["name"] or not identifier.startswith("SPDXRef-") or identifier in seen:
            raise ValueError("Invalid or duplicate SPDX package")
        seen.add(identifier)
        for ref in package.get("externalRefs", []):
            locator = ref["referenceLocator"]
            if locator.startswith("pkg:nuget/") and package.get("versionInfo"):
                nuget.add(locator.split("@")[0].lower())
    if "pkg:nuget/microsoft.identitymodel.jsonwebtokens" not in nuget:
        raise ValueError("Inventory omitted Microsoft.IdentityModel.JsonWebTokens")
    print(f"Verified SPDX structure and found {len(nuget)} distinct versioned NuGet dependencies")


if __name__ == "__main__":
    validate(json.loads(Path(sys.argv[1]).read_text()))
