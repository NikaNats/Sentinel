"""Check the hosted job's inputs without printing secret values."""
import os
import re
from urllib.parse import urlsplit

urls = ("STAGING_KEYCLOAK_ISSUER", "STAGING_KEYCLOAK_ADMIN_URL",
        "STAGING_API_RESOURCE_URL", "FAPI_SUITE_URL")
required = (*urls, "STAGING_KEYCLOAK_REALM", "STAGING_KEYCLOAK_ADMIN_USER",
            "STAGING_KEYCLOAK_ADMIN_PASSWORD", "FAPI_SUITE_TOKEN")
invalid = {key for key in required if not os.getenv(key, "").strip()}
realm = os.getenv("STAGING_KEYCLOAK_REALM", "")
if not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", realm):
    invalid.add("STAGING_KEYCLOAK_REALM")
for key in urls:
    value = os.getenv(key, "")
    try:
        url = urlsplit(value)
        if (not value.startswith("https://") or not url.hostname or url.port == 0
                or url.username is not None or re.search(r"[\s\\?#]", value)):
            invalid.add(key)
        if key == "STAGING_KEYCLOAK_ISSUER" and not url.path.endswith("/realms/" + realm):
            invalid.add(key)
    except ValueError:
        invalid.add(key)
if invalid:
    raise SystemExit("Invalid or missing staging-fapi settings: " + ", ".join(sorted(invalid)))
