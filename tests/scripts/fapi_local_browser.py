"""Drive a fresh local FAPI plan with the disposable sentinel-dast fixture."""

import argparse
import asyncio
import base64
import collections
import hashlib
import json
import re
import ssl
import time
from pathlib import Path
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, build_opener

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from playwright.async_api import async_playwright

SUITE = "https://localhost:8444/"
REALM = "https://keycloak:8443/realms/sentinel-dast/"
AUTH = REALM + "protocol/openid-connect/auth"
LOGIN = REALM + "login-actions/authenticate"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def pin(path):
    cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    key = cert.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(key).digest()).decode()


def redirect(identifier):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile="infra/fapi-conformance/certs/ca.crt")
    client = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ctx))
    with client.open(SUITE + "api/log/" + identifier, timeout=12) as response:
        logs = json.load(response)
    return logs[-1].get("redirect_to") if logs else None


async def restrict(route):
    if route.request.url.startswith((SUITE, REALM)):
        await route.continue_()
    else:
        await route.abort()


async def drive(browser, user, url, module):
    context = await browser.new_context(service_workers="block")
    try:
        await context.route("**/*", restrict)
        page = await context.new_page()
        page.set_default_timeout(12000)
        await page.goto(url, wait_until="domcontentloaded")
        form = page.locator("#kc-form-login")
        if await form.count():
            if await form.evaluate("f => f.action.split('?')[0]") != LOGIN:
                return "unexpected form"
            if module.endswith("-user-rejects-authentication"):
                await form.evaluate("""f => {
      const cancel = document.createElement('input');
      cancel.name = 'cancel'; cancel.value = 'true';
      f.append(cancel); f.requestSubmit();
    }""")
            else:
                await form.locator("[name=username]").fill(user["username"])
                await form.locator("[name=password]").fill(
                    user["credentials"][0]["value"]
                )
                await form.locator("[type=submit]").first.click()
        await page.wait_for_url(SUITE + "test/**", wait_until="domcontentloaded")
        await page.wait_for_load_state("networkidle")
        return "callback"
    finally:
        await context.close()


async def main(root, timeout):
    ids = root / "runner-ids.tsv"
    if root.exists() and any(root.iterdir()):
        raise SystemExit("Start before the runner with a fresh artifact directory")
    user = json.loads(
        Path("infra/keycloak/realms/sentinel-dast.json").read_text("utf-8-sig")
    )["users"][0]
    pins = ",".join(
        map(
            pin, ["infra/certs/keycloak.crt", "infra/fapi-conformance/certs/server.crt"]
        )
    )
    limit = asyncio.Semaphore(3)

    async def attempt(identifier, module):
        for _ in range(12):
            await asyncio.sleep(1)
            url = await asyncio.to_thread(redirect, identifier)
            if not url:
                continue
            if url.split("?")[0] != AUTH:
                return "manual"
            async with limit:
                return await drive(browser, user, url, module)
        return "no redirect"

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            channel="chrome",
            args=[
                "--host-resolver-rules=MAP keycloak 127.0.0.1",
                "--no-proxy-server",
                "--ignore-certificate-errors-spki-list=" + pins,
            ],
        )
        jobs = {}
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if ids.exists():
                for line in ids.read_text().splitlines():
                    match = re.fullmatch(
                        r"([a-zA-Z0-9_-]+)\t(fapi2-[A-Za-z0-9_-]+)", line
                    )
                    if match and match[1] not in jobs:
                        jobs[match[1]] = asyncio.create_task(
                            attempt(*match.groups()), name=match[2]
                        )
            if (root / "fapi-result.json").exists():
                break
            await asyncio.sleep(1)
        results = await asyncio.gather(*jobs.values(), return_exceptions=True)
        await browser.close()
        print(
            collections.Counter(
                r if isinstance(r, str) else type(r).__name__ for r in results
            )
        )
        for job, result in zip(jobs.values(), results, strict=True):
            if result not in ("callback", "no redirect"):
                # Playwright errors may include authorization URLs.
                print(
                    job.get_name(),
                    type(result).__name__ if isinstance(result, Exception) else result,
                )
        if (
            not (root / "fapi-result.json").exists()
            or "callback" not in results
            or any(r not in ("callback", "no redirect") for r in results)
        ):
            raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    asyncio.run(main(args.artifacts, args.timeout))
