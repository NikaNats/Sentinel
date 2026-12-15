"""Drive a fresh local FAPI plan with the disposable sentinel-fapi fixture."""

import argparse
import asyncio
import base64
import collections
import hashlib
import json
import os
import re
import ssl
import time
from pathlib import Path
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from playwright.async_api import async_playwright

SUITE = "https://localhost:8444/"
API = "https://127.0.0.1:8444/api/"
REALM = "https://keycloak:8445/realms/sentinel-fapi/"
if os.environ.get("FAPI_LOCAL_MTLS_PROBE") == "true":
    REALM = "https://keycloak:8445/realms/sentinel-fapi-mtls/"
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


def suite_client():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile="infra/fapi-conformance/certs/ca.crt")
    return build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ctx))


def next_step(identifier):
    client = suite_client()
    with client.open(API + "info/" + identifier, timeout=12) as response:
        status = json.load(response)["status"]
    if status != "WAITING":
        return status, None
    with client.open(API + "runner/" + identifier, timeout=12) as response:
        browser = json.load(response)["browser"]
    return status, redirect(browser)


def redirect(browser):
    urls = browser.get("urls", [])
    if urls:
        return len(browser.get("visited", [])), urls[0]


def record_visit(identifier, url):
    endpoint = f"{API}runner/browser/{identifier}/visit?url={quote(url, safe='')}"
    with suite_client().open(Request(endpoint, method="POST"), timeout=12):
        pass


def submit_error(identifier, png):
    client = suite_client()
    endpoint = API + "log/" + identifier + "/images"
    with client.open(endpoint, timeout=12) as response:
        slots = [x["upload"] for x in json.load(response) if x.get("upload")]
    if len(slots) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]+", slots[0]):
        return "manual"
    data = b"data:image/png;base64," + base64.b64encode(png)
    request = Request(endpoint + "/" + slots[0], data, {"Content-Type": "text/plain"})
    with client.open(request, timeout=12):
        return "evidence submitted"


async def restrict(route):
    if route.request.url.startswith((SUITE, REALM)):
        await route.continue_()
    else:
        await route.abort()


# Only record known static page messages. Dynamic errors can contain sensitive data.
ERROR_PAGES = {
    "PAR not found. not issued or used multiple times.": "par-unavailable",
    "Invalid Request": "invalid-request",
    "request_uri not included.": "missing-request-uri",
    "Include state in the pushed authorization request": "state-outside-par",
    "PAR request did not include necessary parameters": "missing-par-parameters",
}


async def drive(context, user, url, module, identifier, first, root):
    # Keep the first login tab and its cookies alive during a pending PAR retry.
    page = await context.new_page()
    page.set_default_timeout(12000)
    await page.goto(url, wait_until="domcontentloaded")
    form = page.locator("#kc-form-login")
    await asyncio.to_thread(record_visit, identifier, url)
    if first and module.endswith("-prior-to-auth-completion-succeeds"):
        await form.wait_for(state="visible")
        return "login opened"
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
    error = page.locator("#kc-error-message")
    if page.url.startswith(REALM) and await error.is_visible():
        message = " ".join((await error.inner_text()).split())
        observation = ERROR_PAGES.get(message)
        if not observation:
            return "manual"
        png = await error.screenshot()
        (root / f"review-{identifier}.json").write_text(json.dumps({
            "module": module, "observation": observation,
            "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        }), encoding="utf-8")
        return await asyncio.to_thread(submit_error, identifier, png)
    await page.wait_for_url(SUITE + "test/**", wait_until="domcontentloaded")
    await page.wait_for_load_state("networkidle")
    return "callback"


async def main(root, timeout, ready_file=None):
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
    # Modules in a plan can share a proof key and rotate the same resource nonce.
    limit = asyncio.Semaphore(1)

    async def attempt(identifier, module):
        context = await browser.new_context(service_workers="block")
        try:
            await context.route("**/*", restrict)
            return await run_steps(context, identifier, module)
        finally:
            await context.close()

    async def run_steps(context, identifier, module):
        seen = set()
        outcome = "no redirect"
        while time.monotonic() < end and not (root / "fapi-result.json").exists():
            await asyncio.sleep(1)
            status, step = await asyncio.to_thread(next_step, identifier)
            if status == "FINISHED":
                return outcome
            if status == "INTERRUPTED":
                return "interrupted"
            if not step or step in seen:
                continue
            _, url = step
            if url.split("?")[0] != AUTH:
                return "manual"
            async with limit:
                outcome = await drive(context, user, url, module, identifier, not seen, root)
                if outcome not in ("callback", "evidence submitted", "login opened"):
                    return outcome
                seen.add(step)
                # This module drives many resource calls after the callback.
                # Keep the shared nonce stable until it finishes the batch.
                if module.endswith("-dpop-negative-tests"):
                    while time.monotonic() < end:
                        state, pending = await asyncio.to_thread(next_step, identifier)
                        if state in ("FINISHED", "INTERRUPTED") or pending:
                            break
                        await asyncio.sleep(0.5)
        return "unfinished"

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            channel="chrome",
            args=[
                "--host-resolver-rules=MAP keycloak 127.0.0.1",
                "--no-proxy-server",
                "--ignore-certificate-errors-spki-list=" + pins,
            ],
        )
        if ready_file:
            ready_file.touch(exist_ok=False)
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
        completed = ("callback", "no redirect", "evidence submitted")
        for job, result in zip(jobs.values(), results, strict=True):
            if result not in completed:
                # Playwright errors may include authorization URLs.
                print(
                    job.get_name(),
                    type(result).__name__ if isinstance(result, Exception) else result,
                )
        if (
            not (root / "fapi-result.json").exists()
            or "callback" not in results
            or any(r not in completed for r in results)
        ):
            raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--ready-file", type=Path)
    args = parser.parse_args()
    asyncio.run(main(args.artifacts, args.timeout, args.ready_file))
