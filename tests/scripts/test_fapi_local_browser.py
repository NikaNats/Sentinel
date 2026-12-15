"""Offline checks for the local OIDF browser driver."""

import io
import unittest
from unittest.mock import AsyncMock, Mock, patch

import fapi_local_browser as driver


class RunnerTests(unittest.TestCase):
    def test_multiple_visits_to_same_url_are_distinct_steps(self):
        self.assertIsNone(driver.redirect({"visited": ["old"]}))
        self.assertEqual((0, "u"), driver.redirect({"urls": ["u", "v"]}))
        self.assertEqual((1, "u"), driver.redirect({"urls": ["u"], "visited": ["u"]}))

    @patch("fapi_local_browser.suite_client")
    def test_finished_runner_never_navigates(self, client):
        client.return_value.open.return_value = io.BytesIO(b'{"status":"FINISHED"}')
        self.assertEqual(("FINISHED", None), driver.next_step("id"))
        client.return_value.open.assert_called_once()

    @patch("fapi_local_browser.suite_client")
    def test_upload_requires_one_safe_slot(self, client):
        for body in (b'[]', b'[{"upload":"../x"}]', b'[{"upload":"a"},{"upload":"b"}]'):
            client.reset_mock()
            client.return_value.open.return_value = io.BytesIO(body)
            self.assertEqual("manual", driver.submit_error("id", b"png"))
            client.return_value.open.assert_called_once()

    @patch("fapi_local_browser.suite_client")
    def test_only_upload_to_runner_evidence_endpoint(self, client):
        client.return_value.open.side_effect = [io.BytesIO(b'[{"upload":"a"}]'), io.BytesIO()]
        self.assertEqual("evidence submitted", driver.submit_error("id", b"png"))
        request = client.return_value.open.call_args.args[0]
        self.assertEqual(driver.API + "log/id/images/a", request.full_url)
        self.assertEqual(b"data:image/png;base64,cG5n", request.data)


class NavigationTests(unittest.IsolatedAsyncioTestCase):
    async def test_blocks_foreign_hosts_and_realms(self):
        for url in ("https://localhost:8444.example.org/", "https://keycloak:8445/realms/master/"):
            route = Mock(abort=AsyncMock(), continue_=AsyncMock())
            route.request.url = url
            await driver.restrict(route)
            route.abort.assert_awaited_once()
            route.continue_.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
