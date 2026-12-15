import unittest

from verify_fapi_reviews import check_request


def redirect(query):
    return {"redirect_to_authorization_endpoint": "https://example.org/auth?" + query}


class ReviewTests(unittest.TestCase):
    def test_requires_completed_exchange_before_reuse(self):
        scenario = "par-attempt-reuse-request_uri"
        first = redirect("request_uri=a")
        token = {"body_json": {"access_token": "test"}}
        self.assertTrue(check_request(scenario, [first, token, first]))
        self.assertFalse(check_request(scenario, [first, first, token]))
        self.assertFalse(check_request(scenario, [first, token, redirect("request_uri=b")]))

    def test_requires_full_expiry_wait(self):
        scenario = "par-attempt-to-use-expired-request_uri"
        events = [{"src": "WaitForExpiry", "time": t} for t in (1, 60000)]
        events.append(redirect("request_uri=a"))
        self.assertFalse(check_request(scenario, events))
        events[1]["time"] += 1
        self.assertTrue(check_request(scenario, events))

    def test_wrong_request_shape(self):
        request = [redirect("request_uri=a&client_id=original")]
        for scenario in ("state-only-outside-request-object-not-used",
                         "ensure-unsigned-authorization-request-without-using-par-fails",
                         "par-attempt-to-use-request_uri-for-different-client"):
            self.assertFalse(check_request(scenario, request))
