import unittest
import json
import sqlite3

from unittest.mock import patch
from urllib.error import URLError
from urllib.parse import parse_qs

from mitmproxy import http
from mitmproxy.test import tflow

from malurl_guard import (
    get_risk_band,
    get_proxy_action,
    generate_canary,
    replace_password_with_canary
)


class TestMalURLGuard(unittest.TestCase):

    def create_flow(self, body=None, content_type=None):
        flow = tflow.tflow()

        if body is None:
            body = b"username=testuser&password=DummyPass123"

        if content_type is None:
            content_type = "application/x-www-form-urlencoded"

        flow.request = http.Request.make(
            "POST",
            "http://malurl-test-server/post",
            body,
            {"Content-Type": content_type}
        )

        return flow

    def test_safe_action(self):
        self.assertEqual(get_proxy_action("safe"), "forward")

    def test_unsure_action(self):
        self.assertEqual(get_proxy_action("unsure"), "block")

    def test_phishing_action(self):
        self.assertEqual(get_proxy_action("phishing"), "canary")

    def test_unknown_action(self):
        self.assertEqual(get_proxy_action("unknown"), "block")

    def test_missing_risk_band(self):
        self.assertEqual(get_proxy_action(None), "block")

    def test_unique_canaries(self):
        first = generate_canary()
        second = generate_canary()

        self.assertTrue(first.startswith("CANARY_"))
        self.assertNotEqual(first, second)

    @patch("malurl_guard.get_risk_band", return_value="safe")
    def test_safe_forwarding(self, mock_risk):
        flow = self.create_flow()
        original = flow.request.get_text()

        replace_password_with_canary(flow)

        self.assertEqual(flow.request.get_text(), original)
        self.assertIsNone(flow.response)

    @patch("malurl_guard.get_risk_band", return_value="unsure")
    def test_unsure_blocking(self, mock_risk):
        flow = self.create_flow()

        replace_password_with_canary(flow)

        self.assertEqual(flow.response.status_code, 403)

    @patch("malurl_guard.save_canary")
    @patch("malurl_guard.get_risk_band", return_value="phishing")
    def test_form_canary_replacement(self, mock_risk, mock_store):
        flow = self.create_flow()

        replace_password_with_canary(flow)

        body = parse_qs(flow.request.get_text())

        self.assertEqual(body["username"], ["testuser"])
        self.assertTrue(body["password"][0].startswith("CANARY_"))
        self.assertNotIn("DummyPass123", flow.request.get_text())
        self.assertIsNone(flow.response)
        mock_store.assert_called_once()

    @patch("malurl_guard.save_canary")
    @patch("malurl_guard.get_risk_band", return_value="phishing")
    def test_json_canary_replacement(self, mock_risk, mock_store):
        flow = self.create_flow(
            json.dumps({
                "username": "jsonuser",
                "password": "DummyPass123"
            }).encode(),
            "application/json"
        )

        replace_password_with_canary(flow)

        body = flow.request.json()

        self.assertEqual(body["username"], "jsonuser")
        self.assertTrue(body["password"].startswith("CANARY_"))
        self.assertNotIn("DummyPass123", flow.request.get_text())
        self.assertIsNone(flow.response)
        mock_store.assert_called_once()

    @patch("urllib.request.urlopen",
           side_effect=URLError("Connection refused"))
    def test_backend_connection_failure(self, mock_api):
        self.assertEqual(get_risk_band("http://lab.test"), "unsure")

    @patch("urllib.request.urlopen",
           side_effect=TimeoutError("Request timed out"))
    def test_backend_timeout(self, mock_api):
        self.assertEqual(get_risk_band("http://lab.test"), "unsure")

    @patch("malurl_guard.get_risk_band", return_value="unknown")
    def test_unknown_band_blocking(self, mock_risk):
        flow = self.create_flow()

        replace_password_with_canary(flow)

        self.assertEqual(flow.response.status_code, 403)

    @patch("malurl_guard.save_canary",
           side_effect=sqlite3.OperationalError("Database unavailable"))
    @patch("malurl_guard.get_risk_band", return_value="phishing")
    def test_form_database_failure(self, mock_risk, mock_store):
        flow = self.create_flow()

        replace_password_with_canary(flow)

        self.assertEqual(flow.response.status_code, 403)

    @patch("malurl_guard.save_canary",
           side_effect=sqlite3.OperationalError("Database unavailable"))
    @patch("malurl_guard.get_risk_band", return_value="phishing")
    def test_json_database_failure(self, mock_risk, mock_store):
        flow = self.create_flow(
            b'{"username":"jsonuser","password":"DummyPass123"}',
            "application/json"
        )

        replace_password_with_canary(flow)

        self.assertEqual(flow.response.status_code, 403)

    def test_malformed_json(self):
        flow = self.create_flow(
            b'{"username":"testuser","password":',
            "application/json"
        )

        replace_password_with_canary(flow)

        self.assertEqual(flow.response.status_code, 403)

    @patch("malurl_guard.parse_qs", side_effect=ValueError)
    def test_form_parsing_failure(self, mock_parser):
        flow = self.create_flow()

        replace_password_with_canary(flow)

        self.assertEqual(flow.response.status_code, 403)

    @patch("malurl_guard.get_risk_band", return_value="safe")
    def test_corporate_password_priority(self, mock_risk):
        flow = self.create_flow(
            b"username=testuser&password=CorporateTest123!"
        )

        replace_password_with_canary(flow)

        self.assertEqual(flow.response.status_code, 403)
        self.assertEqual(
            flow.response.get_text(),
            "Corporate password blocked by MalURL Guard"
        )
        mock_risk.assert_not_called()

    @patch("corporate_check.load_config",
           side_effect=FileNotFoundError)
    def test_configuration_failure(self, mock_config):
        flow = self.create_flow()

        replace_password_with_canary(flow)

        self.assertEqual(flow.response.status_code, 403)


if __name__ == "__main__":
    unittest.main()