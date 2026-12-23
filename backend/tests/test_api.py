from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.src.api import app
from backend.src.parse import fetch_mail_G, mark_email_seen


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_health_endpoint_and_openapi_documentation(self):
        response = self.client.get("/api/health")
        schema = self.client.get("/openapi.json").json()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})
        self.assertIn("/api/health", schema["paths"])
        self.assertIn("/api/emails/scan", schema["paths"])

    def test_scan_returns_public_analysis_and_marks_email_seen(self):
        message = {"id": "message-1", "raw": b"private", "text": "", "html": ""}
        analysis = {
            "id": "message-1",
            "from": "sender@example.com",
            "domain": "example.com",
            "origin_ip": None,
            "geolocation": None,
            "network_organization": None,
            "gmail_authentication_results": [],
            "authentication_result": "dkim=pass",
            "links": [("Review", "https://example.com")],
            "findings": [{"code": "urgency", "description": "Urgent", "points": 15}],
            "score": 15,
        }
        with (
            patch(
                "backend.src.api.iter_new_email_contents",
                return_value=iter([message]),
            ),
            patch("backend.src.api.check_email", return_value=analysis),
            patch("backend.src.api.mark_email_seen") as mark_seen,
        ):
            response = self.client.post("/api/emails/scan?limit=1")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        email = response.json()["emails"][0]
        self.assertEqual(email["from"], "sender@example.com")
        self.assertEqual(email["links"][0]["url"], "https://example.com")
        self.assertNotIn("raw", email)
        mark_seen.assert_called_once_with("message-1", 15)

    def test_scan_limit_is_validated(self):
        response = self.client.post("/api/emails/scan?limit=51")

        self.assertEqual(response.status_code, 422)

    def test_scan_reports_missing_oauth_credentials(self):
        with patch(
            "backend.src.api.iter_new_email_contents",
            side_effect=FileNotFoundError,
        ):
            response = self.client.post("/api/emails/scan")

        self.assertEqual(response.status_code, 503)
        self.assertIn("credentials.json", response.json()["detail"])

    def test_cors_allows_configured_local_frontend_origin(self):
        response = self.client.options(
            "/api/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.headers["access-control-allow-origin"],
            "http://localhost:5173",
        )

    def test_scanned_messages_are_excluded_from_later_scans(self):
        class Messages:
            def list(self, **kwargs):
                return self

            def execute(self):
                return {"messages": [{"id": "seen"}, {"id": "new"}]}

        class Users:
            def messages(self):
                return Messages()

        class Service:
            def users(self):
                return Users()

        with tempfile.TemporaryDirectory() as temp_dir:
            database_path = Path(temp_dir) / "emails_logged.db"
            with (
                patch("backend.src.parse.DATABASE_PATH", database_path),
                patch("backend.src.parse._get_service", return_value=Service()),
            ):
                mark_email_seen("seen", 15)
                unseen = fetch_mail_G(max_results=2)

        self.assertEqual(unseen, ["new"])


if __name__ == "__main__":
    unittest.main()
