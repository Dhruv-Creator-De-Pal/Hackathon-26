import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch
from zipfile import ZipFile

import requests
from google_auth_oauthlib.flow import WSGITimeoutError

from backend.src import api, history, parse


class EmailApiTests(unittest.TestCase):
    def test_scan_reports_google_authorization_callback_timeout(self):
        with patch.object(
            api,
            "iter_new_email_contents",
            side_effect=WSGITimeoutError("callback timed out"),
        ):
            with self.assertRaises(api.HTTPException) as raised:
                api.scan_new_emails()

        self.assertEqual(raised.exception.status_code, 504)
        self.assertIn("local callback", raised.exception.detail)
        status = api.scan_status()
        self.assertFalse(status.in_progress)
        self.assertEqual(status.failed_stage, "waiting_for_google_authorization")

    def test_scan_reports_the_gmail_stage_that_failed(self):
        with patch.object(
            api,
            "iter_new_email_contents",
            side_effect=parse.GmailIntegrationError(
                "email_fetch", "Gmail API returned HTTP 403."
            ),
        ):
            with self.assertRaises(api.HTTPException) as raised:
                api.scan_new_emails()

        self.assertEqual(raised.exception.status_code, 502)
        self.assertIn("email_fetch", raised.exception.detail)
        self.assertIn("HTTP 403", raised.exception.detail)
        status = api.scan_status()
        self.assertFalse(status.in_progress)
        self.assertEqual(status.failed_stage, "email_fetch")

    def test_oauth_callback_timeout_raises_gmail_integration_error_not_name_error(self):
        with tempfile.TemporaryDirectory() as directory:
            credentials_path = Path(directory) / "credentials.json"
            credentials_path.write_text(
                json.dumps({
                    "installed": {
                        "client_id": "test-client-id",
                        "client_secret": "test-client-secret",
                        "redirect_uris": ["http://localhost"],
                    }
                }),
                encoding="utf-8",
            )
            with (
                patch.object(parse, "_service", None),
                patch.object(parse, "CREDENTIALS_PATH", credentials_path),
                patch.object(parse, "_load_credentials", return_value=None),
                patch.object(parse.InstalledAppFlow, "from_client_secrets_file"),
                patch.object(
                    parse,
                    "_run_local_oauth_flow",
                    side_effect=WSGITimeoutError("timed out"),
                ),
            ):
                with self.assertRaises(parse.GmailIntegrationError) as raised:
                    parse._get_service()

        self.assertEqual(raised.exception.stage, "waiting_for_google_authorization")

    def test_local_oauth_flow_ignores_favicon_and_completes_callback(self):
        access_token = "test-access-token-must-not-appear-in-logs"
        refresh_token = "test-refresh-token-must-not-appear-in-logs"
        authorization_code = "test-auth-code-must-not-appear-in-logs"
        expected_state = "test-state-value"
        captured = {}

        flow = MagicMock()
        flow.credentials.token = access_token
        flow.credentials.refresh_token = refresh_token

        def fake_auth_url(**kwargs):
            return f"https://accounts.google.com/o/oauth2/auth?redirect_uri={flow.redirect_uri}", expected_state

        def fake_open_browser(url, new=1, autoraise=True):
            captured["url"] = url

            def send_requests():
                # Simulate Chrome requesting /favicon.ico before the real redirect.
                r1 = requests.get(f"{flow.redirect_uri}favicon.ico", timeout=5)
                captured["favicon_status"] = r1.status_code
                r2 = requests.get(
                    f"{flow.redirect_uri}?state={expected_state}&code={authorization_code}",
                    timeout=5,
                )
                captured["callback_status"] = r2.status_code
                captured["callback_body"] = r2.text

            threading.Thread(target=send_requests, daemon=True).start()
            return True

        def fake_fetch_token(**kwargs):
            captured["fetch_kwargs"] = kwargs
            return {"access_token": access_token}

        flow.authorization_url.side_effect = fake_auth_url
        flow.fetch_token.side_effect = fake_fetch_token

        with (
            patch.object(parse.webbrowser, "open", side_effect=fake_open_browser),
            self.assertLogs("backend.src.parse", level="INFO") as logs,
        ):
            creds = parse._run_local_oauth_flow(
                flow,
                host="127.0.0.1",
                port=0,
                timeout_seconds=10,
                token_timeout_seconds=15,
            )

        self.assertIs(creds, flow.credentials)
        self.assertTrue(flow.redirect_uri.startswith("http://127.0.0.1:"))
        self.assertEqual(captured["favicon_status"], 204)
        self.assertEqual(captured["callback_status"], 200)
        self.assertIn("Authorization received", captured["callback_body"])
        self.assertEqual(captured["fetch_kwargs"]["timeout"], 15)
        self.assertTrue(
            captured["fetch_kwargs"]["authorization_response"].startswith("https://127.0.0.1:")
        )

        output = "\n".join(logs.output)
        self.assertIn("Google authorization URL generated.", output)
        self.assertIn("Google OAuth callback received.", output)
        self.assertIn("Authorization code received.", output)
        self.assertIn("OAuth token exchange started", output)
        self.assertIn("OAuth token exchange completed.", output)
        self.assertIn("Access token received", output)
        self.assertNotIn(access_token, output)
        self.assertNotIn(refresh_token, output)
        self.assertNotIn(authorization_code, output)

    def test_oauth_logs_stages_without_logging_codes_or_tokens(self):
        service = object()
        access_token = "test-access-token-must-not-appear-in-logs"
        authorization_code = "test-auth-code-must-not-appear-in-logs"
        with tempfile.TemporaryDirectory() as directory:
            credentials_path = Path(directory) / "credentials.json"
            credentials_path.write_text(
                json.dumps({
                    "installed": {
                        "client_id": "test-client-id",
                        "client_secret": "test-client-secret",
                        "redirect_uris": ["http://localhost"],
                    }
                }),
                encoding="utf-8",
            )
            with (
                patch.object(parse, "_service", None),
                patch.object(parse, "CREDENTIALS_PATH", credentials_path),
                patch.object(parse, "_load_credentials", return_value=None),
                patch.object(parse.InstalledAppFlow, "from_client_secrets_file") as create_flow,
                patch.object(parse, "_save_credentials"),
                patch.object(parse, "build", return_value=service),
                self.assertLogs("backend.src.parse", level="INFO") as logs,
            ):
                flow = create_flow.return_value
                flow.credentials.token = access_token
                flow.credentials.refresh_token = "test-refresh-token-must-not-appear-in-logs"
                flow.authorization_url.side_effect = (
                    lambda **kwargs: (f"https://accounts.google.com/o/oauth2/auth?redirect_uri={flow.redirect_uri}", "state1")
                )

                def fake_open_browser(url, new=1, autoraise=True):
                    def hit_callback():
                        requests.get(
                            f"{flow.redirect_uri}?state=state1&code={authorization_code}",
                            timeout=5,
                        )
                    threading.Thread(target=hit_callback, daemon=True).start()
                    return True

                with patch.object(parse.webbrowser, "open", side_effect=fake_open_browser):
                    result = parse._get_service()

        self.assertIs(result, service)
        output = "\n".join(logs.output)
        self.assertIn("OAuth authentication initiated.", output)
        self.assertIn("Google authorization URL generated.", output)
        self.assertIn("Google OAuth callback received.", output)
        self.assertIn("Authorization code received.", output)
        self.assertIn("OAuth token exchange completed.", output)
        self.assertIn("Access token received", output)
        self.assertIn("Gmail API connection established.", output)
        self.assertNotIn(access_token, output)
        self.assertNotIn(authorization_code, output)
        self.assertNotIn("test-refresh-token-must-not-appear-in-logs", output)

    def test_manual_analysis_preserves_checker_score_and_extracts_content(self):
        raw_email = (
            b"From: sender@example.test\r\n"
            b"Subject: Manual test\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Urgent account notice."
        )
        expected_analysis = {
            "id": "manual-test",
            "raw": raw_email,
            "from": "sender@example.test",
            "domain": "example.test",
            "origin_ip": None,
            "geolocation": None,
            "network_organization": None,
            "gmail_authentication_results": [],
            "authentication_result": None,
            "links": [],
            "findings": [{"code": "urgency", "description": "urgent", "points": 15}],
            "score": 15,
        }
        with (
            patch.object(api, "check_email", return_value=expected_analysis) as checker,
            patch.object(api, "_remember"),
        ):
            result = api.analyze_submitted_email(
                api.ManualEmailRequest(raw_email=raw_email.decode("utf-8"))
            )

        self.assertEqual(result.source, "manual")
        self.assertEqual(result.score, 15)
        self.assertEqual(result.subject, "Manual test")
        self.assertEqual(checker.call_args.args[0]["text"], "Urgent account notice.")
        self.assertEqual(checker.call_args.args[0]["html"], "")

    def test_manual_mime_content_extracts_text_and_html_and_skips_attachment(self):
        raw_email = b"\r\n".join([
            b"From: sender@example.test",
            b"MIME-Version: 1.0",
            b"Content-Type: multipart/mixed; boundary=mail",
            b"",
            b"--mail",
            b"Content-Type: text/plain; charset=utf-8",
            b"",
            b"Urgent message body.",
            b"--mail",
            b"Content-Type: text/html; charset=utf-8",
            b"",
            b"<p>HTML body</p>",
            b"--mail",
            b"Content-Type: text/plain",
            b"Content-Disposition: attachment; filename=notes.txt",
            b"",
            b"Attached content must be excluded.",
            b"--mail--",
            b"",
        ])

        content = api._extract_content(raw_email)

        self.assertEqual(content["text"], "Urgent message body.")
        self.assertEqual(content["html"], "<p>HTML body</p>")

    def test_history_persists_summaries_without_raw_email(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(
                history,
                "HISTORY_DATABASE_PATH",
                Path(directory) / "history.sqlite",
            ):
                history.save_history(
                    {"id": "mail-1", "source": "manual", "score": 15},
                    "manual",
                )
                records = history.get_history(10)

        self.assertEqual(records, [{"id": "mail-1", "source": "manual", "score": 15}])

    def test_report_endpoint_returns_json_and_pdf_without_ai(self):
        email = api.EmailScanResponse(
            id="manual-report",
            **{"from": "sender@example.test"},
            subject="Report test",
            source="manual",
            domain="example.test",
            origin_ip=None,
            geolocation=None,
            network_organization=None,
            gmail_authentication_results=[],
            authentication_result=None,
            links=[],
            findings=[
                api.FindingResponse(
                    code="urgency",
                    description="Urgent message",
                    points=15,
                )
            ],
            score=15,
        )

        response = api.generate_report(api.ReportRequest(email=email))

        self.assertEqual(response.media_type, "application/zip")
        with ZipFile(io.BytesIO(response.body)) as archive:
            names = archive.namelist()
            self.assertEqual(len(names), 2)
            self.assertTrue(any(name.endswith(".pdf") for name in names))
            report_name = next(name for name in names if name.endswith(".json"))
            report = json.loads(archive.read(report_name))
        self.assertEqual(report["email_analyses"][0]["score"], 15)
        self.assertEqual(report["email_analyses"][0]["findings"][0]["points"], 15)


if __name__ == "__main__":
    unittest.main()
