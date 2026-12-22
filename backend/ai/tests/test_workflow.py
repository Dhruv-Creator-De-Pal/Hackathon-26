import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError

from backend.ai.pdf_report import write_pdf
from backend.ai.provider import AIConfig, request_summary
from backend.ai.workflow import (
    _model_context,
    _validate_ai_summary,
    build_report_data,
    create_report,
    write_input_json,
)


class ReportWorkflowTests(unittest.TestCase):
    def sample_analysis(self):
        return {
            "id": "sample-001",
            "raw": b"From: sender@example.test\r\n\r\nurgent invoice",
            "from": "sender@example.test",
            "domain": "example.test",
            "text": "urgent invoice",
            "html": "",
            "origin_ip": "8.8.8.8",
            "geolocation": None,
            "network_organization": None,
            "authentication_result": "dkim=pass",
            "links": [],
            "findings": [{"code": "urgency", "points": 15}],
            "score": 15,
        }

    def test_build_report_preserves_raw_and_lists_gaps(self):
        report = build_report_data(self.sample_analysis())
        email = report["email_analyses"][0]

        self.assertIn("urgent invoice", email["raw_email"])
        self.assertEqual(email["raw_email_base64"], "RnJvbTogc2VuZGVyQGV4YW1wbGUudGVzdA0KDQp1cmdlbnQgaW52b2ljZQ==")
        self.assertEqual(email["origin_ip"], "8.8.8.8")
        self.assertTrue(any("SPF" in gap for gap in report["analysis_coverage"]["scanner_limitations"]))
        self.assertTrue(any("GeoIP" in gap for gap in report["analysis_coverage"]["not_available"]))

    def test_model_context_can_omit_raw(self):
        report = build_report_data(self.sample_analysis())
        context = _model_context(report, include_raw=False)
        self.assertNotIn("raw_email", context["email_analyses"][0])
        self.assertNotIn("raw_email_base64", context["email_analyses"][0])
        self.assertNotIn("text", context["email_analyses"][0])
        self.assertNotIn("html", context["email_analyses"][0])

    def test_model_context_truncates_large_local_message(self):
        analysis = self.sample_analysis()
        analysis["raw"] = b"x" * 20000
        analysis["text"] = "t" * 20000
        analysis["html"] = "h" * 20000
        email = _model_context(
            build_report_data(analysis),
            include_raw=True,
        )["email_analyses"][0]

        self.assertEqual(len(email["raw_email"]), 18000)
        self.assertEqual(len(email["text"]), 18000)
        self.assertEqual(len(email["html"]), 18000)
        self.assertTrue(email["raw_email_truncated"])
        self.assertTrue(email["text_truncated"])
        self.assertTrue(email["html_truncated"])

    def test_create_report_raw_email_defaults_by_provider(self):
        response_text = json.dumps({
            "executive_summary": "Summary",
            "risk_interpretation": "Interpretation",
            "recommendations": [],
            "limitations": [],
        })
        for config, should_include_raw in (
            (AIConfig(provider="ollama"), True),
            (AIConfig(provider="openai-compatible"), False),
        ):
            captured = {}

            def fake_summary(context, _config):
                captured.update(context)
                return response_text

            with self.subTest(provider=config.provider):
                with tempfile.TemporaryDirectory() as temp_dir:
                    with patch("backend.ai.workflow.request_summary", fake_summary):
                        create_report(
                            self.sample_analysis(),
                            temp_dir,
                            config=config,
                        )
                email = captured["email_analyses"][0]
                self.assertEqual("raw_email" in email, should_include_raw)
                self.assertNotIn("raw_email_base64", email)
                if not should_include_raw:
                    self.assertNotIn("text", email)
                    self.assertNotIn("html", email)

    def test_multiple_inputs_and_wrapped_input(self):
        first = self.sample_analysis()
        second = {**first, "id": "sample-002"}
        list_result = build_report_data([first, second])
        wrapped_result = build_report_data({
            "analysis": first,
            "development_status": {"done": ["email parsing"]},
        })

        self.assertEqual(len(list_result["email_analyses"]), 2)
        self.assertEqual(wrapped_result["email_analyses"][0]["id"], "sample-001")
        self.assertEqual(
            wrapped_result["development_status"]["done"],
            ["email parsing"],
        )

    def test_invalid_or_empty_input_is_rejected(self):
        with self.assertRaises(ValueError):
            build_report_data({"email_analyses": []})
        with self.assertRaises(TypeError):
            build_report_data("not an analysis")
        with self.assertRaises(TypeError):
            build_report_data({"email_analyses": [None]})

    def test_non_finite_numbers_are_rejected_for_valid_json(self):
        analysis = self.sample_analysis()
        analysis["unexpected_metric"] = float("nan")
        with self.assertRaises(ValueError):
            build_report_data(analysis)

    def test_model_summary_requires_expected_json_shape(self):
        summary = {
            "executive_summary": "Review needed.",
            "risk_interpretation": "Rule-based score is low.",
            "recommendations": ["Verify sender out of band."],
            "limitations": ["GeoIP was unavailable."],
        }
        self.assertEqual(_validate_ai_summary(json.dumps(summary)), summary)
        with self.assertRaises(ValueError):
            _validate_ai_summary("not JSON")
        with self.assertRaises(ValueError):
            _validate_ai_summary(json.dumps({**summary, "extra": "field"}))
        with self.assertRaises(ValueError):
            _validate_ai_summary(json.dumps({**summary, "recommendations": [1]}))

    def test_ollama_response_is_parsed(self):
        response_body = json.dumps({
            "message": {"content": json.dumps({
                "executive_summary": "Summary",
                "risk_interpretation": "Interpretation",
                "recommendations": [],
                "limitations": [],
            })}
        }).encode()

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return response_body

        with patch("backend.ai.provider.urlopen", return_value=FakeResponse()):
            content = request_summary(
                {"email_analyses": []},
                AIConfig(provider="ollama"),
            )
        self.assertIn("executive_summary", content)

    def test_openai_compatible_response_is_parsed(self):
        response_body = json.dumps({
            "choices": [{
                "message": {"content": json.dumps({
                    "executive_summary": "Summary",
                    "risk_interpretation": "Interpretation",
                    "recommendations": [],
                    "limitations": [],
                })}
            }]
        }).encode()

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return response_body

        with patch("backend.ai.provider.urlopen", return_value=FakeResponse()):
            content = request_summary(
                {"email_analyses": []},
                AIConfig(
                    provider="openai-compatible",
                    base_url="https://approved.example/v1",
                    api_key="test-key",
                ),
            )
        self.assertIn("executive_summary", content)

    def test_provider_rejects_malformed_response_envelopes(self):
        cases = [
            (AIConfig(provider="ollama"), b'{"message": null}'),
            (AIConfig(provider="ollama"), b"[]"),
            (AIConfig(provider="openai-compatible"), b'{"choices": []}'),
            (AIConfig(provider="openai-compatible"), b'{"choices": [{"message": null}]}'),
            (AIConfig(provider="ollama"), b"not-json"),
        ]
        for config, response_body in cases:
            class FakeResponse:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def read(self):
                    return response_body

            with self.subTest(provider=config.provider, response=response_body):
                with patch("backend.ai.provider.urlopen", return_value=FakeResponse()):
                    with self.assertRaises(ValueError):
                        request_summary({}, config)

    def test_provider_reports_http_and_connection_failures(self):
        with patch(
            "backend.ai.provider.urlopen",
            side_effect=URLError("connection refused"),
        ):
            with self.assertRaisesRegex(RuntimeError, "Could not connect"):
                request_summary({}, AIConfig())

    def test_provider_reports_http_error_body(self):
        from io import BytesIO
        from urllib.error import HTTPError

        error = HTTPError(
            "http://localhost:11434/api/chat",
            503,
            "unavailable",
            {},
            BytesIO(b"model is not loaded"),
        )
        with patch("backend.ai.provider.urlopen", side_effect=error):
            with self.assertRaisesRegex(RuntimeError, "HTTP 503"):
                request_summary({}, AIConfig())

    def test_no_ai_pipeline_writes_json_and_pdf(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            paths = create_report(
                self.sample_analysis(),
                temp_dir,
                use_ai=False,
            )
            json_path = Path(paths["json"])
            pdf_path = Path(paths["pdf"])

            self.assertTrue(json_path.is_file())
            self.assertTrue(pdf_path.is_file())
            self.assertTrue(pdf_path.read_bytes().startswith(b"%PDF-"))
            saved = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["ai_review"]["status"], "not_requested")
            self.assertEqual(saved["email_analyses"][0]["score"], 15)

    def test_default_output_directory_is_repository_root(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch("backend.ai.workflow.PROJECT_ROOT", Path(temp_dir)):
                paths = create_report(self.sample_analysis(), use_ai=False)
            self.assertEqual(Path(paths["json"]).parent, Path(temp_dir))
            self.assertEqual(Path(paths["pdf"]).parent, Path(temp_dir))

    def test_pdf_handles_many_emails_and_escaped_content(self):
        report_data = build_report_data([
            {
                **self.sample_analysis(),
                "id": f"case-{index}",
                "from": "a<b@example.test>",
                "links": [("<script>alert(1)</script>", "https://example.test/?a=1&b=2")],
                "findings": [],
            }
            for index in range(12)
        ])
        report_data["ai_review"] = {
            "executive_summary": "Review <carefully> & verify.",
            "risk_interpretation": "Rule score is informational.",
            "recommendations": ["Validate sender."],
            "limitations": ["No geolocation."],
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = write_pdf(report_data, Path(temp_dir) / "batch.pdf")
            pdf_bytes = pdf_path.read_bytes()

        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 1000)

    def test_pdf_handles_rupee_and_non_latin_characters(self):
        report_data = build_report_data({
            **self.sample_analysis(),
            "findings": [{
                "code": "money",
                "points": 20,
                "description": "Payment request ₹500; suspicious text 🚩",
            }],
        })
        report_data["ai_review"] = {
            "executive_summary": "Review payment request.",
            "risk_interpretation": "Check the amount.",
            "recommendations": [],
            "limitations": [],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            pdf_path = write_pdf(report_data, Path(temp_dir) / "unicode.pdf")
            self.assertTrue(pdf_path.read_bytes().startswith(b"%PDF-"))

    def test_json_output_is_valid_and_preserves_original_score(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            paths = create_report(
                self.sample_analysis(),
                temp_dir,
                use_ai=False,
                development_status={"implemented": ["rule scoring"], "pending": ["URLs"]},
            )
            saved = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
        self.assertEqual(saved["email_analyses"][0]["score"], 15)
        self.assertEqual(saved["development_status"]["pending"], ["URLs"])
        self.assertIn("raw_email_base64", saved["email_analyses"][0])

    def test_write_input_json_accepts_direct_checker_result(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = write_input_json(
                self.sample_analysis(),
                Path(temp_dir) / "nested" / "input.json",
            )
            saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(saved["email_analyses"][0]["id"], "sample-001")
        self.assertIn("raw_email_base64", saved["email_analyses"][0])


if __name__ == "__main__":
    unittest.main()
