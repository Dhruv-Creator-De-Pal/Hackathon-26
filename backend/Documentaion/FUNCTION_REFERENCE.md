# Backend Function Reference

This reference describes what each backend function does, the parameters it
accepts, the data it returns, and how the main functions connect. The companion
diagram is [Backend Function Flow.canvas](./Backend%20Function%20Flow.canvas).

## Live Gmail scan flow

The backend has two entry points into the same email-analysis pipeline:

1. The HTTP API's `POST /api/emails/scan?limit=20` calls
   `iter_new_email_contents(max_results=limit)`, analyzes each result, and
   returns the batch as JSON.
2. The command-line checker calls `run_checks()`, which continuously polls for
   new messages and prints a small JSON summary for each one.

Both paths use Gmail OAuth, MIME extraction, the email checker, and the score
calculator. The API response omits raw email, plain-text body, HTML body, and
parsed hidden elements. The report-generation CLI is a separate workflow: it
reads a JSON file and does not fetch email from Gmail.

### `backend/src/api.py`

| Function or type | Parameters | Behavior and result |
|---|---|---|
| `health_check()` | None | Returns `{"status": "ok"}`. This checks API liveness only; it does not contact Gmail or authenticate a user. |
| `scan_new_emails(limit=20)` | `limit`: query integer from 1 through 50; defaults to 20. FastAPI validates it before calling the function. | Fetches up to `limit` unseen inbox messages from the last 24 hours, calls `check_email()` for each, records each successfully analyzed ID and score, and returns `{"count": n, "emails": [...]}`. A lock serializes scan requests. Missing OAuth client credentials produce HTTP 503. The first request that needs Gmail starts the local browser OAuth flow. |
| `HealthResponse` | `status: str` | Response schema for `GET /api/health`. |
| `FindingResponse` | `code`, `description`, `points` | Schema for one rule-based finding. |
| `LinkResponse` | `text`, `url` | Schema for one extracted HTML link. |
| `EmailScanResponse` | Email ID, sender, domain, IP/GeoIP, authentication, links, findings, and score | Public response schema. The sender is serialized as JSON field `from`. Raw content is not returned. |
| `ScanResponse` | `count`, `emails` | Batch response schema. |

`FRONTEND_ORIGINS` is parsed at module load to configure CORS. If it is unset,
the API allows the local development origins listed in
[API.md](./API.md).

### `backend/src/parse.py`

| Function | Parameters | Behavior and result |
|---|---|---|
| `_get_service()` | None | Lazily creates and then caches a Gmail API client. It reads the OAuth client file from `GOOGLE_OAUTH_CREDENTIALS` or the repository-root `credentials.json`, and requests the read-only Gmail scope. The local browser flow begins only when a scan first needs Gmail. |
| `_connect_db()` | None | Opens the SQLite database at `EMAILS_LOGGED_DB` or the repository-root `emails_logged.db`, creates the `seen(id, sha256, score)` table if necessary, and returns the connection. |
| `fetch_mail_G(max_results=100)` | `max_results`: maximum Gmail messages requested. | Calls Gmail's `users.messages.list` for `in:inbox newer_than:1d`, then filters out IDs already present in `seen`. Returns unseen message IDs. |
| `fetch_raw(msg_id)` | `msg_id`: Gmail message ID. | Requests that Gmail message in `raw` format, URL-safe-base64-decodes the payload, and returns raw RFC 5322 bytes. |
| `fetch_email_content(msg_id)` | `msg_id`: Gmail message ID. | Calls `fetch_raw()`, parses MIME, and returns `{"raw": bytes, "text": str, "html": str}`. Attachments and nested `message/rfc822` parts are skipped. |
| `collect_body(part)` (nested in `fetch_email_content`) | One parsed MIME part. | Recursively traverses multipart children, collecting only `text/plain` and `text/html` body parts. It does not return a value; it fills the enclosing function's body-part lists. |
| `iter_new_email_contents(max_results=100)` | `max_results`: maximum Gmail messages requested. | Yields one dictionary per unseen message: `id`, `raw`, `text`, and `html`. It combines `fetch_mail_G()` with `fetch_email_content()`. |
| `mark_email_seen(msg_id, score=None)` | `msg_id`: Gmail message ID; `score`: optional computed score. | Inserts or replaces the message ID and score in SQLite after analysis succeeds. |
| `poll_new_email_contents(poll_seconds=10)` | `poll_seconds`: delay between inbox checks. | Infinite generator used by the CLI. Yields each email from `iter_new_email_contents()`, records it as seen when iteration resumes, then sleeps before polling again. |

Important values used by this module:

- `SCOPES` contains only `https://www.googleapis.com/auth/gmail.readonly`.
- `GOOGLE_OAUTH_CREDENTIALS` and `EMAILS_LOGGED_DB` override their default
  paths; they are read when this module is imported.
- The API scan has its own `limit` of 1–50 and passes that value to
  `iter_new_email_contents(max_results=...)`. The polling CLI uses the
  iterator's default maximum of 100 each cycle.

### `backend/src/check_point.py`

| Function | Parameters | Behavior and result |
|---|---|---|
| `domain(addr)` | Sender email address string. | Extracts and returns the registered domain with `tldextract`; an address without `@` produces an empty domain. |
| `extract_origin_ip(received_headers)` | Sequence of parsed `Received` header values. | Checks headers from oldest to newest, extracts IPv4/IPv6 candidates, and returns the first globally routable address. Returns `None` if no public candidate is found. Header-derived addresses are not proof of sender identity. |
| `lookup_geolocation(address)` | Candidate IP string or `None`. | Looks up optional local GeoLite City and ASN databases. Returns `(location, network_organization)`; either result may be `None`. Logs a warning when a database file is absent and handles an address not found in a database. |
| `check_email(email_data)` | Mapping with `id`, raw email bytes, plain `text`, and `html`. | Parses headers and sender, calls `extract_origin_ip()`, `lookup_geolocation()`, `domain()`, and `authenticate_message()`, scans text/HTML, builds findings, calls `calculate_score()`, and returns the full internal analysis mapping. |
| `run_checks()` | None. | Infinite generator that consumes `poll_new_email_contents()` and yields `check_email(email_data)` results. Used by the CLI, not by the HTTP route. |

`check_email()`'s internal analysis includes raw/text/HTML content, `from`,
`domain`, `received`, origin IP, GeoIP fields, Gmail authentication headers,
authentication result, links, password/hidden-content indicators, keyword
hits, findings, and score. `authenticate_message()` is called with SPF disabled
and DKIM/DMARC enabled. `RULES` and `FINDING_POINTS` are module-level constants,
not functions.

### `backend/src/scores.py`

| Function | Parameters | Behavior and result |
|---|---|---|
| `calculate_score(findings)` | Iterable of finding mappings with optional numeric `points`. | Sums numeric points, ignores non-numeric point values, returns 0 for no findings, and caps the result at 100. |

### `backend/src/main.py`

| Function | Parameters | Behavior and result |
|---|---|---|
| `main()` | None. | CLI entry point. Iterates `run_checks()`, writes a JSON subset of each result to stdout, and exits cleanly on Ctrl+C. It does not start the FastAPI server. |

## JSON report, AI summary, and PDF flow

This is a separate CLI workflow for an existing analysis JSON file:

`ai.cli.main(argv)` → `create_report()` → `build_report_data()` → optional AI
summary through `request_summary()` → JSON and PDF output.

### `backend/ai/cli.py`

| Function | Parameters | Behavior and result |
|---|---|---|
| `main(argv=None)` | Optional argument list; when `None`, argparse reads process arguments. | Parses the input JSON path, output directory, provider/model settings, raw-content options, and `--no-ai`. It creates an `AIConfig`, optionally prompts for a provider API key, then calls `create_report()`. |

### `backend/ai/workflow.py`

| Function | Parameters | Behavior and result |
|---|---|---|
| `_json_safe(value)` | Any Python value. | Recursively converts values into JSON-compatible values; encodes bytes as base64, serializes date-like objects with `isoformat()`, stringifies unknown values, and rejects non-finite floats. |
| `_normalise_email(analysis)` | One mapping containing an email analysis. | Validates the mapping and normalizes its values. Raw bytes become readable `raw_email` plus `raw_email_base64`; other fields pass through `_json_safe()`. |
| `_email_list(source)` | One analysis mapping, a sequence of analyses, or a report-bundle mapping. | Accepts `email_analyses`, `analysis`, a direct analysis, or a sequence; validates that at least one result exists and normalizes each email. |
| `_coverage(emails)` | Normalized email-analysis mappings. | Produces a report of available analysis fields, unavailable data, and the scanner's known limitations. |
| `build_report_data(source, development_status=None)` | Source analysis/bundle and optional project-status value. | Creates the JSON-safe report bundle with schema version, UTC generation time, normalized analyses, coverage, and development status. |
| `_model_context(report_data, include_raw)` | Built report mapping and boolean raw-content choice. | Builds the AI request context. It removes the base64 copy, omits raw/text/HTML by default, and truncates included raw/text/HTML content at `RAW_PROMPT_LIMIT`. |
| `_validate_ai_summary(response_text)` | AI response string expected to contain JSON. | Parses and validates exactly four fields: `executive_summary`, `risk_interpretation`, `recommendations`, and `limitations`; list entries must be strings. Raises `ValueError` for malformed output. |
| `write_input_json(source, output_path, development_status=None)` | Analysis/bundle, output path, and optional status. | Calls `build_report_data()`, creates the destination directory, writes indented UTF-8 JSON, and returns the output `Path`. |
| `create_report(source, output_dir=None, config=None, include_raw=None, use_ai=True, development_status=None)` | Analysis/bundle plus output, provider, raw-content, AI-use, and status options. | Builds report data, optionally calls the AI provider and validates its response, writes a timestamped JSON file, calls `write_pdf()`, and returns both output paths. `use_ai=False` creates a report without a network AI request. |

`source` is supplied JSON; this workflow does not call Gmail or the live scanner.
The CLI can read a direct checker result, a list of results, or a report
bundle.

### `backend/ai/provider.py`

| Function or type | Parameters | Behavior and result |
|---|---|---|
| `AIConfig` | `provider`, `base_url`, `model`, optional `api_key`, `timeout`. | Immutable configuration for the Ollama or OpenAI-compatible chat endpoint. Defaults to local Ollama. |
| `endpoint()` (`AIConfig` method) | No explicit parameters; reads the instance configuration. | Normalizes and returns the provider chat URL, or raises `ValueError` for an unsupported provider. |
| `request_summary(context, config)` | JSON-safe context mapping and an `AIConfig`. | Creates a JSON-only analyst prompt, sends an HTTP POST to the configured endpoint, reports HTTP/network/JSON errors, validates the provider response envelope, and returns the generated content string. |

### `backend/ai/pdf_report.py`

| Function | Parameters | Behavior and result |
|---|---|---|
| `_paragraph(value, style)` | Value and ReportLab paragraph style. | Makes a value safe for ReportLab markup: substitutes characters outside cp1252, escapes markup, converts newlines, and returns a `Paragraph`. |
| `_styles()` | None. | Builds and returns the named monochrome ReportLab paragraph styles. |
| `_table(rows, widths, header=True)` | Table cell rows, column widths, and whether the first row is a header. | Builds a ReportLab table and applies borders, padding, alignment, and row colors. |
| `_p(text, style)` | Text and named style. | Small wrapper around `_paragraph()`. |
| `_metadata_table(email, styles)` | One email analysis and style mapping. | Formats message metadata, sender, score, IP, location, network owner, and authentication result into a table. |
| `_email_section(email, index, styles)` | One analysis, its display index, and style mapping. | Builds the per-email PDF section, including metadata, findings, and extracted links. |
| `_footer(canvas, document)` | ReportLab canvas and document objects. | Draws the page rule, confidentiality footer, and page number. |
| `write_pdf(report_data, output_path)` | Complete report mapping and PDF destination path. | Builds the title, AI summary, email sections, coverage, limitations, recommendations, and footer; writes the PDF and returns its `Path`. |
| `json_compact(value)` | Any JSON-serializable value. | Returns indented, Unicode-preserving JSON; used to display development status in the PDF. |

## Function-level connection map

The diagram distinguishes three paths:

- **API scan:** query `limit` → unseen Gmail IDs → MIME content mapping →
  `check_email()` → response mapping and SQLite seen marker.
- **CLI scan:** `main()` → `run_checks()` → repeated polling → same MIME and
  analysis functions → stdout JSON.
- **Report CLI:** input JSON → report normalization/coverage → optional AI
  request → JSON and PDF. This path is not automatically invoked by the scan
  endpoint.
