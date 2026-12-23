I can’t edit files in this read-only session, but here’s a clean table ready to add to `backend/Documentaion/DIAGNOSTICS.md`:

## Backend Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Runtime | Python 3.15+ | Runs the backend. The project uses lazy-import syntax. |
| Application interface | Command-line program | Starts email checking and prints analysis results. No web framework or API server is currently implemented. |
| Email source | Gmail API (`google-api-python-client`) | Retrieves recent inbox messages. |
| Authentication | Google OAuth (`google-auth-oauthlib`) | Authorizes Gmail access using local credentials. |
| Email parsing | Python `email` and `base64` libraries | Parses raw messages and extracts MIME parts, headers, and body content. |
| Local state | SQLite (`sqlite3`) | Records seen Gmail message IDs to avoid processing them repeatedly. |
| HTML inspection | Beautiful Soup (`beautifulsoup4`) | Extracts links and detects password fields and hidden HTML content. |
| Domain extraction | `tldextract` | Finds the registered domain from the sender’s email address. |
| Email authentication | `authheaders` | Checks DKIM and DMARC. SPF verification is currently disabled. |
| Detection and scoring | Python regular expressions and project scoring logic | Finds selected urgency, money, and secrets-related terms; calculates a rule-based score capped at 100. This is not an ML classifier. |
| IP enrichment | Python `ipaddress` and `geoip2` | Extracts a candidate public IP from mail headers and optionally looks up location and network-owner data. Local GeoLite database files are required for lookups. |
| WHOIS | `whoisit` | Used by a standalone example; WHOIS data is not currently part of per-email analysis. |
| Report output | JSON and ReportLab PDF | Optional reporting workflow exports analysis as JSON and PDF. |
| Optional AI summaries | Ollama or an OpenAI-compatible API | Creates narrative report summaries; AI can be disabled. The default is local Ollama. |
| Tests | Python `unittest` | Existing tests focus on the AI reporting workflow and provider behavior. |