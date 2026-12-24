# Backend API

Base URL for local development: `http://127.0.0.1:8000`
URL for API Documentation: 'http://127.0.0.1:8080/docs'

FastAPI also serves an interactive OpenAPI reference at `/docs` and the raw
OpenAPI schema at `/openapi.json`.

## CORS

The API allows these local development origins by default:

- `http://localhost:3000`
- `http://127.0.0.1:3000`
- `http://localhost:5173`
- `http://127.0.0.1:5173`

Set `FRONTEND_ORIGINS` to a comma-separated list to replace the defaults, for
example:

```sh
FRONTEND_ORIGINS=http://localhost:4200,http://127.0.0.1:4200
```

## `GET /api/health`

Reports whether the API process is running. It does not initiate Gmail
authentication or check Gmail connectivity.

### Success response — `200 OK`

```json
{
  "status": "ok"
}
```

## `POST /api/emails/scan`

Fetches and analyzes unseen Gmail inbox messages from the last 24 hours. An
analyzed message is recorded so subsequent scans skip it. The first scan
initiates the local Google OAuth browser flow; the API process must be able to
open a browser and receive the local OAuth callback.

### Query parameters

| Name | Type | Default | Constraints | Description |
|---|---|---:|---|---|
| `limit` | integer | `20` | `1`–`50` | Maximum number of messages to fetch and analyze. |

### Success response — `200 OK`

```json
{
  "count": 1,
  "emails": [
    {
      "id": "gmail-message-id",
      "from": "sender@example.com",
      "domain": "example.com",
      "origin_ip": "203.0.113.10",
      "geolocation": {
        "country": "Example",
        "city": "Example City",
        "latitude": 0.0,
        "longitude": 0.0
      },
      "network_organization": "Example Network",
      "gmail_authentication_results": ["mx.google.com; dkim=pass"],
      "authentication_result": "dkim=pass",
      "links": [
        {
          "text": "Review account",
          "url": "https://example.com/review"
        }
      ],
      "findings": [
        {
          "code": "urgency",
          "description": "Email text contains suspicious urgency language: immediately",
          "points": 15
        }
      ],
      "score": 15
    }
  ]
}
```

The `emails` array is empty and `count` is `0` when no unseen messages match.
Raw email content and HTML are intentionally excluded from the response.
Geolocation and network organization are `null` when the optional GeoLite
databases are unavailable or no origin IP was found. The `authentication_result`
field contains the scanner's string representation of its DKIM/DMARC result.

### Errors

| Status | Meaning |
|---|---|
| `422 Unprocessable Entity` | `limit` is outside the supported range or is not an integer. |
| `503 Service Unavailable` | The Google OAuth client credentials file is missing. |
| `502 Bad Gateway` | Google authorization, token exchange, Gmail connection, or message retrieval failed; the response identifies the failed stage. |

Gmail OAuth, Gmail API, and email-analysis errors are surfaced as request
failures; messages are only marked as seen after successful analysis.

## Authentication and configuration

The scan endpoint requires Gmail API OAuth client credentials. By default, the
backend reads `credentials.json` from the repository root. Set
`GOOGLE_OAUTH_CREDENTIALS` to use another file. OAuth uses the local browser
flow and an ephemeral loopback callback port, so the first scan is intended
for local development rather than a headless deployment. Authorization waits
up to five minutes for the callback. OAuth lifecycle logs identify each stage
without recording the authorization code or tokens.

After authorization, credentials are saved to the ignored `token.json` file in
the repository root and refreshed on later scans. Set `GOOGLE_OAUTH_TOKEN` to
choose another local token file. Treat this file as a secret and do not commit
it. The frontend defaults to `http://127.0.0.1:8000/api`, matching the API's
documented local port.

The SQLite database defaults to `emails_logged.db` in the repository root.
Set `EMAILS_LOGGED_DB` to change its location.

## `POST /api/emails/analyze`

Analyze a pasted RFC 5322 email message without connecting to Gmail. The
backend extracts plain text and HTML MIME parts, skips attachments, and runs
the same existing rule-based email checker. The request body is limited to
1,000,000 characters.

### Request

```json
{
  "raw_email": "From: sender@example.com\r\nSubject: Example\r\nContent-Type: text/plain\r\n\r\nMessage body"
}
```

### Response

Returns the same email-analysis fields as the Gmail scan response, with
`"source": "manual"` and a generated analysis ID. The original score and
findings are returned unchanged. Raw email content is not returned or stored
in history.

`422 Unprocessable Entity` is returned for blank or oversized input.

## `GET /api/emails/history`

Returns completed Gmail and manual analysis summaries, newest first. It accepts
`limit` from 1 through 500 and defaults to 100. History is stored separately in
`emails_history.db` (override with `EMAILS_HISTORY_DB`) and contains no raw
message body.

History begins when this API version is used; previously scanned IDs in
`emails_logged.db` do not contain enough information to reconstruct results.

## `POST /api/reports`

Accepts one completed email-analysis record in an `email` object and returns a
ZIP download containing its JSON and PDF reports. The endpoint calls the
existing report workflow with AI disabled; it does not call an AI provider.
Install `backend/requirements.txt` to include the PDF renderer dependency.

The report request's `email` object uses the fields from the scan or manual
analysis response.
