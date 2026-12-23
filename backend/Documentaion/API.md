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

Gmail OAuth, Gmail API, and email-analysis errors are surfaced as request
failures; messages are only marked as seen after successful analysis.

## Authentication and configuration

The scan endpoint requires Gmail API OAuth client credentials. By default, the
backend reads `credentials.json` from the repository root. Set
`GOOGLE_OAUTH_CREDENTIALS` to use another file. OAuth uses the local browser
flow, so the first scan is intended for local development rather than a
headless deployment.

The SQLite database defaults to `emails_logged.db` in the repository root.
Set `EMAILS_LOGGED_DB` to change its location.
