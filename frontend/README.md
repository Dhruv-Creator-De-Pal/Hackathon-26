# MailForensics Frontend

Open `index.html` through a local HTTP server:

```sh
cd frontend
python -m http.server 3000
```

Then visit `http://localhost:3000/`.

The dashboard connects by default to:

```text
http://127.0.0.1:8000/api
```

It calls `GET /api/health` for connection checks and
`POST /api/emails/scan?limit=20` to load unseen Gmail records. The API URL can
also be changed from the application Settings page.

The workspace also supports `POST /api/emails/analyze` for manual raw-email
analysis, `GET /api/emails/history` for locally saved analysis summaries, and
`POST /api/reports` to download a ZIP containing non-AI JSON and PDF reports.
Geolocation markers appear only when the backend returns valid GeoIP
coordinates.