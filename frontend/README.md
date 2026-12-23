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