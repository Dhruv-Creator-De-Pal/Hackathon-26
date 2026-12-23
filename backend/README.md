# Backend

Python Gmail API email-processing code and FastAPI service.

## Requirements

- Python 3.15 or newer. `src/parse.py` uses Python's `lazy import` syntax.
- Install the pinned third-party packages from the project root:

  ```sh
  python3 -m pip install -r backend/requirements.txt
  ```

If the deployment platform uses `backend/` as its service root, use
`pip install -r requirements.txt` as its install command.

## Run the checker

From the project root, start the Gmail checker with:

```sh
python3 -m backend.src.main
```

The checker starts without the GeoLite MMDB files, but geolocation and network
owner fields will be empty until `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb`
are added under `backend/data/`. Live mode uses the interactive local-browser
OAuth flow in `src/parse.py` and requires `credentials.json` in the project
root. Keep real OAuth credentials private. The backend includes a local API
service but is not configured for production hosting.

## Run the API

From the project root, install the backend requirements and start the service:

```sh
python3 -m pip install -r backend/requirements.txt
python3 -m uvicorn backend.src.api:app --reload --host 127.0.0.1 --port 8000
```

The API starts without opening an OAuth browser. The first call to the scan
endpoint starts the local Google OAuth flow and requires the Gmail API client
credentials file in the project root. To use a different credentials file, set
`GOOGLE_OAUTH_CREDENTIALS` to its path. Processed message IDs are stored in
`emails_logged.db` at the project root; override that location with
`EMAILS_LOGGED_DB`.

The interactive API reference is available at
[`http://127.0.0.1:8000/docs`](http://127.0.0.1:8000/docs). The complete endpoint
and response documentation is in
[`Documentaion/API.md`](Documentaion/API.md).

Function parameters, return values, and the scanner/report call paths are
documented in [`Documentaion/FUNCTION_REFERENCE.md`](Documentaion/FUNCTION_REFERENCE.md).
