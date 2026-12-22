# Backend

Python Gmail API email-processing code.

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
root. Keep real OAuth credentials private. This is a command-line prototype,
not yet a hosted service or web dashboard.
