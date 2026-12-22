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

The current startup is blocked until the GeoLite MMDB files referenced at the
bottom of `src/check_point.py` are available at the expected paths. After that,
live mode uses the interactive local-browser OAuth flow in `src/parse.py` and
requires `credentials.json` in the project root. Keep real OAuth credentials
private. This is a command-line prototype, not yet a hosted service or web
dashboard.
