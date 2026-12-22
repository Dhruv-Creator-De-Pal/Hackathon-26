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

## Deployment status

The dependency list is ready, but the backend is not yet a deployable service:
`src/main.py` is empty, and `src/parse.py` starts an interactive local-browser
OAuth flow when imported. A hosted, headless deployment needs a process entry
point and a deployment-compatible OAuth flow. Keep OAuth credentials in the
platform's secret configuration, not in Git.
