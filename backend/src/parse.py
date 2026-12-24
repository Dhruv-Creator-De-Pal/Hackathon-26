
# This file are for parseig the emails into the ready only mode to get the latest email form the mail service 
lazy import base64
lazy import html
lazy import json
lazy import logging
lazy import os
lazy import webbrowser
lazy import wsgiref.simple_server
lazy import wsgiref.util
lazy from datetime import datetime, timezone
lazy from urllib.parse import parse_qs, urlparse
lazy import sqlite3
lazy import threading
lazy import time
lazy from contextlib import closing
lazy from email import policy
lazy from email.parser import BytesParser
lazy from pathlib import Path
lazy from googleapiclient.discovery import build
lazy from googleapiclient.errors import HttpError
lazy from google_auth_oauthlib.flow import (
    InstalledAppFlow,
    WSGITimeoutError,
    _ExclusiveWSGIServer,
)
lazy from google.auth.transport.requests import Request
lazy from google.oauth2.credentials import Credentials
lazy from google.auth.exceptions import RefreshError
lazy from google.auth.exceptions import GoogleAuthError
lazy from oauthlib.oauth2 import OAuth2Error
lazy from requests.exceptions import RequestException


SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
PROJECT_ROOT = Path(__file__).resolve().parents[2]
CREDENTIALS_PATH = Path(
    os.environ.get(
        "GOOGLE_OAUTH_CREDENTIALS",
        str(PROJECT_ROOT / "credentials.json"),
    )
)
DATABASE_PATH = Path(
    os.environ.get(
        "EMAILS_LOGGED_DB",
        str(PROJECT_ROOT / "emails_logged.db"),
    )
)
TOKEN_PATH = Path(
    os.environ.get(
        "GOOGLE_OAUTH_TOKEN",
        str(PROJECT_ROOT / "token.json"),
    )
)
OAUTH_TIMEOUT_SECONDS = 300
TOKEN_EXCHANGE_TIMEOUT_SECONDS = 30
logger = logging.getLogger(__name__)
_service = None
_service_lock = threading.Lock()
_status_lock = threading.Lock()


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


_auth_status = {
    "in_progress": False,
    "stage": "idle",
    "message": "Ready to connect to Gmail.",
    "auth_url": None,
    "error": None,
    "failed_stage": None,
    "email_count": None,
    "updated_at": _utc_now(),
}


def set_status(
    stage,
    message,
    *,
    in_progress=True,
    auth_url=None,
    clear_auth_url=False,
    error=None,
    failed_stage=None,
    email_count=None,
):
    """Update the live OAuth/scan stage safely for UI polling."""
    with _status_lock:
        _auth_status["stage"] = stage
        _auth_status["message"] = message
        _auth_status["in_progress"] = in_progress
        if auth_url is not None:
            _auth_status["auth_url"] = auth_url
        elif clear_auth_url:
            _auth_status["auth_url"] = None
        _auth_status["error"] = error
        _auth_status["failed_stage"] = failed_stage
        if email_count is not None:
            _auth_status["email_count"] = email_count
        elif stage in ("oauth_initiated", "email_fetch"):
            _auth_status["email_count"] = None
        _auth_status["updated_at"] = _utc_now()


def get_status():
    """Return a snapshot of the current Gmail authentication/scan stage."""
    with _status_lock:
        return dict(_auth_status)


def _reset_service():
    """Clear the cached Gmail client so the next request can re-authenticate."""
    global _service
    with _service_lock:
        _service = None


class _QuietCallbackRequestHandler(wsgiref.simple_server.WSGIRequestHandler):
    """WSGI handler that logs callback paths without leaking query secrets."""

    def log_message(self, format, *args):
        raw_path = getattr(self, "path", "") or ""
        safe_path = urlparse(raw_path).path or "/"
        logger.debug("OAuth callback server handled request for path %s.", safe_path)


def _callback_html_page(title, heading, body, auto_close=False):
    close_script = (
        "<script>setTimeout(function(){window.close();}, 1200);</script>"
        if auto_close
        else ""
    )
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title>"
        "<style>"
        "body{margin:0;min-height:100vh;display:grid;place-items:center;"
        "background:#0b1220;color:#e6edfa;font-family:Inter,system-ui,sans-serif;}"
        ".card{max-width:460px;padding:32px;border:1px solid #26364d;"
        "border-radius:14px;background:#111c2e;text-align:center;}"
        "h1{font-size:1.35rem;margin:0 0 10px;color:#22d3ee;}"
        "p{color:#94a3b8;line-height:1.6;margin:0;font-size:.95rem;}"
        "</style></head><body><div class='card'>"
        f"<h1>{html.escape(heading)}</h1><p>{html.escape(body)}</p>"
        f"</div>{close_script}</body></html>"
    ).encode("utf-8")


def _to_https_callback_uri(request_uri):
    if request_uri.startswith("http://"):
        return "https://" + request_uri[len("http://"):]
    return request_uri


def _validate_credentials_file():
    """Verify credentials.json structure without logging any secrets."""
    try:
        raw = json.loads(CREDENTIALS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        logger.error(
            "OAuth setup failed while reading client credentials (%s).",
            type(error).__name__,
        )
        set_status(
            "error",
            "Google OAuth client credentials file could not be read.",
            in_progress=False,
            clear_auth_url=True,
            error="oauth_setup: Google OAuth client credentials could not be loaded.",
            failed_stage="oauth_setup",
        )
        raise GmailIntegrationError(
            "oauth_setup",
            "Google OAuth client credentials could not be loaded.",
        ) from error

    if "installed" in raw:
        config = raw["installed"]
        client_type = "installed"
    elif "web" in raw:
        config = raw["web"]
        client_type = "web"
        logger.warning(
            "credentials.json uses a 'web' OAuth client instead of 'installed' (Desktop app). "
            "Loopback ports may cause redirect_uri_mismatch unless registered in Google Cloud Console."
        )
    else:
        logger.error("OAuth setup failed: credentials.json is missing 'installed' or 'web' key.")
        set_status(
            "error",
            "credentials.json is not a valid Google OAuth client file.",
            in_progress=False,
            clear_auth_url=True,
            error="oauth_setup: credentials.json must contain an 'installed' Desktop app client configuration.",
            failed_stage="oauth_setup",
        )
        raise GmailIntegrationError(
            "oauth_setup",
            "credentials.json must contain an 'installed' (Desktop app) OAuth client configuration.",
        )

    missing = [key for key in ("client_id", "client_secret") if not config.get(key)]
    if missing:
        logger.error(
            "OAuth setup failed: credentials.json is missing required field(s): %s.",
            ", ".join(missing),
        )
        set_status(
            "error",
            "credentials.json is missing required OAuth fields.",
            in_progress=False,
            clear_auth_url=True,
            error=f"oauth_setup: credentials.json is missing {', '.join(missing)}.",
            failed_stage="oauth_setup",
        )
        raise GmailIntegrationError(
            "oauth_setup",
            f"credentials.json is missing required field(s): {', '.join(missing)}.",
        )

    redirect_uris = config.get("redirect_uris") or []
    logger.info(
        "OAuth client credentials validated (type=%s, redirect_uri_count=%d).",
        client_type,
        len(redirect_uris),
    )


def _run_local_oauth_flow(
    flow,
    *,
    host="127.0.0.1",
    port=0,
    timeout_seconds=OAUTH_TIMEOUT_SECONDS,
    token_timeout_seconds=TOKEN_EXCHANGE_TIMEOUT_SECONDS,
):
    """Run local loopback OAuth flow while ignoring stray requests (e.g. /favicon.ico)."""
    callback_state = {"uri": None, "query": {}}

    def callback_app(environ, start_response):
        path = environ.get("PATH_INFO", "/")
        request_uri = wsgiref.util.request_uri(environ)
        query = parse_qs(urlparse(request_uri).query)

        # Ignore browser auxiliary requests such as /favicon.ico or preconnects.
        if "code" not in query and "error" not in query:
            logger.debug("Ignoring non-OAuth callback request for path %s.", path)
            start_response("204 No Content", [])
            return [b""]

        callback_state["uri"] = request_uri
        callback_state["query"] = query

        if "error" in query:
            provider_error = query["error"][0]
            body = _callback_html_page(
                "MailForensics — Authorization Cancelled",
                "Google authorization was not completed",
                f"Google returned '{provider_error}'. You can close this tab and return to MailForensics to retry.",
                auto_close=False,
            )
            start_response(
                "400 Bad Request",
                [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]

        body = _callback_html_page(
            "MailForensics — Authorization Received",
            "Authorization received",
            "MailForensics is completing the Gmail connection now. You may close this window and return to the dashboard.",
            auto_close=True,
        )
        start_response(
            "200 OK",
            [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body)))],
        )
        return [body]

    local_server = wsgiref.simple_server.make_server(
        host,
        port,
        callback_app,
        server_class=_ExclusiveWSGIServer,
        handler_class=_QuietCallbackRequestHandler,
    )

    try:
        actual_port = local_server.server_port
        flow.redirect_uri = f"http://{host}:{actual_port}/"
        auth_url, expected_state = flow.authorization_url(
            access_type="offline",
            prompt="consent",
        )
        logger.info("Google authorization URL generated.")
        set_status(
            "auth_url_generated",
            "Google authorization URL generated. Opening Google Sign-In...",
            in_progress=True,
            auth_url=auth_url,
        )

        logger.info(
            "Opening browser for Google authorization (callback listener on http://%s:%d/).",
            host,
            actual_port,
        )
        try:
            browser_opened = webbrowser.open(auth_url, new=1, autoraise=True)
        except webbrowser.Error as error:
            browser_opened = False
            logger.warning(
                "Could not open browser automatically (%s). Use the 'Open Google Sign-In' button in MailForensics.",
                type(error).__name__,
            )

        if not browser_opened:
            logger.warning(
                "Browser did not report opening automatically. Use the 'Open Google Sign-In' button in MailForensics."
            )

        set_status(
            "waiting_for_google_authorization",
            (
                "Waiting for Google authorization. Complete sign-in in the popup window."
                if browser_opened
                else "Waiting for Google authorization. Click 'Open Google Sign-In' if the browser window did not open."
            ),
            in_progress=True,
            auth_url=auth_url,
        )
        logger.info("Waiting for Google authorization callback.")

        deadline = time.monotonic() + timeout_seconds
        while callback_state["uri"] is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WSGITimeoutError(
                    "Timed out waiting for response from authorization server"
                )
            local_server.timeout = min(remaining, 1.0)
            local_server.handle_request()
    finally:
        local_server.server_close()

    # Stage 3: Callback received
    logger.info("Google OAuth callback received.")
    set_status(
        "callback_received",
        "Google callback received. Validating authorization response...",
        in_progress=True,
        clear_auth_url=True,
    )

    query = callback_state["query"]
    if "error" in query:
        provider_error = query["error"][0]
        logger.error("OAuth callback failed: provider returned error (%s).", provider_error)
        raise GmailIntegrationError(
            "oauth_callback",
            f"Google authorization was denied or failed ({provider_error}).",
        )

    if not query.get("code"):
        logger.error("OAuth callback failed: authorization code is missing.")
        raise GmailIntegrationError(
            "oauth_callback",
            "Google's callback did not include an authorization code.",
        )

    returned_state = query.get("state", [None])[0]
    if expected_state and returned_state and returned_state != expected_state:
        logger.error("OAuth callback failed: state parameter mismatch.")
        raise GmailIntegrationError(
            "oauth_callback",
            "Google callback state did not match the active sign-in session. Please retry.",
        )

    # Stage 4: Authorization code received
    logger.info("Authorization code received.")
    set_status(
        "code_received",
        "Authorization code received from Google.",
        in_progress=True,
        clear_auth_url=True,
    )

    # Stage 5: Token exchange started
    authorization_response = _to_https_callback_uri(callback_state["uri"])
    logger.info("OAuth token exchange started (timeout=%ds).", token_timeout_seconds)
    set_status(
        "token_exchange",
        "Exchanging authorization code for Google access token...",
        in_progress=True,
        clear_auth_url=True,
    )
    try:
        flow.fetch_token(
            authorization_response=authorization_response,
            timeout=token_timeout_seconds,
        )
    except (OAuth2Error, RequestException, ValueError) as error:
        logger.error("OAuth token exchange failed (%s).", type(error).__name__)
        raise GmailIntegrationError(
            "token_exchange",
            f"Token exchange with Google failed ({type(error).__name__}). Verify client credentials, redirect configuration, and network access.",
        ) from error

    # Stage 6: Token exchange completed
    logger.info("OAuth token exchange completed.")

    credentials = flow.credentials
    if not credentials or not credentials.token:
        logger.error("OAuth token exchange completed without an access token.")
        raise GmailIntegrationError(
            "token_exchange",
            "Google completed the token exchange but did not return an access token.",
        )

    # Stage 7: Access token received (never log token values!)
    logger.info(
        "Access token received (refresh_token_present=%s).",
        bool(credentials.refresh_token),
    )
    set_status(
        "access_token_received",
        "Authentication successful. Access token received.",
        in_progress=True,
        clear_auth_url=True,
    )
    return credentials


class GmailIntegrationError(Exception):
    """A safe, user-facing Gmail integration failure with its current stage."""

    def __init__(self, stage, message):
        self.stage = stage
        super().__init__(f"{stage}: {message}")


def _save_credentials(credentials):
    try:
        TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
        TOKEN_PATH.write_text(credentials.to_json(), encoding="utf-8")
    except OSError as error:
        logger.error("OAuth token storage failed (%s).", type(error).__name__)
        raise GmailIntegrationError(
            "token_storage",
            "Could not save OAuth credentials locally; check token file permissions.",
        ) from error


def _load_credentials():
    if not TOKEN_PATH.exists():
        logger.info("No saved OAuth token file found; interactive Google Sign-In is required.")
        return None

    try:
        credentials = Credentials.from_authorized_user_file(
            str(TOKEN_PATH), SCOPES
        )
    except (OSError, ValueError):
        logger.warning("Saved Gmail OAuth credentials could not be loaded; re-authentication required.")
        return None

    if credentials.valid:
        logger.info("Saved Gmail OAuth credentials loaded and valid.")
        return credentials
    if credentials.expired and credentials.refresh_token:
        logger.info("Saved Gmail OAuth access token expired; refreshing credentials.")
        set_status(
            "token_exchange",
            "Refreshing saved Google authorization...",
            in_progress=True,
            clear_auth_url=True,
        )
        try:
            credentials.refresh(Request())
        except RequestException as error:
            logger.error(
                "Saved Gmail OAuth credentials could not be refreshed (%s).",
                type(error).__name__,
            )
            raise GmailIntegrationError(
                "token_refresh",
                "Could not refresh saved Google authorization because the token service could not be reached.",
            ) from error
        except RefreshError as error:
            logger.warning(
                "Saved Gmail OAuth credentials could not be refreshed (%s); re-authentication required.",
                type(error).__name__,
            )
            return None
        _save_credentials(credentials)
        logger.info("Saved Gmail OAuth credentials refreshed successfully.")
        return credentials
    logger.info("Saved Gmail OAuth credentials are invalid or missing a refresh token; re-authentication required.")
    return None


def _get_service():
    """Create the Gmail client only when a scan is requested."""
    global _service
    if _service is None:
        with _service_lock:
            if _service is None:
                logger.info("OAuth authentication requested.")
                if not CREDENTIALS_PATH.is_file():
                    logger.error("OAuth setup failed: credentials file is missing at %s.", CREDENTIALS_PATH)
                    set_status(
                        "error",
                        "Google OAuth credentials.json file was not found.",
                        in_progress=False,
                        clear_auth_url=True,
                        error="oauth_setup: Google OAuth client credentials file was not found.",
                        failed_stage="oauth_setup",
                    )
                    raise FileNotFoundError(CREDENTIALS_PATH)

                _validate_credentials_file()

                credentials = _load_credentials()
                if credentials is None:
                    # Stage 1: OAuth authentication initiated
                    logger.info("OAuth authentication initiated.")
                    set_status(
                        "oauth_initiated",
                        "Google authentication started.",
                        in_progress=True,
                        clear_auth_url=True,
                    )
                    try:
                        flow = InstalledAppFlow.from_client_secrets_file(
                            str(CREDENTIALS_PATH), SCOPES
                        )
                    except (OSError, ValueError) as error:
                        logger.error(
                            "OAuth setup failed while loading client credentials (%s).",
                            type(error).__name__,
                        )
                        raise GmailIntegrationError(
                            "oauth_setup",
                            "Google OAuth client credentials could not be loaded.",
                        ) from error

                    try:
                        credentials = _run_local_oauth_flow(
                            flow,
                            host="127.0.0.1",
                            port=0,
                            timeout_seconds=OAUTH_TIMEOUT_SECONDS,
                            token_timeout_seconds=TOKEN_EXCHANGE_TIMEOUT_SECONDS,
                        )
                    except WSGITimeoutError as error:
                        logger.error("Google authorization callback timed out after %ds.", OAUTH_TIMEOUT_SECONDS)
                        raise GmailIntegrationError(
                            "waiting_for_google_authorization",
                            "Timed out waiting for Google authorization. Retry and complete the Google prompt in the browser.",
                        ) from error
                    except GmailIntegrationError:
                        raise
                    except (
                        GoogleAuthError,
                        OAuth2Error,
                        RequestException,
                        OSError,
                        ValueError,
                        webbrowser.Error,
                    ) as error:
                        logger.error(
                            "Google authorization failed before token exchange (%s).",
                            type(error).__name__,
                        )
                        raise GmailIntegrationError(
                            "google_authorization",
                            f"Google authorization did not complete ({type(error).__name__}). Check the browser prompt and OAuth redirect configuration.",
                        ) from error

                    _save_credentials(credentials)
                    logger.info("OAuth credentials saved locally.")

                # Stage 8: Connecting to Gmail API
                logger.info("Connecting to Gmail API.")
                set_status(
                    "gmail_connection",
                    "Connecting to Gmail API...",
                    in_progress=True,
                    clear_auth_url=True,
                )
                try:
                    _service = build("gmail", "v1", credentials=credentials, cache_discovery=False)
                except (GoogleAuthError, ValueError, OSError) as error:
                    logger.error(
                        "Gmail API connection failed (%s).",
                        type(error).__name__,
                    )
                    raise GmailIntegrationError(
                        "gmail_connection",
                        "Could not initialize the Gmail API client.",
                    ) from error
                logger.info("Gmail API connection established.")
    return _service


def _connect_db():
    connection = sqlite3.connect(DATABASE_PATH, timeout=30)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS seen "
        "(id TEXT PRIMARY KEY, sha256 TEXT, score INT)"
    )
    return connection

# To fetch the new mail for the prefered mail service 
# here for demo we have taken Gmail to get the LIVE emails form the inbox


# find new mails 
def fetch_mail_G(max_results=100):
    """Return unseen message IDs from the recent inbox."""
    service = _get_service()
    # Stage 9: Email fetching started
    logger.info("Email fetching started (query='in:inbox newer_than:1d', max_results=%d).", max_results)
    set_status(
        "email_fetch",
        "Fetching emails from Gmail...",
        in_progress=True,
        clear_auth_url=True,
    )
    try:
        res = service.users().messages().list(
            userId="me", q="in:inbox newer_than:1d", maxResults=max_results
        ).execute()
    except GmailIntegrationError:
        raise
    except (HttpError, GoogleAuthError, RequestException, OSError) as error:
        status = getattr(getattr(error, "resp", None), "status", None)
        if status == 401 or isinstance(error, GoogleAuthError):
            _reset_service()
        logger.error(
            "Gmail message listing failed (%s, status=%s).", type(error).__name__, status
        )
        message = (
            f"Gmail API returned HTTP {status}. Check Gmail API enablement and account access."
            if status
            else "Gmail could not return inbox messages. Check Gmail API enablement and account access."
        )
        raise GmailIntegrationError(
            "email_fetch",
            message,
        ) from error
    messages = res.get("messages", [])
    ids = [m["id"] for m in messages]
    with closing(_connect_db()) as db:
        unseen_ids = [
            message_id
            for message_id in ids
            if not db.execute(
                "SELECT 1 FROM seen WHERE id=?", (message_id,)
            ).fetchone()
        ]
    # Stage 10: Emails successfully retrieved
    logger.info(
        "Emails successfully retrieved: %d total matched, %d unseen.",
        len(ids),
        len(unseen_ids),
    )
    return unseen_ids


# fetch the one into the memory
def fetch_raw(msg_id):
    logger.info("Gmail message content retrieval started.")
    try:
        msg = _get_service().users().messages().get(
            userId="me", id=msg_id, format="raw").execute()
    except GmailIntegrationError:
        raise
    except (HttpError, GoogleAuthError, RequestException, OSError) as error:
        status = getattr(getattr(error, "resp", None), "status", None)
        if status == 401 or isinstance(error, GoogleAuthError):
            _reset_service()
        logger.error(
            "Gmail message retrieval failed (%s, status=%s).", type(error).__name__, status
        )
        message = (
            f"Gmail API returned HTTP {status} while retrieving a message. Check account access."
            if status
            else "Gmail could not retrieve a message. Check Gmail API enablement and account access."
        )
        raise GmailIntegrationError(
            "email_fetch",
            message,
        ) from error
    logger.info("Gmail message content retrieved.")
    return base64.urlsafe_b64decode(msg["raw"])

# fetching the Plain text and HTML 
def fetch_email_content(msg_id):
    raw = fetch_raw(msg_id)
    email_message = BytesParser(policy=policy.default).parsebytes(raw)
    body_parts = {"text": [], "html": []}

    def collect_body(part):
        if part.get_content_disposition() == "attachment" or part.get_filename():
            return
        if part.get_content_type() == "message/rfc822":
            return
        if part.is_multipart():
            for child in part.iter_parts():
                collect_body(child)
            return

        content_type = part.get_content_type()
        if content_type == "text/plain":
            body_parts["text"].append(part.get_content())
        elif content_type == "text/html":
            body_parts["html"].append(part.get_content())

    collect_body(email_message)
    return {
        "raw": raw,
        "text": "\n".join(body_parts["text"]),
        "html": "\n".join(body_parts["html"]),
    }

# makes sure to keep checking the latest emails and keep next one ready 
def iter_new_email_contents(max_results=100):
    for msg_id in fetch_mail_G(max_results=max_results):
        yield {"id": msg_id, **fetch_email_content(msg_id)}


def mark_email_seen(msg_id, score=None):
    """Record a successfully analyzed message so it is not scanned again."""
    with closing(_connect_db()) as db:
        db.execute(
            "INSERT OR REPLACE INTO seen (id, score) VALUES (?, ?)",
            (msg_id, score),
        )
        db.commit()


def poll_new_email_contents(poll_seconds=10):
    while True:
        for email in iter_new_email_contents():
            yield email
            mark_email_seen(email["id"])
        time.sleep(poll_seconds)



# HTML 
# Plain text 
# Headers and MIME 
