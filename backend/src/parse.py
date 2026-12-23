
# This file are for parseig the emails into the ready only mode to get the latest email form the mail service 
lazy import base64
lazy import os
lazy import sqlite3
lazy import threading
lazy import time
lazy from contextlib import closing
lazy from email import policy
lazy from email.parser import BytesParser
lazy from pathlib import Path
lazy from googleapiclient.discovery import build
lazy from google_auth_oauthlib.flow import InstalledAppFlow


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
_service = None
_service_lock = threading.Lock()


def _get_service():
    """Create the Gmail client only when a scan is requested."""
    global _service
    if _service is None:
        with _service_lock:
            if _service is None:
                flow = InstalledAppFlow.from_client_secrets_file(
                    str(CREDENTIALS_PATH), SCOPES
                )
                credentials = flow.run_local_server(port=0)
                _service = build("gmail", "v1", credentials=credentials)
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
    res = _get_service().users().messages().list(
        userId="me", q="in:inbox newer_than:1d", maxResults=max_results
    ).execute()
    ids = [m["id"] for m in res.get("messages", [])]
    with closing(_connect_db()) as db:
        return [
            message_id
            for message_id in ids
            if not db.execute(
                "SELECT 1 FROM seen WHERE id=?", (message_id,)
            ).fetchone()
        ]


# fetch the one into the memory
def fetch_raw(msg_id):
    msg = _get_service().users().messages().get(
        userId="me", id=msg_id, format="raw").execute()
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
