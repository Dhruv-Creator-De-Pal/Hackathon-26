
# This file are for parseig the emails into the ready only mode to get the latest email form the mail service 
lazy import base64
lazy import sqlite3
lazy import time
lazy from email import policy
lazy from email.parser import BytesParser
lazy from googleapiclient.discovery import build
lazy from google_auth_oauthlib.flow import InstalledAppFlow


# in prod we prefer to load the things form the envor safer options but for demo we take direct connection 

'''Dev notes: shif this to the main when we reach main.py devlopment stage'''
db = sqlite3.connect('emails_logged.db')
db.execute('''CREATE TABLE IF NOT EXISTS seen (id TEXT PRIMARY KEY, sha256 TEXT, score INT)''')

# we ll first connect to the email service so to get latest emails 

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
flow = InstalledAppFlow.from_client_secrets_file(
    'credentials.json',SCOPES)
creds =flow.run_local_server(port=0)

service = build("gmail", "v1", credentials=creds)

# To fetch the new mail for the prefered mail service 
# here for demo we have taken Gmail to get the LIVE emails form the inbox


# find new mails 
def fetch_mail_G():
    res = service.users().messages().list(
        userId="me", q="in:inbox newer_than:1d").execute()
    ids = [m["id"] for m in res.get("messages", [])]
    return [i for i in ids
            if not db.execute("SELECT 1 FROM seen WHERE id=?", (i,)).fetchone()]


# fetch the one into the memory
def fetch_raw(msg_id):
    msg = service.users().messages().get(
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
def iter_new_email_contents():
    for msg_id in fetch_mail_G():
        yield {"id": msg_id, **fetch_email_content(msg_id)}


def poll_new_email_contents(poll_seconds=10):
    while True:
        for email in iter_new_email_contents():
            yield email
            db.execute("INSERT OR IGNORE INTO seen (id) VALUES (?)", (email["id"],))
            db.commit()
        time.sleep(poll_seconds)



# HTML 
# Plain text 
# Headers and MIME 
