# This file contains all the checks performed on extracted email info.
lazy from authheaders import authenticate_message
lazy from email import policy
lazy from email.parser import BytesParser
lazy from email.utils import parseaddr
lazy import tldextract,difflib,ipaddress

lazy from bs4 import BeautifulSoup
lazy import re


# To check if the sender domain is into the top domain list (of registered domain)
def domain(addr):
    """Get the main website name from an email address."""
    email_domain = addr.rsplit("@", 1)[-1] if "@" in addr else ""
    return tldextract.extract(email_domain).top_domain_under_public_suffix

RULES = {
    "urgency": r"\b(urgent|immediately|within 24 hours|suspended)\b",
    "money":   r"(₹|\b(rs\.?|inr|payment|invoice|bank account)\b)",
    "secrets": r"\b(otp|password|pin|cvv)\b",
}


def check_email(email_data):
    """Check one email and return its details and any warning signs."""
    msg_id = email_data["id"]
    raw = email_data["raw"]
    plain_text = email_data["text"]
    html = email_data["html"]

    msg = BytesParser(policy=policy.default).parsebytes(raw)
    received = msg.get_all("Received", [])
    addr = parseaddr(msg.get("From", ""))[1]
    sender_domain = domain(addr)
    gmail_authentication_results = msg.get_all("Authentication-Results", [])
    result = authenticate_message(
        raw,
        "local",
        spf=False,
        dkim=True,
        dmarc=True,
    )

    soup = BeautifulSoup(html, "html.parser")
    links = [(a.get_text(strip=True), a["href"]) for a in soup.find_all("a", href=True)]
    has_password = bool(soup.find("input", type="password"))
    hidden = soup.select('[style*="display:none"], [style*="display: none"]')
    text = f'{plain_text} {soup.get_text(" ", strip=True)}'
    hits = {
        name: match.group(0)
        for name, pattern in RULES.items()
        if (match := re.search(pattern, text, re.I))
    }

    return {
        "id": msg_id,
        "raw": raw,
        "text": plain_text,
        "html": html,
        "from": addr,
        "domain": sender_domain,
        "received": received,
        "gmail_authentication_results": gmail_authentication_results,
        "authentication_result": result,
        "links": links,
        "has_password": has_password,
        "hidden": hidden,
        "hits": hits,
    }


def run_checks():
    """Get new emails and check each one."""
    from .parse import poll_new_email_contents

    for email_data in poll_new_email_contents():
        yield check_email(email_data)