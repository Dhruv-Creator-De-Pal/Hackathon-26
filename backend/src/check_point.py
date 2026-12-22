# This file contains all the checks performed on extracted email info.
lazy from authheaders import authenticate_message
lazy from email import policy
lazy from email.parser import BytesParser
lazy from email.utils import parseaddr
lazy import tldextract,difflib,ipaddress
lazy import re
lazy import logging
lazy from bs4 import BeautifulSoup
lazy from .scores import calculate_score
lazy import geoip2.database
lazy from geoip2.errors import AddressNotFoundError
lazy import whoisit
lazy from datetime import datetime, timezone
lazy from pathlib import Path

logger = logging.getLogger(__name__)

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

FINDING_POINTS = {
    "urgency": 15,
    "money": 20,
    "secrets": 25,
    "password_field": 20,
    "hidden_content": 15,
}

def extract_origin_ip(received_headers):
    """Return the first public IP found in the earliest Received header."""
    for header in reversed(received_headers):
        header_text = str(header)
        candidates = re.findall(r"\[([^\]]+)\]", header_text)
        candidates.extend(
            re.findall(
                r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
                header_text,
            )
        )

        for candidate in candidates:
            candidate = candidate.removeprefix("IPv6:")
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if address.is_global:
                return str(address)
    return None


def lookup_geolocation(address):
    """Look up country, city, coordinates, and network using GeoLite databases."""
    if not address:
        return None, None

    data_dir = Path(__file__).resolve().parent.parent / "data"
    city_path = data_dir / "GeoLite2-City.mmdb"
    asn_path = data_dir / "GeoLite2-ASN.mmdb"
    location = None
    network_organization = None

    if city_path.is_file():
        with geoip2.database.Reader(str(city_path)) as city_db:
            try:
                city = city_db.city(address)
            except AddressNotFoundError:
                city = None
            if city:
                location = {
                    "country": city.country.name,
                    "city": city.city.name,
                    "latitude": city.location.latitude,
                    "longitude": city.location.longitude,
                }
    else:
        logger.warning("GeoLite City database not found: %s", city_path)

    if asn_path.is_file():
        with geoip2.database.Reader(str(asn_path)) as asn_db:
            try:
                network = asn_db.asn(address)
            except AddressNotFoundError:
                network = None
            if network:
                network_organization = network.autonomous_system_organization
    else:
        logger.warning("GeoLite ASN database not found: %s", asn_path)

    return location, network_organization


def check_email(email_data):
    """Check one email and return its details and any warning signs."""
    msg_id = email_data["id"]
    raw = email_data["raw"]
    plain_text = email_data["text"]
    html = email_data["html"]

    msg = BytesParser(policy=policy.default).parsebytes(raw)
    received = msg.get_all("Received", [])
    origin_ip = extract_origin_ip(received)
    geolocation, network_organization = lookup_geolocation(origin_ip)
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

    findings = []
    for name, matched_text in hits.items():
        findings.append({
            "code": name,
            "description": f"Email text contains suspicious {name} language: {matched_text}",
            "points": FINDING_POINTS[name],
        })

    if has_password:
        findings.append({
            "code": "password_field",
            "description": "Email asks for information through an HTML password field",
            "points": FINDING_POINTS["password_field"],
        })

    if hidden:
        findings.append({
            "code": "hidden_content",
            "description": "Email contains HTML content hidden with display:none",
            "points": FINDING_POINTS["hidden_content"],
        })

    score = calculate_score(findings)

    return {
        "id": msg_id,
        "raw": raw,
        "text": plain_text,
        "html": html,
        "from": addr,
        "domain": sender_domain,
        "received": received,
        "origin_ip": origin_ip,
        "geolocation": geolocation,
        "network_organization": network_organization,
        "gmail_authentication_results": gmail_authentication_results,
        "authentication_result": result,
        "links": links,
        "has_password": has_password,
        "hidden": hidden,
        "hits": hits,
        "findings": findings,
        "score": score,
    }


def run_checks():
    """Get new emails and check each one."""
    from .parse import poll_new_email_contents

    for email_data in poll_new_email_contents():
        yield check_email(email_data)


if __name__ == "__main__":
    whoisit.bootstrap(overrides=True)
    d = whoisit.domain("example.com")

    created = d["registration_date"]
    age_days = (datetime.now(timezone.utc) - created).days if created else None
    registrar = d["entities"].get("registrar", [{}])[0].get("name")