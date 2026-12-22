# Program Diagnostics

## Requirement Assessment

| Requirement area | Status | Implementation diagnosis |
|---|---|---|
| **Gmail email ingestion** | **Partial** | [parse.py](/home/dhariya/Projects/Hackathon%2026/backend/src/parse.py:32) fetches recent inbox messages through the Gmail API. [poll_new_email_contents](/home/dhariya/Projects/Hackathon%2026/backend/src/parse.py:81) checks every 10 seconds and stores processed message IDs in SQLite. |
| **Raw email and MIME extraction** | **Implemented** | [fetch_email_content](/home/dhariya/Projects/Hackathon%2026/backend/src/parse.py:47) extracts raw, plain-text, HTML, and MIME body content while excluding attachments and nested RFC 822 messages. |
| **Fraud/phishing NLP detection** | **Very limited** | [check_point.py](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py:16) only searches three fixed regex categories: urgency, money, and secrets. It has no NLP or ML classification. |
| **Spoofed sender and deceptive domains** | **Partial** | Sender address and registered domain are extracted, but no real spoof comparison or display-name analysis is performed. |
| **Suspicious links** | **Partial** | Visible HTML links are collected and password fields and hidden elements are detected. Redirects, URL obfuscation, reputation, and malicious-link classification are missing. |
| **Attachments and malware indicators** | **Missing** | Attachments are deliberately excluded during extraction and are not analyzed. |
| **Email header analysis** | **Partial** | [Received headers](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py:33) and authentication-result headers are collected. Routing anomalies and suspicious relay detection are not implemented. |
| **SPF validation** | **Missing** | [`authenticate_message(..., spf=False, ...)`](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py:37) explicitly disables SPF validation. |
| **DKIM validation** | **Partial** | DKIM verification is enabled, but results are not translated into risk indicators or a fraud score. |
| **DMARC validation** | **Partial** | DMARC verification is enabled, but alignment and enforcement results are not processed into actionable findings. |
| **Header relay-path reconstruction** | **Missing** | Raw `Received` headers are stored, but no ordered relay chain or earliest reliable sending node is calculated. |
| **Originating IP extraction** | **Partial** | [check_point.py](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py) now checks `Received` headers for a globally routable IP and adds it to each analysis result as `origin_ip`. Header-derived IPs are only candidate origins and may not be trustworthy. |
| **IP geolocation** | **Partial** | The checker looks up that IP in GeoLite City and ASN databases and returns country, city, coordinates, and network organization. The MMDB files are not included, so results remain unavailable until they are added. |
| **VPN/TOR/cloud/botnet reputation** | **Missing** | No IP reputation or hosting-infrastructure classification is implemented. |
| **WHOIS and DNS/MX intelligence** | **Snippet only** | The original WHOIS lines are restored, including a lookup for `example.com`. They are not connected to the sender domain or email result. DNS/MX lookup is not implemented. |
| **BEC/payment fraud detection** | **Missing** | Fixed keywords do not identify invoices, payment diversion, executive impersonation, or other BEC patterns. |
| **ML classification** | **Missing** | Legitimate, suspicious, impersonated, phishing, and fraud classifications are not generated. |
| **Confidence/fraud score** | **Basic implementation** | [check_point.py](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py) now creates findings and calls [scores.py](/home/dhariya/Projects/Hackathon%2026/backend/src/scores.py) to calculate a capped 0-100 score. It is rule-based, not a calibrated ML confidence score. |
| **Identity/campaign correlation** | **Missing** | No threat intelligence, incident history, domain clustering, graph model, campaign grouping, or attribution assessment exists. |
| **Privacy and retention controls** | **Missing** | No masking, configurable retention, consent control, evidence preservation, or chain-of-custody implementation exists. |
| **Command-line entry point** | **Present** | [main.py](/home/dhariya/Projects/Hackathon%2026/backend/src/main.py) starts the email-check loop and prints analysis results, including the candidate IP and available location fields. There is no API or dashboard. |
| **Alerts** | **Missing** | Emails are detected and yielded only as raw result dictionaries; no alert mechanism exists. |

## Overall Diagnosis

**Does it satisfy the problem statement? Not yet.** It is a small email-fetching and basic indicator-extraction prototype. It is not a complete threat-detection or forensic platform.

### Strongest Implemented Portions

- Gmail OAuth and inbox polling.
- Raw email, text, and HTML extraction.
- Basic sender/domain extraction.
- Collection of `Received` and authentication headers.
- Basic DKIM/DMARC verification support.
- Detection of urgency, money, and password-related keywords.
- HTML link, password-field, and hidden-content extraction.

## Simple Code Explanation

### Imports

| Code | Simple explanation |
|---|---|
| `authheaders.authenticate_message` | A helper that checks an email's DKIM, DMARC, and optional SPF authentication. |
| `BytesParser` and `policy` | Read the raw email and turn it into a Python email object. |
| `parseaddr` | Separates a sender such as `"Security <security@example.com>"` into `"security@example.com"`. |
| `tldextract` | Finds the registered domain, such as `example.com`, from a sender address. |
| `ipaddress` and `re` | Find candidate IP addresses in `Received` headers and validate them. |
| `BeautifulSoup` | Reads HTML and finds links, password fields, hidden elements, and visible text. |
| `geoip2.database` | Looks up city and ASN details in local MaxMind database files. |
| `Path` and `logging` | Locate the optional database files and report when they are missing. |
| `.scores.calculate_score` | Calculates the final score from the findings created for this email. |
| `difflib` | Imported but currently unused. |

### `domain(addr)`

This function extracts the text after `@` and asks `tldextract` for the registered domain.

Example:

```text
security@news.example.co.uk
```

becomes:

```text
example.co.uk
```

It does not compare this domain with a known trusted domain or confirm that the sender is genuine.

### `RULES`

This dictionary contains three small lists of suspicious words:

| Rule | It looks for |
|---|---|
| `urgency` | `urgent`, `immediately`, `within 24 hours`, or `suspended` |
| `money` | `₹`, `rs`, `inr`, `payment`, `invoice`, or `bank account` |
| `secrets` | `otp`, `password`, `pin`, or `cvv` |

This is basic keyword matching, not an AI or machine-learning classification.

### `check_email(email_data)`

This is the main function. It performs these steps:

1. Reads the email ID, raw email, plain text, and HTML.
2. Parses the raw email into a structured email object.
3. Collects all `Received` headers. These show mail servers used by the email, but the code does not yet reconstruct or analyze them.
4. Reads the `From` address and extracts its domain.
5. Collects Gmail `Authentication-Results` headers.
6. Runs DKIM and DMARC verification. SPF is currently disabled.
7. Reads the HTML with `BeautifulSoup`.
8. Collects every visible HTML link as a link text and URL pair.
9. Checks for an HTML password input.
10. Checks for elements hidden with `display:none`.
11. Combines the plain text and visible HTML text.
12. Searches that combined text for urgent, money, and secret words.
13. Returns all the collected information as one dictionary.

The returned dictionary contains:

| Field | Meaning |
|---|---|
| `id` | Gmail message ID |
| `raw` | Complete raw email |
| `text` | Plain-text email body |
| `html` | HTML email body |
| `from` | Clean sender email address |
| `domain` | Registered sender domain |
| `received` | Mail-server `Received` headers |
| `origin_ip` | First globally routable IP found while checking the `Received` headers from oldest to newest |
| `geolocation` | Country, city, latitude, and longitude from the local GeoLite City database; `None` when unavailable |
| `network_organization` | Network owner from the local GeoLite ASN database; `None` when unavailable |
| `gmail_authentication_results` | Gmail authentication header values |
| `authentication_result` | DKIM/DMARC verification result |
| `links` | Link text and destination pairs |
| `has_password` | Whether a password box exists |
| `hidden` | HTML elements hidden with `display:none` |
| `hits` | Suspicious keyword matches |
| `findings` | Structured suspicious conditions with descriptions and point values |
| `score` | Combined finding score, capped at 100 |

This function extracts indicators and creates a rule-based fraud score. It does not yet label the email with an ML-generated legitimate, suspicious, or phishing class.

### `run_checks()`

This function repeatedly:

1. Imports `poll_new_email_contents` from [parse.py](/home/dhariya/Projects/Hackathon%2026/backend/src/parse.py).
2. Receives one newly fetched email at a time.
3. Sends the email to `check_email()`.
4. Yields the returned analysis result.

It is a generator, so it can produce results continuously rather than returning a single list.

### IP and Location Helpers

- `extract_origin_ip()` checks `Received` headers from the oldest to newest and returns the first globally routable IP it finds. It skips malformed, private, and loopback addresses. A header IP is only a candidate: mail headers can include untrusted or forged entries.
- `lookup_geolocation()` looks up that candidate IP in `backend/data/GeoLite2-City.mmdb` and `backend/data/GeoLite2-ASN.mmdb`.
- The location and network-owner values are returned by `check_email()` and printed by `main.py`.
- If the database files are absent, it logs a warning and returns no location/ASN result; email checking can continue.
- Location itself does not change the fraud score. The current score still uses the text and HTML findings.

### WHOIS Status

The original WHOIS example remains separate: it looks up `example.com` only when `check_point.py` is run directly. It does not contribute to the email result or score.

## Test Results

The following checks were run against [check_point.py](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py):

| Check | Result |
|---|---|
| Python 3.15 syntax compilation | **Passed** for `main.py`, `check_point.py`, `parse.py`, and `scores.py`. |
| Entry-point import | **Passed**; importing `main.py` no longer opens GeoLite files or starts Gmail OAuth. |
| MIME extraction | **Passed** using a synthetic multipart email; plain text and HTML were extracted and the attachment was excluded. |
| Email analysis and score | **Passed** with a synthetic email; four findings produced a score of 80. |
| IP extraction | **Passed** for a globally routable address in a synthetic `Received` header; private loopback addresses were ignored. |
| GeoLite field mapping | **Passed with stubbed local databases**; country, city, coordinates, and ASN owner were added to the analysis result. |
| Missing GeoLite files | **Handled**; location fields are `None` and a warning is logged. The actual database lookup cannot be validated until MMDB files are supplied. |
| Main output formatting | **Passed with a mocked analysis stream**; JSON includes the candidate IP and location fields. |
| Score calculation | **Passed** for empty findings, normal totals, score cap, and invalid point values. |
| Live Gmail OAuth and polling | **Not run** to avoid connecting to a real mailbox. |
| Real GeoLite lookup | **Not tested**; the actual MMDB databases are not present in the repository. |
| Synthetic WHOIS lookup | **Not connected**; only `example.com` is queried and its values are not returned by `check_email`. |

The synthetic email successfully produced:

- Sender: `security@example.com`
- Domain: `example.com`
- Hits: `immediately`, `invoice`, and `OTP`
- Link: `https://example.com/verify`
- Password field: detected
- Findings: urgency, money, secrets, and password field
- Synthetic message score: 80

## Findings and Score Structure

The result from `check_email()` now includes:

| Field | Meaning |
|---|---|
| `findings` | A list of suspicious conditions found in the email |
| `score` | The combined finding points, capped at 100 |

Each finding contains:

| Field | Meaning |
|---|---|
| `code` | Short identifier such as `urgency`, `money`, or `password_field` |
| `description` | Simple explanation of the finding |
| `points` | Number of score points contributed by the finding |

[scores.py](/home/dhariya/Projects/Hackathon%2026/backend/src/scores.py) no longer imports `check_point.py`. This removes the circular and missing-global `findings` problem. Each call now receives an explicit findings list and returns the sum.

### Highest-Priority Implementation Gaps

1. Build a real `email -> indicators -> score -> classification` pipeline.
2. Enable SPF and reliably parse SPF/DKIM/DMARC outcomes.
3. Validate candidate IP extraction against real-world `Received` header formats and trusted mail-provider boundaries.
4. Add GeoLite2 City and ASN MMDB database files to `backend/data/` to enable real location lookups.
5. Replace `example.com` with the actual sender domain and connect WHOIS values to the email result.
6. Replace the regex-only engine with NLP/ML classification and BEC patterns.
7. Create an API/service entry point and a dashboard; the current entry point is command-line only.
8. Add attachment and malicious-link analysis.
9. Add campaign clustering and graph-based infrastructure correlation.
10. Add privacy, retention, evidence, and chain-of-custody controls.

## Immediate Technical Defects

- [requirements.txt](/home/dhariya/Projects/Hackathon%2026/backend/requirements.txt) now declares Beautiful Soup as `beautifulsoup4`.
- [requirements.txt](/home/dhariya/Projects/Hackathon%2026/backend/requirements.txt) declares `geoip2` and `whoisit`.
- GeoLite MMDB database files are not stored in the repository. The application still starts, but city and ASN data are unavailable until the files are added to `backend/data/`.
- `lazy import` and `lazy from` syntax may make the program incompatible with environments below the Python version that supports it.
- OAuth credentials are loaded from a local file and the browser OAuth flow starts during import, making [parse.py](/home/dhariya/Projects/Hackathon%2026/backend/src/parse.py) unsuitable for headless deployment.
- Database and credential paths are relative to the process working directory.
- SPF is disabled explicitly.
- `BeautifulSoup` elements stored in `hidden` may be inconvenient or unsafe to serialize.
- Live Gmail mode still requires `credentials.json` and interactive browser OAuth.
