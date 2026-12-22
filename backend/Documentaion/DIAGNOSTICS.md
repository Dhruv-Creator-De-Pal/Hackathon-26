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
| **Originating IP extraction** | **Missing** | No IP address extraction or validation from `Received` headers exists. |
| **IP geolocation** | **Snippet only** | The original GeoLite City and ASN lines are restored at the bottom of [check_point.py](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py), but they do not yet read an IP extracted from an email. |
| **VPN/TOR/cloud/botnet reputation** | **Missing** | No IP reputation or hosting-infrastructure classification is implemented. |
| **WHOIS and DNS/MX intelligence** | **Snippet only** | The original WHOIS lines are restored, including a lookup for `example.com`. They are not connected to the sender domain or email result. DNS/MX lookup is not implemented. |
| **BEC/payment fraud detection** | **Missing** | Fixed keywords do not identify invoices, payment diversion, executive impersonation, or other BEC patterns. |
| **ML classification** | **Missing** | Legitimate, suspicious, impersonated, phishing, and fraud classifications are not generated. |
| **Confidence/fraud score** | **Basic implementation** | [check_point.py](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py) now creates findings and calls [scores.py](/home/dhariya/Projects/Hackathon%2026/backend/src/scores.py) to calculate a capped 0-100 score. It is rule-based, not a calibrated ML confidence score. |
| **Identity/campaign correlation** | **Missing** | No threat intelligence, incident history, domain clustering, graph model, campaign grouping, or attribution assessment exists. |
| **Privacy and retention controls** | **Missing** | No masking, configurable retention, consent control, evidence preservation, or chain-of-custody implementation exists. |
| **Command-line entry point** | **Present, currently blocked** | [main.py](/home/dhariya/Projects/Hackathon%2026/backend/src/main.py) starts the email-check loop and prints results, but importing it currently fails because [check_point.py](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py) opens missing GeoLite database files at module load. There is no API or dashboard. |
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
| `difflib` and `ipaddress` | Imported for possible future use. They are not used by the current code. |
| `BeautifulSoup` | Reads HTML and finds links, password fields, hidden elements, and visible text. |
| `re` | Searches text using regular expressions. |
| `.scores.calculate_score` | Calculates the final score from the findings created for this email. |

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

### GeoLocation and WHOIS Status

The original GeoLite and WHOIS lines have been restored exactly from the image:

- GeoLite City and ASN readers use `data/GeoLite2-City.mmdb` and `data/GeoLite2-ASN.mmdb`.
- City, country, coordinates, and ASN organization values are obtained from a variable named `ip`.
- WHOIS bootstraps and looks up `example.com`.
- Registration date, domain age, and registrar are calculated as local variables.
- This code is not connected to `check_email()` or the returned result dictionary.

## Test Results

The following checks were run against [check_point.py](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py):

| Check | Result |
|---|---|
| Python 3.15 syntax compilation | **Passed** for `check_point.py` and `parse.py`. |
| AST syntax parsing | **Passed** for `check_point.py` and `parse.py`. |
| Dependency availability | `authheaders`, `tldextract`, and `BeautifulSoup` are installed. |
| Python syntax compilation | **Passed** for `main.py`, `check_point.py`, `parse.py`, and `scores.py`. |
| `main.py` import/startup | **Failed** with `FileNotFoundError: data/GeoLite2-City.mmdb`. The required MMDB files are not in the repository. |
| MIME extraction | **Passed** using a synthetic multipart email; plain text and HTML were extracted and the attachment was excluded. |
| Email analysis and score | **Passed in isolation** with a synthetic email after bypassing the module-level GeoLite snippet; four findings produced a score of 80. |
| Main output formatting | **Passed with a mocked analysis stream**; the output is valid JSON and includes the expected result fields. |
| Score calculation | **Passed** for empty findings, normal totals, score cap, and invalid point values. |
| Live Gmail OAuth and polling | **Not run** to avoid connecting to a real mailbox. |
| Synthetic received-IP extraction | **Not implemented**; the restored GeoLite snippet has no connection to `Received` headers. |
| Synthetic geolocation lookup | **Not connected**; country, city, coordinates, and ASN are not attached to the email result. |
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
3. Extract and validate originating IPs from the `Received` chain and pass the IP to the restored GeoLite snippet.
4. Add GeoLite2 City and ASN MMDB database files and place them at `backend/data/`.
5. Replace `example.com` with the actual sender domain and connect WHOIS values to the email result.
6. Replace the regex-only engine with NLP/ML classification and BEC patterns.
7. Create an API/service entry point and a dashboard; the current entry point is command-line only.
8. Add attachment and malicious-link analysis.
9. Add campaign clustering and graph-based infrastructure correlation.
10. Add privacy, retention, evidence, and chain-of-custody controls.

## Immediate Technical Defects

- [requirements.txt](/home/dhariya/Projects/Hackathon%2026/backend/requirements.txt) now declares Beautiful Soup as `beautifulsoup4`.
- [requirements.txt](/home/dhariya/Projects/Hackathon%2026/backend/requirements.txt) declares `geoip2` and `whoisit`.
- GeoLite MMDB database files are not stored in the repository. The preserved lines execute during import, so the missing `data/GeoLite2-City.mmdb` currently prevents `main.py` from starting.
- The GeoLite snippet passes the imported `whoisit.ip` function to `city_db.city()` and `asn_db.asn()` instead of an email's IP address; providing the database files alone will not make that lookup valid.
- `lazy import` and `lazy from` syntax may make the program incompatible with environments below the Python version that supports it.
- OAuth credentials are loaded from a local file and the browser OAuth flow starts during import, making [parse.py](/home/dhariya/Projects/Hackathon%2026/backend/src/parse.py) unsuitable for headless deployment.
- Database and credential paths are relative to the process working directory.
- SPF is disabled explicitly.
- `BeautifulSoup` elements stored in `hidden` may be inconvenient or unsafe to serialize.
- Once the import-time GeoLite failure is resolved, live Gmail mode will still require `credentials.json` and interactive browser OAuth.
