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
| **IP geolocation** | **Missing** | No country, region, city, ISP, or provider lookup is implemented. |
| **VPN/TOR/cloud/botnet reputation** | **Missing** | No IP reputation or hosting-infrastructure classification is implemented. |
| **WHOIS and DNS/MX intelligence** | **Missing** | No WHOIS, DNS, MX, registrar, or hosting-fingerprint lookup is implemented. |
| **BEC/payment fraud detection** | **Missing** | Fixed keywords do not identify invoices, payment diversion, executive impersonation, or other BEC patterns. |
| **ML classification** | **Missing** | Legitimate, suspicious, impersonated, phishing, and fraud classifications are not generated. |
| **Confidence/fraud score** | **Missing** | The SQLite schema contains a score column, but no score calculation or confidence model exists. |
| **Identity/campaign correlation** | **Missing** | No threat intelligence, incident history, domain clustering, graph model, campaign grouping, or attribution assessment exists. |
| **Privacy and retention controls** | **Missing** | No masking, configurable retention, consent control, evidence preservation, or chain-of-custody implementation exists. |
| **Web dashboard/backend API** | **Missing** | [main.py](/home/dhariya/Projects/Hackathon%2026/backend/src/main.py) is empty; no API, service entry point, or dashboard exists. |
| **Alerts** | **Missing** | Emails are detected and yielded only as raw result dictionaries; no alert mechanism exists. |

## Overall Diagnosis

**Does it satisfy the problem statement? Not yet.** It is a small email-fetching and basic indicator-extraction prototype, not a complete threat-detection or forensic platform.

### Strongest Implemented Portions

- Gmail OAuth and inbox polling.
- Raw email, text, and HTML extraction.
- Basic sender/domain extraction.
- Collection of `Received` and authentication headers.
- Basic DKIM/DMARC verification support.
- Detection of urgency, money, and password-related keywords.
- HTML link, password-field, and hidden-content extraction.

### Highest-Priority Implementation Gaps

1. Build a real `email -> indicators -> score -> classification` pipeline.
2. Enable SPF and reliably parse SPF/DKIM/DMARC outcomes.
3. Extract and validate originating IPs from the `Received` chain.
4. Add geolocation and IP reputation APIs.
5. Add domain intelligence through WHOIS/DNS/MX lookups.
6. Replace the regex-only engine with NLP/ML classification and BEC patterns.
7. Create an API/service entry point and a dashboard.
8. Add attachment and malicious-link analysis.
9. Add campaign clustering and graph-based infrastructure correlation.
10. Add privacy, retention, evidence, and chain-of-custody controls.

## Immediate Technical Defects

- [requirements.txt](/home/dhariya/Projects/Hackathon%2026/backend/requirements.txt) does not include Beautiful Soup, even though [check_point.py](/home/dhariya/Projects/Hackathon%2026/backend/src/check_point.py:9) requires it.
- `lazy import` and `lazy from` syntax may make the program incompatible with environments below the Python version that supports it.
- OAuth credentials are loaded from a local file and the browser OAuth flow starts during import, making [parse.py](/home/dhariya/Projects/Hackathon%2026/backend/src/parse.py) unsuitable for headless deployment.
- Database and credential paths are relative to the process working directory.
- SPF is disabled explicitly.
- `BeautifulSoup` elements stored in `hidden` may be inconvenient or unsafe to serialize.
- [main.py](/home/dhariya/Projects/Hackathon%2026/backend/src/main.py) is empty, so the project has no deployable application entry point.
