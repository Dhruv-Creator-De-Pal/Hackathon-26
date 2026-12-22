"""Convert analyzer output into JSON, an AI summary, and a PDF report."""

import base64
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re

from .pdf_report import write_pdf
from .provider import AIConfig, request_summary

SCANNER_LIMITATIONS = [
    "SPF verification is disabled in the current email checker.",
    "Attachments are excluded from extraction and are not scanned for malware.",
    "Links are collected but are not checked for redirects or reputation.",
    "Detection uses fixed keyword rules, not an NLP or machine-learning classifier.",
    "WHOIS, DNS, and MX intelligence are not part of the per-email analysis.",
    "Campaign grouping and graph-based infrastructure correlation are not implemented.",
]
RAW_PROMPT_LIMIT = 18000
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _json_safe(value):
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite numbers cannot be represented in JSON")
        return value
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, bytes):
        return {
            "encoding": "base64",
            "data": base64.b64encode(value).decode("ascii"),
        }
    if isinstance(value, Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _normalise_email(analysis):
    if not isinstance(analysis, Mapping):
        raise TypeError("Each email analysis must be a mapping")

    normalised = {}
    for key, value in analysis.items():
        if key == "raw" and isinstance(value, bytes):
            normalised["raw_email"] = value.decode("utf-8", errors="replace")
            normalised["raw_email_base64"] = base64.b64encode(value).decode("ascii")
        elif key == "raw":
            normalised["raw_email"] = _json_safe(value)
        else:
            normalised[str(key)] = _json_safe(value)
    return normalised


def _email_list(source):
    if isinstance(source, Mapping):
        if "email_analyses" in source:
            records = source["email_analyses"]
        elif "analysis" in source:
            records = source["analysis"]
        else:
            records = [source]
    elif isinstance(source, Sequence) and not isinstance(source, (str, bytes)):
        records = source
    else:
        raise TypeError("Input must be an email result, a list, or a report bundle")

    if isinstance(records, Mapping):
        records = [records]
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise TypeError("'analysis' or 'email_analyses' must contain email results")
    if not records:
        raise ValueError("At least one email analysis is required")
    return [_normalise_email(item) for item in records]


def _coverage(emails):
    completed = []
    not_available = []

    if any(email.get("raw_email") for email in emails):
        completed.append("Raw email content was supplied.")
    if any(email.get("text") or email.get("html") for email in emails):
        completed.append("Plain-text or HTML email content was supplied.")
    if any(email.get("findings") is not None for email in emails):
        completed.append("Rule-based findings were supplied.")
    if any(email.get("score") is not None for email in emails):
        completed.append("A rule-based score was supplied.")
    if any(email.get("authentication_result") for email in emails):
        completed.append("An email-authentication result was supplied.")
    if any(email.get("links") is not None for email in emails):
        completed.append("Extracted links were supplied.")
    if any(email.get("origin_ip") for email in emails):
        completed.append("A candidate public IP was extracted from headers.")
    if any(email.get("geolocation") for email in emails):
        completed.append("GeoIP location data was supplied.")
    else:
        not_available.append(
            "GeoIP location data is absent (database unavailable, address unmatched, "
            "or no candidate IP)."
        )
    if not any(email.get("network_organization") for email in emails):
        not_available.append("ASN/network organization data is absent.")
    if not any(email.get("whois") for email in emails):
        not_available.append("Per-email WHOIS/domain-registration data is absent.")

    return {
        "completed": completed,
        "not_available": not_available,
        "scanner_limitations": SCANNER_LIMITATIONS,
    }


def build_report_data(source, development_status=None):
    """Build the complete, JSON-safe report bundle from checker output."""
    supplied_status = development_status
    if supplied_status is None and isinstance(source, Mapping):
        supplied_status = source.get("development_status")

    emails = _email_list(source)
    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "email_analyses": emails,
        "analysis_coverage": _coverage(emails),
        "development_status": _json_safe(
            supplied_status
            if supplied_status is not None
            else {"note": "No separate project development-status list was supplied."}
        ),
    }


def _model_context(report_data, include_raw):
    context = {
        "schema_version": report_data["schema_version"],
        "email_analyses": [],
        "analysis_coverage": report_data["analysis_coverage"],
        "development_status": report_data["development_status"],
    }
    for email in report_data["email_analyses"]:
        item = dict(email)
        raw_email = item.pop("raw_email", None)
        item.pop("raw_email_base64", None)
        if include_raw and isinstance(raw_email, str):
            item["raw_email"] = raw_email[:RAW_PROMPT_LIMIT]
            if len(raw_email) > RAW_PROMPT_LIMIT:
                item["raw_email_truncated"] = True
            for key in ("text", "html"):
                if isinstance(item.get(key), str) and len(item[key]) > RAW_PROMPT_LIMIT:
                    item[key] = item[key][:RAW_PROMPT_LIMIT]
                    item[f"{key}_truncated"] = True
        else:
            item.pop("text", None)
            item.pop("html", None)
        context["email_analyses"].append(item)
    return context


def _validate_ai_summary(response_text):
    try:
        summary = json.loads(response_text)
    except json.JSONDecodeError as error:
        raise ValueError("AI response was not a JSON object") from error
    if not isinstance(summary, dict):
        raise ValueError("AI response must be a JSON object")

    required = {
        "executive_summary": str,
        "risk_interpretation": str,
        "recommendations": list,
        "limitations": list,
    }
    if set(summary) != set(required):
        raise ValueError("AI response must contain exactly the required summary fields")
    for key, expected_type in required.items():
        if not isinstance(summary.get(key), expected_type):
            raise ValueError(f"AI response field {key!r} has the wrong type")
    for key in ("recommendations", "limitations"):
        if any(not isinstance(item, str) for item in summary[key]):
            raise ValueError(f"AI response field {key!r} must contain only strings")
    return summary


def write_input_json(source, output_path, development_status=None):
    """Save direct checker output as a portable JSON input for the CLI."""
    data = build_report_data(source, development_status)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    return path


def create_report(
    source,
    output_dir=None,
    config=None,
    include_raw=None,
    use_ai=True,
    development_status=None,
):
    """Create a JSON bundle and a black-and-white PDF from checker output."""
    report_data = build_report_data(source, development_status)
    config = config or AIConfig()

    if use_ai:
        send_raw = config.provider == "ollama" if include_raw is None else include_raw
        context = _model_context(report_data, send_raw)
        ai_summary = _validate_ai_summary(request_summary(context, config))
        report_data["ai_review"] = {
            "status": "completed",
            "provider": config.provider,
            "model": config.model,
            **ai_summary,
        }
    else:
        report_data["ai_review"] = {
            "status": "not_requested",
            "provider": None,
            "model": None,
            "executive_summary": "AI review was skipped by request.",
            "risk_interpretation": (
                "Only the supplied rule-based score and findings are included."
            ),
            "recommendations": [],
            "limitations": ["No AI model was called for this report."],
        }

    output_path = Path(output_dir) if output_dir is not None else PROJECT_ROOT
    output_path.mkdir(parents=True, exist_ok=True)
    email_id = str(report_data["email_analyses"][0].get("id", "email-report"))
    safe_id = re.sub(r"[^A-Za-z0-9._-]+", "-", email_id).strip("-")[:48]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    stem = f"email-report-{safe_id or 'analysis'}-{stamp}"
    json_path = output_path / f"{stem}.json"
    pdf_path = output_path / f"{stem}.pdf"

    json_path.write_text(
        json.dumps(report_data, ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    write_pdf(report_data, pdf_path)
    return {"json": json_path, "pdf": pdf_path}
