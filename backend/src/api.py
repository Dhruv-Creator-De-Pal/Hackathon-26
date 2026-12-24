"""HTTP API for scanning new Gmail messages."""

import os
import logging
import threading
import uuid
from email import policy
from email.parser import BytesParser
from io import BytesIO
from tempfile import TemporaryDirectory
from typing import Annotated, Literal
from zipfile import ZIP_DEFLATED, ZipFile

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from google_auth_oauthlib.flow import WSGITimeoutError
from pydantic import BaseModel, Field

from backend.ai.workflow import create_report
from .check_point import check_email
from .history import get_history, save_history
from .parse import (
    GmailIntegrationError,
    get_status,
    iter_new_email_contents,
    mark_email_seen,
    set_status,
)


def _configure_backend_logging():
    """Ensure backend INFO stage logs are visible when running under Uvicorn."""
    package_logger = logging.getLogger("backend.src")
    package_logger.setLevel(logging.INFO)
    if not package_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        package_logger.addHandler(handler)
        package_logger.propagate = True


_configure_backend_logging()
logger = logging.getLogger(__name__)


class HealthResponse(BaseModel):
    status: str


class ScanStatusResponse(BaseModel):
    in_progress: bool
    stage: str
    message: str
    auth_url: str | None = None
    error: str | None = None
    failed_stage: str | None = None
    email_count: int | None = None
    updated_at: str


class FindingResponse(BaseModel):
    code: str
    description: str
    points: int | float


class LinkResponse(BaseModel):
    text: str
    url: str


class EmailScanResponse(BaseModel):
    id: str
    sender: str = Field(alias="from")
    subject: str | None = None
    date: str | None = None
    source: Literal["gmail", "manual"] = "gmail"
    domain: str
    origin_ip: str | None
    geolocation: dict[str, str | float | None] | None
    network_organization: str | None
    gmail_authentication_results: list[str]
    authentication_result: str | None
    links: list[LinkResponse]
    findings: list[FindingResponse]
    score: int | float


class ScanResponse(BaseModel):
    count: int
    emails: list[EmailScanResponse]


class ManualEmailRequest(BaseModel):
    raw_email: str = Field(min_length=1, max_length=1_000_000)


class ReportRequest(BaseModel):
    email: EmailScanResponse


DEFAULT_FRONTEND_ORIGINS = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3001",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
)

configured_origins = os.environ.get("FRONTEND_ORIGINS")
allowed_origins = (
    [origin.strip() for origin in configured_origins.split(",") if origin.strip()]
    if configured_origins is not None
    else list(DEFAULT_FRONTEND_ORIGINS)
)

app = FastAPI(
    title="Email Security Scanner API",
    version="1.0.0",
    description=(
        "Health, Gmail scanning, manual email analysis, history, and local report "
        "generation endpoints."
    ),
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

_scan_lock = threading.Lock()


def _extract_content(raw_email: bytes):
    message = BytesParser(policy=policy.default).parsebytes(raw_email)
    body_parts = {"text": [], "html": []}

    def collect(part):
        if (
            part.get_content_disposition() == "attachment"
            or part.get_filename()
            or part.get_content_type() == "message/rfc822"
        ):
            return
        if part.is_multipart():
            for child in part.iter_parts():
                collect(child)
            return
        content_type = part.get_content_type()
        if content_type == "text/plain":
            body_parts["text"].append(part.get_content())
        elif content_type == "text/html":
            body_parts["html"].append(part.get_content())

    collect(message)
    return {
        "text": "\n".join(body_parts["text"]),
        "html": "\n".join(body_parts["html"]),
    }


def _email_response(analysis, source):
    message = BytesParser(policy=policy.default).parsebytes(analysis["raw"])
    return EmailScanResponse(
        id=analysis["id"],
        **{"from": analysis["from"]},
        subject=str(message["Subject"]) if message["Subject"] is not None else None,
        date=str(message["Date"]) if message["Date"] is not None else None,
        source=source,
        domain=analysis["domain"],
        origin_ip=analysis["origin_ip"],
        geolocation=analysis["geolocation"],
        network_organization=analysis["network_organization"],
        gmail_authentication_results=[
            str(value) for value in analysis["gmail_authentication_results"]
        ],
        authentication_result=(
            str(analysis["authentication_result"])
            if analysis["authentication_result"] is not None
            else None
        ),
        links=[
            LinkResponse(text=text, url=url)
            for text, url in analysis["links"]
        ],
        findings=analysis["findings"],
        score=analysis["score"],
    )


def _remember(response, source):
    save_history(response.model_dump(mode="json", by_alias=True), source)


@app.get("/api/health", response_model=HealthResponse, tags=["status"])
def health_check():
    """Report that the API process is running."""
    return {"status": "ok"}


@app.get("/api/emails/status", response_model=ScanStatusResponse, tags=["status"])
def scan_status():
    """Report the current Gmail OAuth and scanning stage without blocking."""
    return ScanStatusResponse(**get_status())


@app.post(
    "/api/emails/scan",
    response_model=ScanResponse,
    tags=["emails"],
    responses={
        502: {
            "description": "Google authorization, token refresh, Gmail connection, or message retrieval failed.",
        },
        503: {
            "description": "Google OAuth client credentials are unavailable.",
        },
        504: {
            "description": "Google authorization callback timed out.",
        },
    },
)
def scan_new_emails(
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
):
    """Analyze up to `limit` unseen messages received in the last day."""
    results = []
    logger.info("Gmail scan requested (limit=%d).", limit)
    if not _scan_lock.acquire(blocking=False):
        logger.info("Gmail scan request rejected because another scan is already active.")
        raise HTTPException(
            status_code=409,
            detail="A Gmail authentication or scan is already in progress. Please wait for it to finish.",
        )
    try:
        set_status(
            "starting",
            "Starting Gmail connection...",
            in_progress=True,
            clear_auth_url=True,
        )
        for email_data in iter_new_email_contents(max_results=limit):
            logger.info("Email analysis started.")
            analysis = check_email(email_data)
            result = _email_response(analysis, "gmail")
            _remember(result, "gmail")
            mark_email_seen(email_data["id"], analysis["score"])
            results.append(result)
            logger.info("Email analysis completed.")
    except FileNotFoundError as error:
        detail = (
            "Google OAuth client credentials were not found. Configure "
            "GOOGLE_OAUTH_CREDENTIALS or add credentials.json to the "
            "repository root."
        )
        set_status(
            "error",
            "Google OAuth credentials file was not found.",
            in_progress=False,
            clear_auth_url=True,
            error=detail,
            failed_stage="oauth_setup",
        )
        raise HTTPException(
            status_code=503,
            detail=detail,
        ) from error
    except GmailIntegrationError as error:
        logger.error("Gmail scan failed at stage: %s.", error.stage)
        set_status(
            "error",
            f"Failed at stage: {error.stage}.",
            in_progress=False,
            clear_auth_url=True,
            error=str(error),
            failed_stage=error.stage,
        )
        raise HTTPException(
            status_code=502,
            detail=str(error),
        ) from error
    except WSGITimeoutError as error:
        logger.error("Gmail scan failed while waiting for the OAuth callback.")
        detail = (
            "waiting_for_google_authorization: Google authorization did not return "
            "to the local callback. Retry the scan and complete the Google prompt in the browser."
        )
        set_status(
            "error",
            "Timed out waiting for Google authorization.",
            in_progress=False,
            clear_auth_url=True,
            error=detail,
            failed_stage="waiting_for_google_authorization",
        )
        raise HTTPException(
            status_code=504,
            detail=detail,
        ) from error
    except Exception as error:
        logger.error("Gmail scan failed unexpectedly (%s).", type(error).__name__)
        detail = f"unexpected_error: Gmail scan failed unexpectedly ({type(error).__name__}). Check backend logs for details."
        set_status(
            "error",
            "Gmail scan encountered an unexpected error.",
            in_progress=False,
            clear_auth_url=True,
            error=detail,
            failed_stage="unexpected_error",
        )
        raise HTTPException(
            status_code=500,
            detail=detail,
        ) from error
    finally:
        _scan_lock.release()

    final_message = (
        f"Emails loaded successfully ({len(results)} new)."
        if results
        else "Connected to Gmail. No new unseen emails from the last 24 hours."
    )
    set_status(
        "completed",
        final_message,
        in_progress=False,
        clear_auth_url=True,
        email_count=len(results),
    )
    logger.info("Gmail scan completed; %d email(s) analyzed.", len(results))
    return ScanResponse(count=len(results), emails=results)


@app.post(
    "/api/emails/analyze",
    response_model=EmailScanResponse,
    tags=["emails"],
)
def analyze_submitted_email(request: ManualEmailRequest):
    """Analyze pasted RFC 5322 email content without contacting Gmail."""
    raw_email = request.raw_email.encode("utf-8")
    if not raw_email.strip():
        raise HTTPException(status_code=422, detail="raw_email cannot be blank.")

    content = _extract_content(raw_email)
    email_data = {
        "id": f"manual-{uuid.uuid4()}",
        "raw": raw_email,
        **content,
    }
    analysis = check_email(email_data)
    result = _email_response(analysis, "manual")
    _remember(result, "manual")
    return result


@app.get(
    "/api/emails/history",
    response_model=ScanResponse,
    tags=["emails"],
)
def email_history(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
):
    """Return recent Gmail and manually submitted analysis results."""
    records = get_history(limit)
    return ScanResponse(count=len(records), emails=records)


@app.post(
    "/api/reports",
    tags=["reports"],
    responses={
        200: {
            "content": {"application/zip": {}},
            "description": "ZIP archive containing JSON and PDF reports.",
        }
    },
)
def generate_report(request: ReportRequest):
    """Create non-AI JSON and PDF reports for one completed email analysis."""
    report_source = request.email.model_dump(mode="json", by_alias=True)
    with TemporaryDirectory(prefix="mailforensics-report-") as output_dir:
        files = create_report(report_source, output_dir=output_dir, use_ai=False)
        archive_buffer = BytesIO()
        with ZipFile(archive_buffer, "w", compression=ZIP_DEFLATED) as archive:
            for path in files.values():
                archive.write(path, arcname=path.name)

    return Response(
        content=archive_buffer.getvalue(),
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="mailforensics-report.zip"'
        },
    )
