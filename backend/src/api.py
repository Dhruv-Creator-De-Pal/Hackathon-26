"""HTTP API for scanning new Gmail messages."""

import os
import threading
from typing import Annotated

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .check_point import check_email
from .parse import iter_new_email_contents, mark_email_seen


class HealthResponse(BaseModel):
    status: str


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


DEFAULT_FRONTEND_ORIGINS = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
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
        "Health and on-demand scanning endpoints for new Gmail inbox messages. "
        "The first scan uses the configured local Google OAuth browser flow."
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


@app.get("/api/health", response_model=HealthResponse, tags=["status"])
def health_check():
    """Report that the API process is running."""
    return {"status": "ok"}


@app.post(
    "/api/emails/scan",
    response_model=ScanResponse,
    tags=["emails"],
    responses={
        503: {
            "description": "Google OAuth client credentials are unavailable.",
        }
    },
)
def scan_new_emails(
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
):
    """Analyze up to `limit` unseen messages received in the last day."""
    results = []
    try:
        with _scan_lock:
            for email_data in iter_new_email_contents(max_results=limit):
                analysis = check_email(email_data)
                result = EmailScanResponse(
                    id=analysis["id"],
                    **{"from": analysis["from"]},
                    domain=analysis["domain"],
                    origin_ip=analysis["origin_ip"],
                    geolocation=analysis["geolocation"],
                    network_organization=analysis["network_organization"],
                    gmail_authentication_results=[
                        str(value)
                        for value in analysis["gmail_authentication_results"]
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
                mark_email_seen(email_data["id"], analysis["score"])
                results.append(result)
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail=(
                "Google OAuth client credentials were not found. Configure "
                "GOOGLE_OAUTH_CREDENTIALS or add credentials.json to the "
                "repository root."
            ),
        ) from error

    return ScanResponse(count=len(results), emails=results)
