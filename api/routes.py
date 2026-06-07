"""
api/routes.py

All HTTP endpoints. Decoupled from core business logic — routes only handle
transport concerns (validation, serialisation, DB writes).
"""

import os
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from config import get_settings
from database import get_db
from models.db_models import Scan, Vulnerability, User
from core.parser import parse_source
from core.remediator import remediate_all

router   = APIRouter(prefix="/api")
settings = get_settings()


# ── Pydantic response schemas ─────────────────────────────────────────────────

class VulnerabilityOut(BaseModel):
    vulnerability_id:    int
    vulnerability_type:  str
    severity:            str
    line_number:         int
    buggy_code_snippet:  str
    ai_remediation_code: str | None
    ai_explanation:      str | None
    status:              str

    class Config:
        from_attributes = True


class ScanOut(BaseModel):
    scan_id:             int
    file_name:           str
    scanned_at:          datetime
    vulnerability_count: int
    status:              str
    vulnerabilities:     list[VulnerabilityOut] = []

    class Config:
        from_attributes = True


class ScanSummary(BaseModel):
    scan_id:             int
    file_name:           str
    scanned_at:          datetime
    vulnerability_count: int
    status:              str

    class Config:
        from_attributes = True


class StatusUpdate(BaseModel):
    status: str  # "Open" | "Resolved" | "False Positive"


# ── Helper: get or create a default user ─────────────────────────────────────
# Until full auth is wired up, every request uses a single seeded user.
# Swap this for a real JWT dependency when the auth endpoints are implemented.

def _get_default_user(db: Session) -> User:
    user = db.query(User).filter(User.email == "dev@securast.local").first()
    if not user:
        from passlib.context import CryptContext
        pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
        user = User(
            email         = "dev@securast.local",
            password_hash = pwd_ctx.hash("changeme"),
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    return user


# ── POST /api/scan ────────────────────────────────────────────────────────────

@router.post("/scan", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def scan_file(
    file: UploadFile = File(...),
    db:   Session    = Depends(get_db),
):
    """
    Accept a source file, parse its AST for vulnerabilities, call the AI
    remediator for each finding, persist everything, and return the full result.
    """
    # ── 1. Validate upload ────────────────────────────────────────
    ext = os.path.splitext(file.filename or "")[1].lower()
    if ext not in settings.allowed_extensions:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"Unsupported file type '{ext}'. Allowed: {settings.allowed_extensions}",
        )

    # Read into memory — never write to disk (mitigates disk-exhaustion attack)
    raw_bytes = await file.read()
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds {settings.max_upload_bytes // (1024*1024)} MB limit.",
        )

    source = raw_bytes.decode("utf-8", errors="replace")

    # ── 2. AST parse ──────────────────────────────────────────────
    try:
        detected = parse_source(source)
    except SyntaxError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"File contains a syntax error and cannot be parsed: {exc}",
        )

    # ── 3. AI remediation (concurrent, per-vuln timeout) ─────────
    results = await remediate_all(detected)

    # ── 4. Persist to DB ──────────────────────────────────────────
    user = _get_default_user(db)

    scan = Scan(
        user_id             = user.user_id,
        file_name           = file.filename,
        vulnerability_count = len(results),
        status              = "Completed",
    )
    db.add(scan)
    db.flush()  # get scan_id without committing

    for r in results:
        vuln = Vulnerability(
            scan_id             = scan.scan_id,
            vulnerability_type  = r.vulnerability_type,
            severity            = r.severity,
            line_number         = r.line_number,
            buggy_code_snippet  = r.buggy_code_snippet,
            ai_remediation_code = r.ai_remediation_code,
            ai_explanation      = r.ai_explanation,
            status              = r.status,
        )
        db.add(vuln)

    db.commit()
    db.refresh(scan)

    return scan


# ── GET /api/scans ────────────────────────────────────────────────────────────

@router.get("/scans", response_model=list[ScanSummary])
def get_scans(
    skip:  int     = 0,
    limit: int     = 20,
    db:    Session = Depends(get_db),
):
    """Return paginated scan history for the current user, newest first."""
    user  = _get_default_user(db)
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == user.user_id)
        .order_by(Scan.scanned_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    return scans


# ── GET /api/scans/:scan_id ───────────────────────────────────────────────────

@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    """Return a single scan with all its vulnerabilities."""
    scan = db.query(Scan).filter(Scan.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    return scan


# ── PATCH /api/vulnerabilities/:vuln_id/status ───────────────────────────────

@router.patch("/vulnerabilities/{vuln_id}/status", response_model=VulnerabilityOut)
def update_vulnerability_status(
    vuln_id: int,
    body:    StatusUpdate,
    db:      Session = Depends(get_db),
):
    """Cycle a vulnerability's status: Open → Resolved → False Positive."""
    allowed = {"Open", "Resolved", "False Positive"}
    if body.status not in allowed:
        raise HTTPException(status_code=400, detail=f"Status must be one of {allowed}.")

    vuln = db.query(Vulnerability).filter(Vulnerability.vulnerability_id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail=f"Vulnerability {vuln_id} not found.")

    vuln.status = body.status
    db.commit()
    db.refresh(vuln)
    return vuln


# ── DELETE /api/scans/:scan_id ────────────────────────────────────────────────

@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    """Delete a scan and all related vulnerabilities (FK cascade)."""
    scan = db.query(Scan).filter(Scan.scan_id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    db.delete(scan)
    db.commit()
