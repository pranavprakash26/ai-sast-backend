from datetime import datetime
from sqlalchemy import (
    Integer, String, Text, ForeignKey, DateTime, Index, func
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from database import Base


class User(Base):
    __tablename__ = "users"

    # ── Columns ───────────────────────────────────────────────────
    user_id:       Mapped[int]  = mapped_column(Integer, primary_key=True, index=True)
    email:         Mapped[str]  = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str]  = mapped_column(String(255), nullable=False)

    # ── Relationships ─────────────────────────────────────────────
    scans: Mapped[list["Scan"]] = relationship("Scan", back_populates="user", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<User id={self.user_id} email={self.email}>"


class Scan(Base):
    __tablename__ = "scans"

    # ── Columns ───────────────────────────────────────────────────
    scan_id:             Mapped[int]      = mapped_column(Integer, primary_key=True, index=True)
    user_id:             Mapped[int]      = mapped_column(Integer, ForeignKey("users.user_id"), nullable=False, index=True)
    file_name:           Mapped[str]      = mapped_column(String(512), nullable=False)
    scanned_at:          Mapped[datetime] = mapped_column(DateTime, server_default=func.now(), nullable=False)
    vulnerability_count: Mapped[int]      = mapped_column(Integer, default=0, nullable=False)
    status:              Mapped[str]      = mapped_column(String(50), default="Completed", nullable=False)

    # ── Relationships ─────────────────────────────────────────────
    user:            Mapped["User"]              = relationship("User", back_populates="scans")
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan"
    )

    # ── Indices for analytics queries ─────────────────────────────
    __table_args__ = (
        Index("ix_scans_user_scanned", "user_id", "scanned_at"),
    )

    def __repr__(self) -> str:
        return f"<Scan id={self.scan_id} file={self.file_name} vulns={self.vulnerability_count}>"


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    # ── Columns ───────────────────────────────────────────────────
    vulnerability_id:    Mapped[int]  = mapped_column(Integer, primary_key=True, index=True)
    scan_id:             Mapped[int]  = mapped_column(Integer, ForeignKey("scans.scan_id"), nullable=False, index=True)
    vulnerability_type:  Mapped[str]  = mapped_column(String(100), nullable=False)
    severity:            Mapped[str]  = mapped_column(String(20), default="medium", nullable=False)
    line_number:         Mapped[int]  = mapped_column(Integer, nullable=False)
    buggy_code_snippet:  Mapped[str]  = mapped_column(Text, nullable=False)
    ai_remediation_code: Mapped[str]  = mapped_column(Text, nullable=True)
    ai_explanation:      Mapped[str]  = mapped_column(Text, nullable=True)
    status:              Mapped[str]  = mapped_column(String(50), default="Open", nullable=False)

    # ── Relationship ──────────────────────────────────────────────
    scan: Mapped["Scan"] = relationship("Scan", back_populates="vulnerabilities")

    # ── Index on frequently filtered columns ──────────────────────
    __table_args__ = (
        Index("ix_vulns_scan_type", "scan_id", "vulnerability_type"),
        Index("ix_vulns_status", "status"),
    )

    def __repr__(self) -> str:
        return f"<Vulnerability id={self.vulnerability_id} type={self.vulnerability_type} line={self.line_number}>"
