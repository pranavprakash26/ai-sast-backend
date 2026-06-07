"""
app.py

FastAPI application entry point.
Run with:  uvicorn app:app --reload --port 8000
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import get_settings
from database import init_db
from api.routes import router

settings = get_settings()

app = FastAPI(
    title       = "SECURAST — AI SAST API",
    description = "AST-based vulnerability detection with AI-powered remediation.",
    version     = "1.0.0",
    docs_url    = "/docs",   # Swagger UI at http://localhost:8000/docs
    redoc_url   = "/redoc",
)

# ── CORS ──────────────────────────────────────────────────────────────────────
# Allows the Vite frontend (localhost:5173) to talk to this server in dev.
app.add_middleware(
    CORSMiddleware,
    allow_origins     = settings.cors_origins,
    allow_credentials = True,
    allow_methods     = ["*"],
    allow_headers     = ["*"],
)

# ── Routes ────────────────────────────────────────────────────────────────────
app.include_router(router)


# ── Startup ───────────────────────────────────────────────────────────────────
@app.on_event("startup")
def on_startup():
    """Create all DB tables on first run."""
    init_db()


# ── Health check ──────────────────────────────────────────────────────────────
@app.get("/health", tags=["meta"])
def health():
    return {"status": "ok", "version": "1.0.0"}
