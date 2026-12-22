"""HTML routes (Jinja2). Registered by ``create_app``; no JSON handlers here."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response


def register_web(app: FastAPI) -> None:
    """Register the HTML routes on the application (filled in phase 4)."""


def render_error(request: Request, *, status_code: int, message: str) -> Response:
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            status_code=status_code,
            content={"error": {"code": "error", "message": message, "field": None}},
        )
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": "error", "message": message, "field": None}},
    )
