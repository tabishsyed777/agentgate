"""HTML routes (Jinja2). Every page handles loading, empty, error and denial."""

from __future__ import annotations

import hmac
import json
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from agentgate.api import Auth, get_auth
from agentgate.auth import User
from agentgate.errors import AgentGateError, ExecutorError, Unauthorized
from agentgate.models import Action, Effect, PolicyIn, RequestOut, RequestStatus, Role
from agentgate.service import Service

WEB_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = WEB_DIR / "templates"
STATIC_DIR = WEB_DIR / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

FLASHES: dict[str, tuple[str, str]] = {
    "approved": ("Request approved.", "ok"),
    "denied": ("Request denied.", "ok"),
    "cancelled": ("Request cancelled.", "ok"),
    "executed": ("Tool call executed.", "ok"),
    "execute_failed": ("Execution failed; the request is marked EXECUTION_FAILED.", "error"),
    "policy_created": ("Policy created.", "ok"),
}


# ------------------------------------------------------------------ shared helpers


def _optional_auth(request: Request) -> Auth | None:
    try:
        return get_auth(request, request.app.state.service, request.app.state.config)
    except Unauthorized:
        return None


def _login_redirect(request: Request) -> RedirectResponse:
    target = request.url.path
    if request.url.query:
        target += f"?{request.url.query}"
    return RedirectResponse(f"/login?next={quote(target)}", status_code=303)


def _safe_next(raw: str) -> str:
    if raw.startswith("/") and not raw.startswith("//"):
        return raw
    return "/requests"


def _context(request: Request, auth: Auth | None, **extra: object) -> dict[str, object]:
    flash_key = request.query_params.get("flash", "")
    flash = FLASHES.get(flash_key)
    context: dict[str, object] = {
        "request": request,
        "user": auth.user if auth is not None else None,
        "csrf_token": auth.session.csrf_token if auth is not None and auth.session else "",
        "flash": flash,
        "app_name": request.app.state.config.app_name,
        "version": request.app.state.config.version,
    }
    context.update(extra)
    return context


def _render(
    request: Request,
    auth: Auth | None,
    template: str,
    *,
    status_code: int = 200,
    **extra: object,
) -> Response:
    return templates.TemplateResponse(
        request=request,
        name=template,
        context=_context(request, auth, **extra),
        status_code=status_code,
    )


def _forbidden(request: Request, auth: Auth, message: str) -> Response:
    return render_error(request, status_code=403, message=message)


def _form_csrf_ok(auth: Auth, token: str) -> bool:
    if auth.session is None:
        return False
    return hmac.compare_digest(auth.session.csrf_token, token)


def _actions_for(user: User, request: RequestOut) -> list[str]:
    actions: list[str] = []
    if request.status is RequestStatus.PENDING:
        if user.role in (Role.APPROVER, Role.ADMIN):
            actions.extend(["approve", "deny"])
        if request.requester_id == user.id or user.role is Role.ADMIN:
            actions.append("cancel")
    elif request.status is RequestStatus.APPROVED and user.role in (Role.APPROVER, Role.ADMIN):
        actions.append("execute")
    return actions


def _detail(
    request: Request,
    auth: Auth,
    request_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    service: Service = request.app.state.service
    try:
        item = service.get(auth.user, request_id)
        audit = service.request_audit(auth.user, request_id)
    except AgentGateError as exc:
        return render_error(request, status_code=exc.status_code, message=str(exc))
    return _render(
        request,
        auth,
        "request_detail.html",
        status_code=status_code,
        item=item,
        audit=audit,
        actions=_actions_for(auth.user, item),
        error=error,
    )


def _shorttime(raw: str | None) -> str:
    if not raw:
        return "-"
    try:
        return raw[:16].replace("T", " ") + " UTC"
    except (TypeError, IndexError):  # pragma: no cover - defensive
        return str(raw)


def _prettyjson(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)


def _status_class(status: str) -> str:
    return {
        "PENDING": "warn",
        "APPROVED": "info",
        "DENIED": "bad",
        "CANCELLED": "muted",
        "EXPIRED": "muted",
        "EXECUTED": "ok",
        "EXECUTION_FAILED": "bad",
    }.get(status, "muted")


templates.env.filters["shorttime"] = _shorttime
templates.env.filters["prettyjson"] = _prettyjson
templates.env.filters["status_class"] = _status_class


# ------------------------------------------------------------------ error page


def render_error(request: Request, *, status_code: int, message: str) -> Response:
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            status_code=status_code,
            content={"error": {"code": "error", "message": message, "field": None}},
        )
    auth = _optional_auth(request)
    return _render(
        request,
        auth,
        "error.html",
        status_code=status_code,
        status=status_code,
        message=message,
    )


# ------------------------------------------------------------------ registration


def register_web(app: FastAPI) -> None:
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/login", response_class=HTMLResponse, include_in_schema=False)
    def login_page(request: Request, next: str = "/requests") -> Response:
        if _optional_auth(request) is not None:
            return RedirectResponse("/requests", status_code=303)
        return _render(request, None, "login.html", error=None, next=_safe_next(next))

    @app.post("/login", include_in_schema=False)
    def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
        next: str = Form("/requests"),
    ) -> Response:
        service: Service = request.app.state.service
        config = request.app.state.config
        try:
            _user, _csrf, cookie = service.login(username=username, password=password)
        except Unauthorized:
            return _render(
                request,
                None,
                "login.html",
                status_code=401,
                error="Invalid username or password.",
                next=_safe_next(next),
            )
        response = RedirectResponse(_safe_next(next), status_code=303)
        response.set_cookie(
            config.security.cookie_name,
            cookie,
            httponly=True,
            samesite="lax",
            secure=config.security.cookie_secure,
            max_age=config.security.session_ttl_seconds,
            path="/",
        )
        return response

    @app.post("/logout", include_in_schema=False)
    def logout(request: Request, csrf_token: str = Form("")) -> Response:
        auth = _optional_auth(request)
        if auth is None:
            return RedirectResponse("/login", status_code=303)
        if not _form_csrf_ok(auth, csrf_token):
            return _forbidden(request, auth, "CSRF token missing or invalid.")
        if auth.session is not None:
            request.app.state.service.logout(auth.session)
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(request.app.state.config.security.cookie_name, path="/")
        return response

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse("/requests", status_code=303)

    @app.get("/requests", response_class=HTMLResponse, include_in_schema=False)
    def requests_page(request: Request, status: str = "", page: str = "1") -> Response:
        auth = _optional_auth(request)
        if auth is None:
            return _login_redirect(request)
        service: Service = request.app.state.service
        error: str | None = None
        status_enum: RequestStatus | None = None
        if status:
            try:
                status_enum = RequestStatus(status)
            except ValueError:
                error = f"Unknown status filter: {status}"
        try:
            page_number = max(1, int(page))
        except ValueError:
            page_number = 1
            error = "Invalid page number; showing page 1."
        limit = 20
        try:
            result = service.list_requests(
                auth.user, status=status_enum, limit=limit, offset=(page_number - 1) * limit
            )
        except AgentGateError as exc:
            return render_error(request, status_code=exc.status_code, message=str(exc))
        return _render(
            request,
            auth,
            "requests.html",
            status_code=400 if error else 200,
            result=result,
            status_filter=status,
            page=page_number,
            limit=limit,
            has_prev=page_number > 1,
            has_next=page_number * limit < result.total,
            error=error,
        )

    @app.get("/requests/{request_id}", response_class=HTMLResponse, include_in_schema=False)
    def request_detail(request: Request, request_id: str) -> Response:
        auth = _optional_auth(request)
        if auth is None:
            return _login_redirect(request)
        return _detail(request, auth, request_id)

    @app.post("/requests/{request_id}/{action}", include_in_schema=False)
    def request_action(
        request: Request,
        request_id: str,
        action: str,
        csrf_token: str = Form(""),
        note: str = Form(""),
    ) -> Response:
        auth = _optional_auth(request)
        if auth is None:
            return _login_redirect(request)
        if not _form_csrf_ok(auth, csrf_token):
            return _forbidden(request, auth, "CSRF token missing or invalid.")
        try:
            action_enum = Action(action)
        except ValueError:
            return render_error(request, status_code=404, message="Unknown action.")
        if action_enum is Action.EXPIRE:
            return render_error(request, status_code=404, message="Unknown action.")
        service: Service = request.app.state.service
        try:
            service.decide(auth.user, request_id, action_enum, note=note if note else None)
        except ExecutorError:
            return RedirectResponse(
                f"/requests/{quote(request_id)}?flash=execute_failed", status_code=303
            )
        except AgentGateError as exc:
            return _detail(request, auth, request_id, error=str(exc), status_code=exc.status_code)
        flash = {
            Action.APPROVE: "approved",
            Action.DENY: "denied",
            Action.CANCEL: "cancelled",
            Action.EXECUTE: "executed",
        }[action_enum]
        return RedirectResponse(f"/requests/{quote(request_id)}?flash={flash}", status_code=303)

    @app.get("/policies", response_class=HTMLResponse, include_in_schema=False)
    def policies_page(request: Request) -> Response:
        auth = _optional_auth(request)
        if auth is None:
            return _login_redirect(request)
        if auth.user.role is not Role.ADMIN:
            return _forbidden(request, auth, "Permission denied: admin role required.")
        policies = request.app.state.service.list_policies(auth.user)
        return _render(request, auth, "policies.html", policies=policies, error=None)

    @app.post("/policies", include_in_schema=False)
    def create_policy_form(
        request: Request,
        csrf_token: str = Form(""),
        name: str = Form(...),
        priority: str = Form(...),
        effect: str = Form(...),
        tool_pattern: str = Form(...),
        description: str = Form(""),
    ) -> Response:
        auth = _optional_auth(request)
        if auth is None:
            return _login_redirect(request)
        if auth.user.role is not Role.ADMIN:
            return _forbidden(request, auth, "Permission denied: admin role required.")
        if not _form_csrf_ok(auth, csrf_token):
            return _forbidden(request, auth, "CSRF token missing or invalid.")
        service: Service = request.app.state.service
        try:
            policy = PolicyIn(
                name=name,
                description=description,
                priority=int(priority),
                effect=Effect(effect),
                tool_pattern=tool_pattern,
            )
            service.create_policy(auth.user, policy)
        except (ValueError, AgentGateError) as exc:
            policies = service.list_policies(auth.user)
            return _render(
                request,
                auth,
                "policies.html",
                status_code=422,
                policies=policies,
                error=str(exc),
                form={
                    "name": name,
                    "priority": priority,
                    "effect": effect,
                    "tool_pattern": tool_pattern,
                    "description": description,
                },
            )
        return RedirectResponse("/policies?flash=policy_created", status_code=303)

    @app.get("/audit", response_class=HTMLResponse, include_in_schema=False)
    def audit_page(request: Request, verify: str = "") -> Response:
        auth = _optional_auth(request)
        if auth is None:
            return _login_redirect(request)
        if auth.user.role is not Role.ADMIN:
            return _forbidden(request, auth, "Permission denied: admin role required.")
        service: Service = request.app.state.service
        page = service.list_audit(auth.user, limit=100)
        verification = service.verify_audit(auth.user) if verify == "1" else None
        return _render(request, auth, "audit.html", page=page, verification=verification)

    @app.get("/metrics", response_class=HTMLResponse, include_in_schema=False)
    def metrics_page(request: Request) -> Response:
        auth = _optional_auth(request)
        if auth is None:
            return _login_redirect(request)
        if auth.user.role is not Role.ADMIN:
            return _forbidden(request, auth, "Permission denied: admin role required.")
        metrics = request.app.state.service.metrics(auth.user)
        return _render(request, auth, "metrics.html", metrics=metrics)
