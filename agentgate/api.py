"""FastAPI JSON API. HTML routes are registered by ``agentgate.web``."""

from __future__ import annotations

import sqlite3
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse

from agentgate import __version__
from agentgate.auth import SessionContext, User
from agentgate.clock import Clock, SystemClock
from agentgate.config import Config
from agentgate.db import connect
from agentgate.errors import AgentGateError, Forbidden, RateLimited, Unauthorized
from agentgate.executor import Executor, build_executor
from agentgate.logging import configure_logging, log_request, request_id_var
from agentgate.models import (
    Action,
    ApproveIn,
    AuditPage,
    AuditVerifyOut,
    DenyIn,
    HealthOut,
    LoginIn,
    LoginOut,
    MetricsOut,
    PolicyIn,
    PolicyList,
    PolicyOut,
    PolicyPatch,
    RequestIn,
    RequestOut,
    RequestPage,
    RequestStatus,
    Role,
    UserList,
    UserOut,
)
from agentgate.service import Service

MAX_BODY_BYTES = 1_000_000
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


@dataclass(frozen=True)
class Auth:
    user: User
    method: Literal["bearer", "cookie"]
    session: SessionContext | None


def get_service(request: Request) -> Service:
    service: Service = request.app.state.service
    return service


def get_config(request: Request) -> Config:
    config: Config = request.app.state.config
    return config


ServiceDep = Annotated[Service, Depends(get_service)]
ConfigDep = Annotated[Config, Depends(get_config)]


def get_auth(request: Request, service: ServiceDep, config: ConfigDep) -> Auth:
    header = request.headers.get("Authorization", "")
    if header.lower().startswith("bearer "):
        token = header[7:].strip()
        user = service.user_from_token(token) if token else None
        if user is None:
            raise Unauthorized("invalid or missing credentials")
        request.state.user_id = user.id
        return Auth(user=user, method="bearer", session=None)
    cookie = request.cookies.get(config.security.cookie_name)
    if cookie:
        session = service.session_from_cookie(cookie)
        if session is not None:
            request.state.user_id = session.user.id
            return Auth(user=session.user, method="cookie", session=session)
    raise Unauthorized("invalid or missing credentials")


AuthDep = Annotated[Auth, Depends(get_auth)]


def require_csrf(request: Request, auth: AuthDep, config: ConfigDep) -> Auth:
    if auth.method == "bearer":
        return auth
    session = auth.session
    if session is None:
        raise Forbidden("CSRF token missing or invalid")
    token = request.headers.get(config.security.csrf_header)
    if token is None or not _constant_time_equals(token, session.csrf_token):
        raise Forbidden("CSRF token missing or invalid")
    return auth


def _constant_time_equals(left: str, right: str) -> bool:
    import hmac

    return hmac.compare_digest(left.encode(), right.encode())


CsrfAuthDep = Annotated[Auth, Depends(require_csrf)]


def require_admin(auth: AuthDep) -> Auth:
    if auth.user.role is not Role.ADMIN:
        raise Forbidden("admin role required")
    return auth


def require_staff(auth: AuthDep) -> Auth:
    if auth.user.role not in (Role.APPROVER, Role.ADMIN):
        raise Forbidden("approver or admin role required")
    return auth


def require_submitter(auth: AuthDep) -> Auth:
    if auth.user.role not in (Role.OPERATOR, Role.ADMIN):
        raise Forbidden("operator or admin role required")
    return auth


AdminDep = Annotated[Auth, Depends(require_admin)]
StaffDep = Annotated[Auth, Depends(require_staff)]
SubmitterDep = Annotated[Auth, Depends(require_submitter)]


def admin_csrf(auth: CsrfAuthDep) -> Auth:
    if auth.user.role is not Role.ADMIN:
        raise Forbidden("admin role required")
    return auth


def staff_csrf(auth: CsrfAuthDep) -> Auth:
    if auth.user.role not in (Role.APPROVER, Role.ADMIN):
        raise Forbidden("approver or admin role required")
    return auth


def submitter_csrf(auth: CsrfAuthDep) -> Auth:
    if auth.user.role not in (Role.OPERATOR, Role.ADMIN):
        raise Forbidden("operator or admin role required")
    return auth


AdminCsrfDep = Annotated[Auth, Depends(admin_csrf)]
StaffCsrfDep = Annotated[Auth, Depends(staff_csrf)]
SubmitterCsrfDep = Annotated[Auth, Depends(submitter_csrf)]


def create_app(
    config: Config | None = None,
    *,
    clock: Clock | None = None,
    executor: Executor | None = None,
    service: Service | None = None,
) -> FastAPI:
    cfg = config or Config.load()
    configure_logging(cfg.log_level)
    if service is None:
        service = Service(
            db_path=cfg.db_path,
            config=cfg,
            clock=clock or SystemClock(),
            executor=executor or build_executor(cfg),
        )

    app = FastAPI(
        title="AgentGate",
        version=__version__,
        description="Policy and approval gateway for AI-agent tool calls.",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
    )
    app.state.config = cfg
    app.state.service = service

    _install_middleware(app)
    _install_error_handlers(app)
    _install_api_routes(app)

    from agentgate.web import register_web

    register_web(app)
    return app


# ---------------------------------------------------------------- middleware


def _install_middleware(app: FastAPI) -> None:
    @app.middleware("http")
    async def request_context(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        token = request_id_var.set(request_id)
        start = time.perf_counter()
        response: Response
        try:
            content_length = request.headers.get("content-length")
            if content_length is not None and int(content_length) > MAX_BODY_BYTES:
                response = JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "payload_too_large",
                            "message": f"request body exceeds {MAX_BODY_BYTES} bytes",
                            "field": None,
                        }
                    },
                )
            else:
                response = await call_next(request)
        except Exception:
            log_request(
                request_id=request_id,
                method=request.method,
                path=request.url.path,
                status=500,
                duration_ms=(time.perf_counter() - start) * 1000,
                user_id=getattr(request.state, "user_id", None),
            )
            raise
        finally:
            request_id_var.reset(token)
        log_request(
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            duration_ms=(time.perf_counter() - start) * 1000,
            user_id=getattr(request.state, "user_id", None),
        )
        response.headers["X-Request-ID"] = request_id
        return response

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if response.headers.get("content-type", "").startswith("text/html"):
            response.headers.setdefault("Content-Security-Policy", CSP)
        return response


# ---------------------------------------------------------------- errors


def _install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AgentGateError)
    async def handle_app_error(request: Request, exc: AgentGateError) -> JSONResponse:
        headers: dict[str, str] = {}
        if isinstance(exc, RateLimited):
            headers["Retry-After"] = str(exc.retry_after)
        return JSONResponse(status_code=exc.status_code, content=exc.to_dict(), headers=headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = exc.errors()
        first = errors[0] if errors else {}
        location = first.get("loc", ())
        field = ".".join(str(part) for part in location[1:]) if len(location) > 1 else None
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "validation_error",
                    "message": str(first.get("msg", "invalid input")),
                    "field": field,
                }
            },
        )

    @app.exception_handler(sqlite3.OperationalError)
    async def handle_db_error(request: Request, exc: sqlite3.OperationalError) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "database_unavailable",
                    "message": "database unavailable",
                    "field": None,
                }
            },
        )


# ---------------------------------------------------------------- routes


def _install_api_routes(app: FastAPI) -> None:
    @app.get("/healthz", response_model=HealthOut, tags=["health"])
    def health(response: Response, config: ConfigDep) -> HealthOut:
        try:
            conn = connect(config.db_path)
            try:
                conn.execute("SELECT 1").fetchone()
            finally:
                conn.close()
        except sqlite3.Error:
            response.status_code = 503
            return HealthOut(status="degraded", version=__version__, db="error")
        return HealthOut(status="ok", version=__version__, db="ok")

    @app.post("/api/session/login", response_model=LoginOut, tags=["session"])
    def login(
        payload: LoginIn, response: Response, service: ServiceDep, config: ConfigDep
    ) -> LoginOut:
        user, csrf, cookie = service.login(username=payload.username, password=payload.password)
        response.set_cookie(
            config.security.cookie_name,
            cookie,
            httponly=True,
            samesite="lax",
            secure=config.security.cookie_secure,
            max_age=config.security.session_ttl_seconds,
            path="/",
        )
        return LoginOut(user=user, csrf_token=csrf)

    @app.delete("/api/session", status_code=204, tags=["session"])
    def logout(auth: CsrfAuthDep, service: ServiceDep, config: ConfigDep) -> Response:
        if auth.session is not None:
            service.logout(auth.session)
        response = Response(status_code=204)
        response.delete_cookie(config.security.cookie_name, path="/")
        return response

    @app.get("/api/me", response_model=UserOut, tags=["session"])
    def me(auth: AuthDep, service: ServiceDep) -> UserOut:
        return service.me(auth.user)

    @app.post("/api/requests", response_model=RequestOut, status_code=201, tags=["requests"])
    def create_request(
        payload: RequestIn,
        response: Response,
        auth: SubmitterCsrfDep,
        service: ServiceDep,
        idempotency_key: Annotated[str, Header(alias="Idempotency-Key")],
    ) -> RequestOut:
        request, created = service.submit(
            auth.user,
            tool=payload.tool,
            args=payload.args,
            idempotency_key=idempotency_key,
            ttl_seconds=payload.ttl_seconds,
        )
        response.status_code = 201 if created else 200
        response.headers["Location"] = f"/api/requests/{request.id}"
        return request

    @app.get("/api/requests", response_model=RequestPage, tags=["requests"])
    def list_requests(
        auth: AuthDep,
        service: ServiceDep,
        status: RequestStatus | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> RequestPage:
        return service.list_requests(auth.user, status=status, limit=limit, offset=offset)

    @app.get("/api/requests/{request_id}", response_model=RequestOut, tags=["requests"])
    def get_request(request_id: str, auth: AuthDep, service: ServiceDep) -> RequestOut:
        return service.get(auth.user, request_id)

    @app.get("/api/requests/{request_id}/audit", response_model=AuditPage, tags=["requests"])
    def get_request_audit(request_id: str, auth: AuthDep, service: ServiceDep) -> AuditPage:
        return service.request_audit(auth.user, request_id)

    @app.post("/api/requests/{request_id}/approve", response_model=RequestOut, tags=["requests"])
    def approve_request(
        request_id: str,
        auth: StaffCsrfDep,
        service: ServiceDep,
        payload: ApproveIn | None = None,
    ) -> RequestOut:
        note = payload.note if payload is not None else None
        return service.decide(auth.user, request_id, Action.APPROVE, note=note)

    @app.post("/api/requests/{request_id}/deny", response_model=RequestOut, tags=["requests"])
    def deny_request(
        request_id: str, payload: DenyIn, auth: StaffCsrfDep, service: ServiceDep
    ) -> RequestOut:
        return service.decide(auth.user, request_id, Action.DENY, note=payload.note)

    @app.post("/api/requests/{request_id}/cancel", response_model=RequestOut, tags=["requests"])
    def cancel_request(request_id: str, auth: CsrfAuthDep, service: ServiceDep) -> RequestOut:
        return service.decide(auth.user, request_id, Action.CANCEL)

    @app.post("/api/requests/{request_id}/execute", response_model=RequestOut, tags=["requests"])
    def execute_request(request_id: str, auth: StaffCsrfDep, service: ServiceDep) -> RequestOut:
        return service.execute(auth.user, request_id)

    @app.get("/api/policies", response_model=PolicyList, tags=["policies"])
    def list_policies(auth: AdminDep, service: ServiceDep) -> PolicyList:
        return PolicyList(items=service.list_policies(auth.user))

    @app.post("/api/policies", response_model=PolicyOut, status_code=201, tags=["policies"])
    def create_policy(payload: PolicyIn, auth: AdminCsrfDep, service: ServiceDep) -> PolicyOut:
        return service.create_policy(auth.user, payload)

    @app.patch("/api/policies/{policy_id}", response_model=PolicyOut, tags=["policies"])
    def update_policy(
        policy_id: str, payload: PolicyPatch, auth: AdminCsrfDep, service: ServiceDep
    ) -> PolicyOut:
        return service.update_policy(auth.user, policy_id, payload)

    @app.get("/api/audit", response_model=AuditPage, tags=["audit"])
    def list_audit(
        auth: AdminDep,
        service: ServiceDep,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> AuditPage:
        return service.list_audit(auth.user, limit=limit, offset=offset)

    @app.get("/api/audit/verify", response_model=AuditVerifyOut, tags=["audit"])
    def verify_audit(auth: AdminDep, service: ServiceDep) -> AuditVerifyOut:
        return service.verify_audit(auth.user)

    @app.get("/api/metrics", response_model=MetricsOut, tags=["metrics"])
    def metrics(auth: AdminDep, service: ServiceDep) -> MetricsOut:
        return service.metrics(auth.user)

    @app.get("/api/users", response_model=UserList, tags=["users"])
    def list_users(auth: AdminDep, service: ServiceDep) -> UserList:
        return UserList(items=service.list_users(auth.user))

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse(url="/requests", status_code=307)

    @app.exception_handler(404)
    async def not_found(request: Request, exc: Exception) -> Response:
        if request.url.path.startswith("/api/"):
            return JSONResponse(
                status_code=404,
                content={"error": {"code": "not_found", "message": "not found", "field": None}},
            )
        from agentgate.web import render_error

        return render_error(request, status_code=404, message="Page not found")


app = create_app()
