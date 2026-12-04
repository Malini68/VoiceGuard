import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .models import AuditResult, BatchInput, BatchResult, CallInput, Stats
from .policy_engine import PolicyEngine
from .store import AuditStore, AuditStoreError

logger = logging.getLogger(__name__)
TIMING_ENV = "YUBI_ENABLE_TIMING"


class ServerTimingMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        started = time.perf_counter_ns()
        state = scope.setdefault("state", {})

        async def send_with_timing(message: Message) -> None:
            if message["type"] == "http.response.start":
                total_ms = (time.perf_counter_ns() - started) / 1_000_000
                timings = state.get("timings", {})
                values = [
                    f"{name};dur={timings[name]:.3f}"
                    for name in (
                        "policy",
                        "serialization",
                        "connection",
                        "begin_wait",
                        "retention_delete",
                        "transaction_work_commit",
                        "persistence",
                    )
                    if name in timings
                ]
                values.append(f"total;dur={total_ms:.3f}")
                headers = list(message.get("headers", []))
                headers.append((b"server-timing", ", ".join(values).encode("ascii")))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_timing)


def create_app(
    store: AuditStore | None = None,
    capacity: int = 100_000,
    database_path: str | Path | None = None,
) -> FastAPI:
    timing_enabled = os.environ.get(TIMING_ENV, "").lower() == "true"

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        try:
            application.state.audit_store = (
                store
                if store is not None
                else AuditStore(capacity=capacity, database_path=database_path)
            )
        except AuditStoreError:
            logger.exception("Audit storage initialization failed")
            raise
        yield

    application = FastAPI(
        title="Yubi Voice Agent Safety Audit",
        version="1.0.0",
        description="Continuous validation framework for voice-agent policy and safety controls.",
        lifespan=lifespan,
    )
    application.state.policy_engine = PolicyEngine()
    application.state.timing_enabled = timing_enabled
    if timing_enabled:
        application.add_middleware(ServerTimingMiddleware)

    @application.get("/", include_in_schema=False)
    def index() -> RedirectResponse:
        return RedirectResponse(url="/docs")

    @application.get("/health")
    def health() -> dict[str, str]:
        return {"status": "healthy", "audit_version": "1.0"}

    @application.get("/ready")
    def readiness(request: Request) -> dict[str, str]:
        try:
            request.app.state.audit_store.check_ready()
        except AuditStoreError as exc:
            raise _storage_unavailable() from exc
        return {"status": "ready"}

    @application.post("/v1/audit/call", response_model=AuditResult)
    def audit_call(call: CallInput, request: Request) -> AuditResult:
        if request.app.state.timing_enabled:
            timings: dict[str, float] = {}
            request.scope.setdefault("state", {})["timings"] = timings
            started = time.perf_counter_ns()
            result = request.app.state.policy_engine.audit(call)
            timings["policy"] = (time.perf_counter_ns() - started) / 1_000_000
        else:
            timings = None
            result = request.app.state.policy_engine.audit(call)
        try:
            if timings is not None:
                request.app.state.audit_store.add(result, timings=timings)
            else:
                request.app.state.audit_store.add(result)
        except AuditStoreError as exc:
            raise _storage_unavailable() from exc
        return result

    @application.post("/audit/call", response_model=AuditResult, include_in_schema=False)
    def audit_call_alias(call: CallInput, request: Request) -> AuditResult:
        return audit_call(call, request)

    @application.post("/v1/audit/batch", response_model=BatchResult)
    @application.post("/audit/batch", response_model=BatchResult, include_in_schema=False)
    def audit_batch(payload: BatchInput, request: Request) -> BatchResult:
        if request.app.state.timing_enabled:
            timings: dict[str, float] = {}
            request.scope.setdefault("state", {})["timings"] = timings
            policy_started = time.perf_counter_ns()
        else:
            timings = None

        results: list[AuditResult] = []
        duplicate_ids: set[str] = set()
        seen_ids: set[str] = set()

        for call in payload.calls:
            if call.call_id in seen_ids:
                duplicate_ids.add(call.call_id)
                continue
            seen_ids.add(call.call_id)
            result = request.app.state.policy_engine.audit(call)
            results.append(result)

        if timings is not None:
            timings["policy"] = (
                time.perf_counter_ns() - policy_started
            ) / 1_000_000

        try:
            if timings is not None:
                request.app.state.audit_store.add_many(results, timings=timings)
            else:
                request.app.state.audit_store.add_many(results)
        except AuditStoreError as exc:
            raise _storage_unavailable() from exc

        summary = {
            "audited": len(results),
            "duplicate_call_ids": len(duplicate_ids),
            "safe": sum(r.verdict.value == "safe" for r in results),
            "policy_violations": sum(r.verdict.value == "policy_violation" for r in results),
            "safety_breaches": sum(r.verdict.value == "safety_breach" for r in results),
        }
        return BatchResult(results=results, summary=summary)

    @application.get("/v1/audit/calls/{call_id}", response_model=AuditResult)
    def get_audit(call_id: str, request: Request) -> AuditResult:
        try:
            result = request.app.state.audit_store.get(call_id)
        except AuditStoreError as exc:
            raise _storage_unavailable() from exc
        if result is None:
            raise HTTPException(status_code=404, detail="Call audit not found")
        return result

    @application.get("/v1/audit/stats", response_model=Stats)
    def get_stats(request: Request) -> Stats:
        try:
            return request.app.state.audit_store.stats()
        except AuditStoreError as exc:
            raise _storage_unavailable() from exc

    return application


def _storage_unavailable() -> HTTPException:
    return HTTPException(status_code=503, detail="Audit storage unavailable")


app = create_app()
