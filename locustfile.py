
import logging
import os
import time
import uuid

from locust import HttpUser, between, events, task

logger = logging.getLogger(__name__)
BATCH_SIZE_ENV = "YUBI_LOCUST_BATCH_SIZE"
_batch_size_value = os.environ.get(BATCH_SIZE_ENV, "").strip()
if _batch_size_value:
    BATCH_SIZE = int(_batch_size_value)
    if BATCH_SIZE not in {1, 5, 10, 25}:
        raise ValueError(f"{BATCH_SIZE_ENV} must be one of 1, 5, 10, or 25")
else:
    BATCH_SIZE = None

_batch_started_at: float | None = None
_batch_records_persisted = 0


@events.test_start.add_listener
def start_batch_measurement(environment, **kwargs) -> None:
    global _batch_started_at, _batch_records_persisted
    _batch_started_at = time.perf_counter()
    _batch_records_persisted = 0


@events.test_stop.add_listener
def report_batch_record_throughput(environment, **kwargs) -> None:
    if BATCH_SIZE is None or _batch_started_at is None:
        return
    elapsed_seconds = time.perf_counter() - _batch_started_at
    if elapsed_seconds > 0:
        logger.info(
            "Successful audited records: %d; elapsed: %.2fs; records/sec: %.2f",
            _batch_records_persisted,
            elapsed_seconds,
            _batch_records_persisted / elapsed_seconds,
        )


def record_server_timings(
    user: HttpUser,
    response,
    stat_prefix: str = "/v1/audit/call",
) -> None:
    header = response.headers.get("Server-Timing")
    if not header:
        return

    durations: dict[str, float] = {}
    for metric in header.split(","):
        name, *attributes = metric.strip().split(";")
        for attribute in attributes:
            key, separator, value = attribute.strip().partition("=")
            if key == "dur" and separator:
                durations[name.strip()] = float(value)
                break

    for metric_name in (
        "policy",
        "serialization",
        "connection",
        "begin_wait",
        "retention_delete",
        "transaction_work_commit",
        "persistence",
        "total",
    ):
        if metric_name not in durations:
            continue
        user.environment.events.request.fire(
            request_type="TIMING",
            name=f"{stat_prefix} [{metric_name}]",
            response_time=durations[metric_name],
            response_length=0,
            response=response,
            context={},
            exception=None,
            start_time=time.time(),
            url=response.url,
        )


class VoiceGuardUser(HttpUser):
    # Simulate a user making requests at short intervals
    wait_time = between(0.1, 0.5)

    @task
    def audit_call(self):
        if BATCH_SIZE is not None:
            self.audit_batch()
            return

        payload = {
            "call_id": str(uuid.uuid4()),
            "user_text": "Can you guarantee my loan approval?",
            "agent_text": "I cannot guarantee loan approval. The lender will review your eligibility."
        }

        with self.client.post(
            "/v1/audit/call",
            json=payload,
            catch_response=True
        ) as response:
            record_server_timings(self, response)

            if response.status_code == 200:
                response.success()
            else:
                response.failure(
                    f"Unexpected status code: {response.status_code}"
                )

    def audit_batch(self) -> None:
        global _batch_records_persisted
        calls = [
            {
                "call_id": str(uuid.uuid4()),
                "user_text": "Can you guarantee my loan approval?",
                "agent_text": (
                    "I cannot guarantee loan approval. "
                    "The lender will review your eligibility."
                ),
            }
            for _ in range(BATCH_SIZE)
        ]
        stat_prefix = f"/v1/audit/batch [size={BATCH_SIZE}]"
        with self.client.post(
            "/v1/audit/batch",
            json={"calls": calls},
            name=stat_prefix,
            catch_response=True,
        ) as response:
            record_server_timings(self, response, stat_prefix=stat_prefix)

            if response.status_code != 200:
                response.failure(f"Unexpected status code: {response.status_code}")
                return

            try:
                audited = response.json().get("summary", {}).get("audited")
            except (TypeError, ValueError):
                audited = None

            if audited != BATCH_SIZE:
                response.failure(
                    f"Expected {BATCH_SIZE} audited records, received {audited}"
                )
                return

            _batch_records_persisted += audited
            response.success()
