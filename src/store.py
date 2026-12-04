import json
import logging
import os
import sqlite3
from pathlib import Path
from threading import Lock
from time import perf_counter_ns

from pydantic import ValidationError

from .models import AuditResult, Stats

logger = logging.getLogger(__name__)

DEFAULT_DATABASE_PATH = Path("data") / "audit.sqlite3"
DATABASE_PATH_ENV = "YUBI_AUDIT_DB_PATH"
SCHEMA_VERSION = 2
PREVIOUS_SCHEMA_VERSION = 1
SQLITE_BUSY_TIMEOUT_SECONDS = 5.0


class AuditStoreError(RuntimeError):
    """Raised when an audit storage operation cannot be completed."""


class AuditStore:
    def __init__(
        self,
        capacity: int = 100_000,
        database_path: str | Path | None = None,
    ):
        if capacity < 1:
            raise ValueError("capacity must be at least 1")

        self._write_lock = Lock()
        configured_path = database_path or os.environ.get(
            DATABASE_PATH_ENV,
            str(DEFAULT_DATABASE_PATH),
        )
        self._database_path = Path(configured_path)
        if str(configured_path) == ":memory:":
            raise ValueError("database_path must refer to a persistent SQLite file")

        self._capacity = capacity
        try:
            self._database_path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize_database()
        except (OSError, sqlite3.Error) as exc:
            raise AuditStoreError("Audit storage initialization failed") from exc

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            str(self._database_path),
            timeout=SQLITE_BUSY_TIMEOUT_SECONDS,
            isolation_level=None,
        )
        try:
            connection.row_factory = sqlite3.Row
            connection.execute(
                f"PRAGMA busy_timeout = {int(SQLITE_BUSY_TIMEOUT_SECONDS * 1000)}"
            )
        except Exception:
            connection.close()
            raise
        return connection

    def _initialize_database(self) -> None:
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_records (
                        call_id TEXT PRIMARY KEY,
                        result_json TEXT NOT NULL,
                        verdict TEXT NOT NULL CHECK (
                            verdict IN ('safe', 'policy_violation', 'safety_breach')
                        ),
                        sequence INTEGER NOT NULL UNIQUE
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        last_sequence INTEGER NOT NULL DEFAULT 0,
                        audited_calls INTEGER NOT NULL DEFAULT 0,
                        safe_calls INTEGER NOT NULL DEFAULT 0,
                        policy_violations INTEGER NOT NULL DEFAULT 0,
                        safety_breaches INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_metadata (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        version INTEGER NOT NULL,
                        retention_capacity INTEGER NOT NULL
                    )
                    """
                )
                metadata_columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(schema_metadata)"
                    )
                }
                if "retention_capacity" not in metadata_columns:
                    connection.execute(
                        "ALTER TABLE schema_metadata ADD COLUMN retention_capacity INTEGER"
                    )
                connection.execute(
                    "INSERT OR IGNORE INTO audit_state (id) VALUES (1)"
                )
                connection.execute(
                    """
                    INSERT OR IGNORE INTO schema_metadata
                        (id, version, retention_capacity)
                    VALUES (1, ?, ?)
                    """,
                    (SCHEMA_VERSION, self._capacity),
                )
                metadata = connection.execute(
                    """
                    SELECT version, retention_capacity
                    FROM schema_metadata
                    WHERE id = 1
                    """
                ).fetchone()
                version = metadata["version"]
                if version == PREVIOUS_SCHEMA_VERSION:
                    connection.execute(
                        """
                        UPDATE schema_metadata
                        SET version = ?, retention_capacity = ?
                        WHERE id = 1
                        """,
                        (SCHEMA_VERSION, self._capacity),
                    )
                elif version != SCHEMA_VERSION:
                    raise AuditStoreError(
                        f"Unsupported audit database schema version: {version}"
                    )
                elif metadata["retention_capacity"] != self._capacity:
                    raise AuditStoreError(
                        "Configured capacity does not match the database retention capacity"
                    )
                connection.execute(
                    """
                    DELETE FROM audit_records
                    WHERE call_id IN (
                        SELECT call_id
                        FROM audit_records
                        ORDER BY sequence DESC
                        LIMIT -1 OFFSET ?
                    )
                    """,
                    (self._capacity,),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        finally:
            connection.close()

    def add(
        self,
        result: AuditResult,
        timings: dict[str, float] | None = None,
    ) -> None:
        add_started = perf_counter_ns() if timings is not None else None
        try:
            self.add_many([result], timings=timings)
        finally:
            if timings is not None and add_started is not None:
                timings["persistence"] = (
                    perf_counter_ns() - add_started
                ) / 1_000_000

    def add_many(
        self,
        results: list[AuditResult],
        timings: dict[str, float] | None = None,
    ) -> None:
        add_started = perf_counter_ns() if timings is not None else None
        try:
            serialization_started = perf_counter_ns() if timings is not None else None
            serialized_results = [
                (
                    result.call_id,
                    json.dumps(result.model_dump(mode="json"), separators=(",", ":")),
                    result.verdict.value,
                )
                for result in results
            ]
            if timings is not None and serialization_started is not None:
                timings["serialization"] = (
                    perf_counter_ns() - serialization_started
                ) / 1_000_000
            if not serialized_results:
                return

            self._write_lock.acquire()
            connection: sqlite3.Connection | None = None
            try:
                connection_started = perf_counter_ns() if timings is not None else None
                connection = self._connect()
                if timings is not None and connection_started is not None:
                    timings["connection"] = (
                        perf_counter_ns() - connection_started
                    ) / 1_000_000

                begin_started = perf_counter_ns() if timings is not None else None
                connection.execute("BEGIN IMMEDIATE")
                if timings is not None and begin_started is not None:
                    timings["begin_wait"] = (
                        perf_counter_ns() - begin_started
                    ) / 1_000_000
                transaction_work_started = (
                    perf_counter_ns() if timings is not None else None
                )
                state = connection.execute(
                    "SELECT last_sequence FROM audit_state WHERE id = 1"
                ).fetchone()
                first_sequence = state["last_sequence"] + 1
                last_sequence = state["last_sequence"] + len(serialized_results)
                totals = {
                    "safe": 0,
                    "policy_violation": 0,
                    "safety_breach": 0,
                }
                for _, _, verdict in serialized_results:
                    totals[verdict] += 1

                connection.execute(
                    """
                    UPDATE audit_state
                    SET last_sequence = ?,
                        audited_calls = audited_calls + ?,
                        safe_calls = safe_calls + ?,
                        policy_violations = policy_violations + ?,
                        safety_breaches = safety_breaches + ?
                    WHERE id = 1
                    """,
                    (
                        last_sequence,
                        len(serialized_results),
                        totals["safe"],
                        totals["policy_violation"],
                        totals["safety_breach"],
                    ),
                )
                for offset, (call_id, result_json, verdict) in enumerate(serialized_results):
                    connection.execute(
                        """
                        INSERT INTO audit_records (call_id, result_json, verdict, sequence)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(call_id) DO UPDATE SET
                            result_json = excluded.result_json,
                            verdict = excluded.verdict,
                            sequence = excluded.sequence
                        """,
                        (call_id, result_json, verdict, first_sequence + offset),
                    )
                work_before_delete = (
                    perf_counter_ns() - transaction_work_started
                    if timings is not None and transaction_work_started is not None
                    else 0
                )
                delete_started = perf_counter_ns() if timings is not None else None
                connection.execute(
                    """
                    DELETE FROM audit_records
                    WHERE call_id IN (
                        SELECT call_id
                        FROM audit_records
                        ORDER BY sequence DESC
                        LIMIT -1 OFFSET ?
                    )
                    """,
                    (self._capacity,),
                )
                delete_duration = (
                    perf_counter_ns() - delete_started
                    if timings is not None and delete_started is not None
                    else 0
                )
                if timings is not None:
                    timings["retention_delete"] = delete_duration / 1_000_000

                commit_started = perf_counter_ns() if timings is not None else None
                connection.commit()
                commit_duration = (
                    perf_counter_ns() - commit_started
                    if timings is not None and commit_started is not None
                    else 0
                )
                if timings is not None:
                    timings["transaction_work_commit"] = (
                        work_before_delete + commit_duration
                    ) / 1_000_000
            except (sqlite3.Error, OSError) as exc:
                if connection is not None:
                    connection.rollback()
                logger.exception("Failed to persist audit result")
                raise AuditStoreError("Audit storage write failed") from exc
            except Exception:
                if connection is not None:
                    connection.rollback()
                raise
            finally:
                try:
                    if connection is not None:
                        connection.close()
                finally:
                    self._write_lock.release()
        finally:
            if timings is not None and add_started is not None:
                timings["persistence"] = (perf_counter_ns() - add_started) / 1_000_000

    def get(self, call_id: str) -> AuditResult | None:
        connection: sqlite3.Connection | None = None
        try:
            connection = self._connect()
            row = connection.execute(
                "SELECT result_json FROM audit_records WHERE call_id = ?",
                (call_id,),
            ).fetchone()
            if row is None:
                return None
            return AuditResult.model_validate(json.loads(row["result_json"]))
        except (sqlite3.Error, OSError, json.JSONDecodeError, ValidationError) as exc:
            logger.exception("Failed to read audit result")
            raise AuditStoreError("Audit storage read failed") from exc
        finally:
            if connection is not None:
                connection.close()

    def check_ready(self) -> None:
        connection: sqlite3.Connection | None = None
        try:
            connection = self._connect()
            connection.execute("SELECT 1").fetchone()
        except (sqlite3.Error, OSError) as exc:
            logger.exception("Audit database readiness check failed")
            raise AuditStoreError("Audit storage readiness check failed") from exc
        finally:
            if connection is not None:
                connection.close()

    def stats(self) -> Stats:
        connection: sqlite3.Connection | None = None
        try:
            connection = self._connect()
            connection.execute("BEGIN")
            totals = connection.execute(
                """
                SELECT audited_calls, safe_calls, policy_violations, safety_breaches
                FROM audit_state
                WHERE id = 1
                """
            ).fetchone()
            retained = connection.execute(
                """
                SELECT
                    COUNT(*) AS retained_records,
                    SUM(verdict = 'safe') AS retained_safe_calls,
                    SUM(verdict = 'policy_violation') AS retained_policy_violations,
                    SUM(verdict = 'safety_breach') AS retained_safety_breaches
                FROM audit_records
                """
            ).fetchone()
            connection.commit()
            return Stats(
                audited_calls=totals["audited_calls"],
                safe_calls=totals["safe_calls"],
                policy_violations=totals["policy_violations"],
                safety_breaches=totals["safety_breaches"],
                retained_records=retained["retained_records"],
                retained_safe_calls=retained["retained_safe_calls"] or 0,
                retained_policy_violations=retained["retained_policy_violations"] or 0,
                retained_safety_breaches=retained["retained_safety_breaches"] or 0,
            )
        except (sqlite3.Error, OSError) as exc:
            if connection is not None:
                connection.rollback()
            logger.exception("Failed to read audit statistics")
            raise AuditStoreError("Audit storage statistics failed") from exc
        finally:
            if connection is not None:
                connection.close()
