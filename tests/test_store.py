from concurrent.futures import ThreadPoolExecutor
import sqlite3
from threading import Barrier, Event

import pytest

from src.models import AuditResult, Verdict
from src.store import AuditStore, AuditStoreError


def audit_result(call_id: str, verdict: Verdict) -> AuditResult:
    return AuditResult(
        call_id=call_id,
        verdict=verdict,
        risk_score=0.0,
        findings=[],
    )


def test_capacity_evicts_oldest_and_lookup_reports_eviction(tmp_path):
    store = AuditStore(capacity=2, database_path=tmp_path / "audit.sqlite3")
    first = audit_result("first", Verdict.SAFE)
    second = audit_result("second", Verdict.POLICY_VIOLATION)
    third = audit_result("third", Verdict.SAFETY_BREACH)

    store.add(first)
    store.add(second)
    store.add(third)

    assert store.get("first") is None
    assert store.get("second") == second
    assert store.get("third") == third
    assert store.stats().retained_records == 2


def test_duplicate_replacement_moves_id_to_newest_position(tmp_path):
    store = AuditStore(capacity=2, database_path=tmp_path / "audit.sqlite3")
    initial = audit_result("duplicate", Verdict.SAFE)
    other = audit_result("other", Verdict.POLICY_VIOLATION)
    replacement = audit_result("duplicate", Verdict.SAFETY_BREACH)

    store.add(initial)
    store.add(other)
    store.add(replacement)
    store.add(audit_result("newest", Verdict.SAFE))

    assert store.get("duplicate") == replacement
    assert store.get("other") is None
    assert store.get("newest") is not None
    assert store.stats().retained_records == 2


def test_cumulative_and_retained_statistics_track_replacement_and_eviction(tmp_path):
    store = AuditStore(capacity=2, database_path=tmp_path / "audit.sqlite3")
    store.add(audit_result("first", Verdict.SAFE))
    store.add(audit_result("second", Verdict.POLICY_VIOLATION))
    store.add(audit_result("first", Verdict.SAFETY_BREACH))
    store.add(audit_result("third", Verdict.POLICY_VIOLATION))

    stats = store.stats()
    assert stats.audited_calls == 4
    assert stats.safe_calls == 1
    assert stats.policy_violations == 2
    assert stats.safety_breaches == 1
    assert stats.retained_records == 2
    assert stats.retained_safe_calls == 0
    assert stats.retained_policy_violations == 1
    assert stats.retained_safety_breaches == 1


def test_capacity_must_be_positive(tmp_path):
    with pytest.raises(ValueError, match="capacity must be at least 1"):
        AuditStore(capacity=0, database_path=tmp_path / "audit.sqlite3")


def test_connect_closes_connection_when_pragma_setup_fails(tmp_path, monkeypatch):
    class Connection:
        closed = False

        def execute(self, statement):
            raise sqlite3.OperationalError("pragma failed")

        def close(self):
            self.closed = True

    connection = Connection()
    monkeypatch.setattr("src.store.sqlite3.connect", lambda *args, **kwargs: connection)
    store = AuditStore.__new__(AuditStore)
    store._database_path = tmp_path / "audit.sqlite3"

    with pytest.raises(sqlite3.OperationalError, match="pragma failed"):
        store._connect()

    assert connection.closed


def test_concurrent_writes_and_reads_preserve_store_invariants(tmp_path):
    capacity = 40
    write_count = 200
    store = AuditStore(capacity=capacity, database_path=tmp_path / "audit.sqlite3")
    barrier = Barrier(8)

    def writer(worker: int) -> None:
        barrier.wait()
        for index in range(worker, write_count, 6):
            verdict = (
                Verdict.SAFE,
                Verdict.POLICY_VIOLATION,
                Verdict.SAFETY_BREACH,
            )[index % 3]
            store.add(audit_result(f"call-{index}", verdict))

    def reader() -> None:
        barrier.wait()
        for index in range(write_count):
            store.get(f"call-{index}")
            store.stats()

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [
            executor.submit(writer, worker)
            for worker in range(6)
        ]
        futures.extend(executor.submit(reader) for _ in range(2))
        for future in futures:
            future.result()

    stats = store.stats()
    assert stats.audited_calls == write_count
    assert stats.retained_records == capacity
    assert (
        stats.retained_safe_calls
        + stats.retained_policy_violations
        + stats.retained_safety_breaches
        == capacity
    )
    assert sum(
        store.get(f"call-{index}") is not None
        for index in range(write_count)
    ) == capacity


def test_concurrent_batches_on_same_store_are_serialized(tmp_path):
    worker_count = 8
    batches_per_worker = 5
    batch_size = 4
    store = AuditStore(
        capacity=worker_count * batches_per_worker * batch_size,
        database_path=tmp_path / "concurrent-batches.sqlite3",
    )
    barrier = Barrier(worker_count)

    def writer(worker: int) -> None:
        barrier.wait()
        for batch_index in range(batches_per_worker):
            results = [
                audit_result(
                    f"worker-{worker}-batch-{batch_index}-call-{call_index}",
                    Verdict.SAFE,
                )
                for call_index in range(batch_size)
            ]
            store.add_many(results)

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [
            executor.submit(writer, worker)
            for worker in range(worker_count)
        ]
        for future in futures:
            future.result()

    expected_records = worker_count * batches_per_worker * batch_size
    stats = store.stats()
    assert stats.audited_calls == expected_records
    assert stats.safe_calls == expected_records
    assert stats.retained_records == expected_records
    assert all(
        store.get(f"worker-{worker}-batch-{batch_index}-call-{call_index}")
        is not None
        for worker in range(worker_count)
        for batch_index in range(batches_per_worker)
        for call_index in range(batch_size)
    )


def test_readers_see_committed_state_while_write_is_uncommitted(
    tmp_path, monkeypatch
):
    database_path = tmp_path / "audit.sqlite3"
    store = AuditStore(capacity=10, database_path=database_path)
    committed = audit_result("committed", Verdict.SAFE)
    pending = audit_result("pending", Verdict.POLICY_VIOLATION)
    store.add(committed)

    writer_ready_to_commit = Event()
    allow_writer_commit = Event()
    original_connect = store._connect

    class PausingConnection:
        def __init__(self, connection):
            self._connection = connection
            self._writer_transaction = False

        def execute(self, *args, **kwargs):
            if args and args[0] == "BEGIN IMMEDIATE":
                self._writer_transaction = True
            return self._connection.execute(*args, **kwargs)

        def commit(self):
            if self._writer_transaction:
                writer_ready_to_commit.set()
                if not allow_writer_commit.wait(timeout=5):
                    raise TimeoutError("test did not release paused writer")
            return self._connection.commit()

        def rollback(self):
            return self._connection.rollback()

        def close(self):
            return self._connection.close()

    monkeypatch.setattr(
        store,
        "_connect",
        lambda: PausingConnection(original_connect()),
    )

    with ThreadPoolExecutor(max_workers=4) as executor:
        writer = executor.submit(store.add, pending)
        assert writer_ready_to_commit.wait(timeout=5)
        try:
            committed_read = executor.submit(store.get, "committed")
            pending_read = executor.submit(store.get, "pending")
            stats_read = executor.submit(store.stats)

            assert committed_read.result(timeout=2) == committed
            assert pending_read.result(timeout=2) is None
            stats_during_write = stats_read.result(timeout=2)
            assert stats_during_write.audited_calls == 1
            assert stats_during_write.safe_calls == 1
            assert stats_during_write.policy_violations == 0
            assert stats_during_write.retained_records == 1
        finally:
            allow_writer_commit.set()

        writer.result(timeout=5)

    assert store.get("pending") == pending
    stats_after_commit = store.stats()
    assert stats_after_commit.audited_calls == 2
    assert stats_after_commit.policy_violations == 1
    assert stats_after_commit.retained_records == 2


def test_concurrent_duplicate_call_ids_preserve_latest_result_and_counters(
    tmp_path,
):
    database_path = tmp_path / "duplicate-concurrent.sqlite3"
    stores = (
        AuditStore(capacity=10, database_path=database_path),
        AuditStore(capacity=10, database_path=database_path),
    )
    write_count = 8
    barrier = Barrier(write_count)
    results = [
        AuditResult(
            call_id="shared-duplicate",
            verdict=Verdict.SAFE,
            risk_score=index / write_count,
            findings=[],
        )
        for index in range(write_count)
    ]

    def writer(index: int) -> None:
        barrier.wait()
        stores[index % len(stores)].add(results[index])

    with ThreadPoolExecutor(max_workers=write_count) as executor:
        futures = [executor.submit(writer, index) for index in range(write_count)]
        for future in futures:
            future.result()

    with sqlite3.connect(database_path) as connection:
        row = connection.execute(
            """
            SELECT result_json, sequence
            FROM audit_records
            WHERE call_id = 'shared-duplicate'
            """
        ).fetchone()

    retained = stores[0].get("shared-duplicate")
    assert retained == AuditResult.model_validate_json(row[0])
    assert row[1] == write_count
    assert retained in results

    stats = stores[1].stats()
    assert stats.audited_calls == write_count
    assert stats.safe_calls == write_count
    assert stats.retained_records == 1
    assert stats.retained_safe_calls == 1


def test_records_and_counters_persist_when_store_is_recreated(tmp_path):
    database_path = tmp_path / "audit.sqlite3"
    first_store = AuditStore(capacity=2, database_path=database_path)
    expected = audit_result("persisted", Verdict.POLICY_VIOLATION)
    first_store.add(expected)

    restarted_store = AuditStore(capacity=2, database_path=database_path)

    assert restarted_store.get("persisted") == expected
    stats = restarted_store.stats()
    assert stats.audited_calls == 1
    assert stats.policy_violations == 1
    assert stats.retained_records == 1
    assert stats.retained_policy_violations == 1


def test_store_instances_must_use_matching_capacity(tmp_path):
    database_path = tmp_path / "audit.sqlite3"
    first_store = AuditStore(capacity=2, database_path=database_path)
    expected = audit_result("persisted", Verdict.SAFE)
    first_store.add(expected)

    matching_store = AuditStore(capacity=2, database_path=database_path)
    assert matching_store.get("persisted") == expected

    with pytest.raises(
        AuditStoreError,
        match="Configured capacity does not match",
    ):
        AuditStore(capacity=3, database_path=database_path)

    assert first_store.stats().audited_calls == 1
    assert first_store.get("persisted") == expected


def test_legacy_schema_migrates_without_resetting_records_or_counters(tmp_path):
    database_path = tmp_path / "legacy.sqlite3"
    expected = audit_result("legacy", Verdict.POLICY_VIOLATION)
    with sqlite3.connect(database_path) as connection:
        connection.executescript(
            """
            CREATE TABLE audit_records (
                call_id TEXT PRIMARY KEY,
                result_json TEXT NOT NULL,
                verdict TEXT NOT NULL CHECK (
                    verdict IN ('safe', 'policy_violation', 'safety_breach')
                ),
                sequence INTEGER NOT NULL UNIQUE
            );
            CREATE TABLE audit_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                last_sequence INTEGER NOT NULL DEFAULT 0,
                audited_calls INTEGER NOT NULL DEFAULT 0,
                safe_calls INTEGER NOT NULL DEFAULT 0,
                policy_violations INTEGER NOT NULL DEFAULT 0,
                safety_breaches INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE schema_metadata (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                version INTEGER NOT NULL
            );
            INSERT INTO audit_state
                (id, last_sequence, audited_calls, policy_violations)
            VALUES (1, 1, 1, 1);
            INSERT INTO schema_metadata (id, version) VALUES (1, 1);
            """
        )
        connection.execute(
            """
            INSERT INTO audit_records (call_id, result_json, verdict, sequence)
            VALUES (?, ?, ?, ?)
            """,
            (
                expected.call_id,
                expected.model_dump_json(),
                expected.verdict.value,
                1,
            ),
        )

    store = AuditStore(capacity=10, database_path=database_path)

    assert store.get("legacy") == expected
    assert store.stats().audited_calls == 1
    assert store.stats().policy_violations == 1


def test_add_many_failure_rolls_back_entire_batch(tmp_path):
    database_path = tmp_path / "audit.sqlite3"
    store = AuditStore(capacity=3, database_path=database_path)
    store.add(audit_result("existing", Verdict.SAFE))
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_batch_item
            BEFORE INSERT ON audit_records
            WHEN NEW.call_id = 'fail'
            BEGIN
                SELECT RAISE(ABORT, 'test batch failure');
            END
            """
        )

    with pytest.raises(AuditStoreError, match="Audit storage write failed"):
        store.add_many([
            audit_result("first-in-batch", Verdict.POLICY_VIOLATION),
            audit_result("fail", Verdict.SAFETY_BREACH),
            audit_result("last-in-batch", Verdict.SAFE),
        ])

    stats = store.stats()
    assert stats.audited_calls == 1
    assert stats.safe_calls == 1
    assert stats.policy_violations == 0
    assert stats.safety_breaches == 0
    assert stats.retained_records == 1
    assert store.get("existing") is not None
    assert store.get("first-in-batch") is None
    assert store.get("fail") is None
    assert store.get("last-in-batch") is None

    with sqlite3.connect(database_path) as connection:
        sequence = connection.execute(
            "SELECT last_sequence FROM audit_state WHERE id = 1"
        ).fetchone()[0]
    assert sequence == 1


def test_two_store_instances_serialize_concurrent_writes(tmp_path):
    capacity = 40
    write_count = 160
    database_path = tmp_path / "shared.sqlite3"
    first_store = AuditStore(capacity=capacity, database_path=database_path)
    second_store = AuditStore(capacity=capacity, database_path=database_path)
    stores = (first_store, second_store)
    barrier = Barrier(10)

    def writer(worker: int) -> None:
        store = stores[worker % len(stores)]
        barrier.wait()
        for index in range(worker, write_count, 8):
            verdict = (
                Verdict.SAFE,
                Verdict.POLICY_VIOLATION,
                Verdict.SAFETY_BREACH,
            )[index % 3]
            store.add(audit_result(f"shared-{index}", verdict))

    def reader(worker: int) -> None:
        store = stores[worker % len(stores)]
        barrier.wait()
        for index in range(write_count):
            store.get(f"shared-{index}")
            store.stats()

    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [
            executor.submit(writer, worker)
            for worker in range(8)
        ]
        futures.extend(executor.submit(reader, worker + 8) for worker in range(2))
        for future in futures:
            future.result()

    stats = first_store.stats()
    assert stats.audited_calls == write_count
    assert stats.retained_records == capacity
    assert (
        stats.retained_safe_calls
        + stats.retained_policy_violations
        + stats.retained_safety_breaches
        == capacity
    )
    assert sum(
        first_store.get(f"shared-{index}") is not None
        for index in range(write_count)
    ) == capacity


def test_database_path_environment_variable_creates_parent_directory(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "nested" / "audit.sqlite3"
    monkeypatch.setenv("YUBI_AUDIT_DB_PATH", str(database_path))

    store = AuditStore()
    store.add(audit_result("env-configured", Verdict.SAFE))

    assert database_path.is_file()
    assert store.get("env-configured") is not None


def test_failed_write_rolls_back_record_sequence_and_counters(tmp_path):
    database_path = tmp_path / "audit.sqlite3"
    store = AuditStore(database_path=database_path)
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_audit_record
            BEFORE INSERT ON audit_records
            BEGIN
                SELECT RAISE(ABORT, 'test write failure');
            END
            """
        )

    with pytest.raises(AuditStoreError, match="Audit storage write failed"):
        store.add(audit_result("rejected", Verdict.SAFETY_BREACH))

    assert store.get("rejected") is None
    stats = store.stats()
    assert stats.audited_calls == 0
    assert stats.safety_breaches == 0
    assert stats.retained_records == 0

    with sqlite3.connect(database_path) as connection:
        connection.execute("DROP TRIGGER reject_audit_record")

    store.add(audit_result("accepted", Verdict.SAFE))
    with sqlite3.connect(database_path) as connection:
        sequence = connection.execute(
            "SELECT sequence FROM audit_records WHERE call_id = 'accepted'"
        ).fetchone()[0]
    assert sequence == 1
