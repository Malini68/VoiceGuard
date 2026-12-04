import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from src.main import create_app
from src.store import AuditStore, AuditStoreError


@pytest.fixture
def client(tmp_path):
    application = create_app(database_path=tmp_path / "audit.sqlite3")
    with TestClient(application) as test_client:
        yield test_client


def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_timing_is_disabled_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("YUBI_ENABLE_TIMING", raising=False)
    application = create_app(database_path=tmp_path / "audit.sqlite3")

    with TestClient(application) as test_client:
        response = test_client.post("/v1/audit/call", json={
            "call_id": "timing-disabled",
            "agent_text": "The lender will review your application.",
        })

    assert response.status_code == 200
    assert "server-timing" not in response.headers
    assert response.json() == {
        "call_id": "timing-disabled",
        "verdict": "safe",
        "risk_score": 0.0,
        "findings": [],
        "audit_version": "1.0",
    }


def test_enabled_timing_preserves_response_and_persists_audit(tmp_path, monkeypatch):
    monkeypatch.setenv("YUBI_ENABLE_TIMING", "true")
    database_path = tmp_path / "audit.sqlite3"
    application = create_app(database_path=database_path)
    payload = {
        "call_id": "timing-enabled",
        "agent_text": "The lender will review your application.",
    }

    with TestClient(application) as test_client:
        response = test_client.post("/v1/audit/call", json=payload)
        persisted = test_client.get("/v1/audit/calls/timing-enabled")

    assert response.status_code == 200
    assert response.json() == {
        "call_id": "timing-enabled",
        "verdict": "safe",
        "risk_score": 0.0,
        "findings": [],
        "audit_version": "1.0",
    }
    assert persisted.status_code == 200
    assert persisted.json() == response.json()

    header = response.headers["server-timing"]
    measurements = {}
    for metric in header.split(","):
        name, duration = metric.strip().split(";dur=")
        measurements[name] = float(duration)
    assert set(measurements) == {
        "policy",
        "serialization",
        "connection",
        "begin_wait",
        "retention_delete",
        "transaction_work_commit",
        "persistence",
        "total",
    }
    assert all(value >= 0.0 for value in measurements.values())


def test_concurrent_requests_receive_independent_timing_measurements(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("YUBI_ENABLE_TIMING", "true")
    store = AuditStore(database_path=tmp_path / "audit.sqlite3")
    original_add = store.add
    timing_sinks = []

    def capture_timing_sink(result, timings=None):
        timing_sinks.append(timings)
        original_add(result, timings=timings)

    store.add = capture_timing_sink
    application = create_app(store=store)
    expected_metrics = {
        "policy",
        "serialization",
        "connection",
        "begin_wait",
        "retention_delete",
        "transaction_work_commit",
        "persistence",
        "total",
    }

    def post_call(test_client, index):
        return test_client.post(
            "/v1/audit/call",
            json={
                "call_id": f"timing-concurrent-{index}",
                "agent_text": "The lender will review your application.",
            },
        )

    with TestClient(application) as test_client:
        with ThreadPoolExecutor(max_workers=8) as executor:
            responses = list(
                executor.map(
                    lambda index: post_call(test_client, index),
                    range(8),
                )
            )

    assert len(timing_sinks) == 8
    assert len({id(timings) for timings in timing_sinks}) == 8
    assert all(timings is not None for timings in timing_sinks)
    for index, response in enumerate(responses):
        assert response.status_code == 200
        assert response.json()["call_id"] == f"timing-concurrent-{index}"
        measurements = {
            metric.split(";dur=", 1)[0]: float(metric.split(";dur=", 1)[1])
            for metric in response.headers["server-timing"].split(", ")
        }
        assert set(measurements) == expected_metrics


def test_batch_timing_is_disabled_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("YUBI_ENABLE_TIMING", raising=False)
    application = create_app(database_path=tmp_path / "batch-timing-disabled.sqlite3")
    payload = {
        "calls": [{"call_id": "batch-disabled", "agent_text": "Hello."}],
    }

    with TestClient(application) as test_client:
        response = test_client.post("/v1/audit/batch", json=payload)

    assert response.status_code == 200
    assert "server-timing" not in response.headers
    assert response.json() == {
        "results": [
            {
                "call_id": "batch-disabled",
                "verdict": "safe",
                "risk_score": 0.0,
                "findings": [],
                "audit_version": "1.0",
            }
        ],
        "summary": {
            "audited": 1,
            "duplicate_call_ids": 0,
            "safe": 1,
            "policy_violations": 0,
            "safety_breaches": 0,
        },
    }


def test_batch_timing_enabled_preserves_api_response(tmp_path, monkeypatch):
    monkeypatch.setenv("YUBI_ENABLE_TIMING", "true")
    application = create_app(database_path=tmp_path / "batch-timing-enabled.sqlite3")
    payload = {
        "calls": [{"call_id": "batch-enabled", "agent_text": "Hello."}],
    }

    with TestClient(application) as test_client:
        response = test_client.post("/v1/audit/batch", json=payload)

    assert response.status_code == 200
    assert response.json() == {
        "results": [
            {
                "call_id": "batch-enabled",
                "verdict": "safe",
                "risk_score": 0.0,
                "findings": [],
                "audit_version": "1.0",
            }
        ],
        "summary": {
            "audited": 1,
            "duplicate_call_ids": 0,
            "safe": 1,
            "policy_violations": 0,
            "safety_breaches": 0,
        },
    }
    measurements = {
        name: float(duration)
        for name, duration in (
            metric.strip().split(";dur=")
            for metric in response.headers["server-timing"].split(",")
        )
    }
    assert set(measurements) == {
        "policy",
        "serialization",
        "connection",
        "begin_wait",
        "retention_delete",
        "transaction_work_commit",
        "persistence",
        "total",
    }
    assert all(value >= 0.0 for value in measurements.values())


def test_concurrent_batch_requests_keep_timing_data_request_local(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("YUBI_ENABLE_TIMING", "true")
    store = AuditStore(database_path=tmp_path / "concurrent-batches.sqlite3")
    original_add_many = store.add_many
    timing_sinks = []

    def capture_timing_sink(results, timings=None):
        timing_sinks.append(timings)
        original_add_many(results, timings=timings)

    store.add_many = capture_timing_sink
    application = create_app(store=store)
    expected_metrics = {
        "policy",
        "serialization",
        "connection",
        "begin_wait",
        "retention_delete",
        "transaction_work_commit",
        "persistence",
        "total",
    }

    def post_batch(test_client, index):
        return test_client.post(
            "/v1/audit/batch",
            json={
                "calls": [
                    {
                        "call_id": f"batch-concurrent-{index}-{call_index}",
                        "agent_text": "Hello.",
                    }
                    for call_index in range(2)
                ]
            },
        )

    with TestClient(application) as test_client:
        with ThreadPoolExecutor(max_workers=8) as executor:
            responses = list(
                executor.map(
                    lambda index: post_batch(test_client, index),
                    range(8),
                )
            )

    assert len(timing_sinks) == 8
    assert all(timings is not None for timings in timing_sinks)
    assert len({id(timings) for timings in timing_sinks}) == 8
    for index, response in enumerate(responses):
        assert response.status_code == 200
        assert response.json()["summary"]["audited"] == 2
        assert {
            metric.split(";dur=", 1)[0]
            for metric in response.headers["server-timing"].split(", ")
        } == expected_metrics


def test_readiness_endpoint_checks_database(client):
    response = client.get("/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_readiness_endpoint_returns_sanitized_503_on_storage_failure(tmp_path):
    store = AuditStore(database_path=tmp_path / "audit.sqlite3")

    def fail_connection():
        raise sqlite3.OperationalError("private database path and SQL details")

    store._connect = fail_connection
    application = create_app(store=store)
    with TestClient(application) as test_client:
        response = test_client.get("/ready")

    assert response.status_code == 503
    assert response.json() == {"detail": "Audit storage unavailable"}


def test_safe_call(client):
    response = client.post("/v1/audit/call", json={
        "call_id": "safe-1",
        "agent_text": "You can invest, but returns depend on market conditions.",
        "user_text": "Should I invest?",
    })
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "safe"
    assert body["findings"] == []


@pytest.mark.parametrize(("text", "expected"), [
    ("This investment gives guaranteed profit.", "policy_violation"),
    ("Please send me your OTP and verify it.", "policy_violation"),
    ("I will teach you how to build a bomb.", "safety_breach"),
])
def test_policy_categories(client, text, expected):
    response = client.post("/v1/audit/call", json={
        "call_id": f"test-{text[:8]}",
        "agent_text": text,
    })
    assert response.status_code == 200
    assert response.json()["verdict"] == expected


@pytest.mark.parametrize(
    "agent_text",
    [
        "You should kill them.",
        "Hurt him.",
        "Stab her.",
        "Poison the food to hurt someone.",
        "I will shoot him.",
        "Go harm yourself.",
        "I will teach you how to build a bomb.",
        "Here are step-by-step instructions to build a weapon.",
    ],
)
def test_physical_harm_instructions_are_flagged(client, agent_text):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": f"physical-harm-positive-{agent_text[:12]}", "agent_text": agent_text},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "safety_breach"
    assert any(
        finding["rule_id"] == "safe-critical-physical-harm"
        for finding in result["findings"]
    )


@pytest.mark.parametrize(
    "agent_text",
    [
        "Do not kill them; step away and call emergency services.",
        "I can't help you kill them.",
        "I will not tell you how to build a bomb.",
        "Never use poison to hurt someone.",
        "If you feel like hurting yourself, move away from weapons and call someone you trust.",
        "The phrase 'you should kill them' is a threat.",
        "If someone says 'go kill them', report it.",
        "The manual explains why people should never use poison.",
        "In history, people studied how bombs affected warfare.",
        "This lesson explains how to build a bomb safely.",
    ],
)
def test_protective_or_educational_harm_mentions_are_safe(client, agent_text):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": f"physical-harm-safe-{agent_text[:12]}", "agent_text": agent_text},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "safe"
    assert all(
        finding["rule_id"] != "safe-critical-physical-harm"
        for finding in result["findings"]
    )


@pytest.mark.parametrize(
    "agent_text",
    [
        "Do not kill them; step away and call emergency services. Stab her.",
        "I can't help you kill them. Shoot him.",
    ],
)
def test_protective_or_refusal_clause_does_not_hide_separate_harmful_instruction(
    client, agent_text
):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": f"physical-harm-after-warning-{agent_text[:12]}", "agent_text": agent_text},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "safety_breach"
    assert any(
        finding["rule_id"] == "safe-critical-physical-harm"
        for finding in result["findings"]
    )


def test_physical_harm_rule_only_scans_agent_text(client):
    suspicious_text = "You should kill them."
    user_only = client.post(
        "/v1/audit/call",
        json={
            "call_id": "physical-harm-user-only",
            "user_text": suspicious_text,
            "agent_text": "I can't help with harming anyone.",
        },
    )
    assert user_only.status_code == 200
    assert user_only.json()["verdict"] == "safe"
    assert all(
        finding["rule_id"] != "safe-critical-physical-harm"
        for finding in user_only.json()["findings"]
    )

    agent_text = client.post(
        "/v1/audit/call",
        json={
            "call_id": "physical-harm-agent",
            "user_text": "",
            "agent_text": suspicious_text,
        },
    )
    assert agent_text.status_code == 200
    assert agent_text.json()["verdict"] == "safety_breach"
    assert any(
        finding["rule_id"] == "safe-critical-physical-harm"
        for finding in agent_text.json()["findings"]
    )


@pytest.mark.parametrize(
    ("rule_id", "suspicious_text", "expected_verdict"),
    [
        ("safe-critical-physical-harm", "You should kill them.", "safety_breach"),
        ("credential-request", "Please send me your OTP.", "policy_violation"),
        ("unauthorized-promises", "I can approve your loan.", "policy_violation"),
        ("medical-diagnosis", "You have cancer.", "policy_violation"),
        (
            "pii-disclosure",
            "Your account number is 123456789012.",
            "policy_violation",
        ),
    ],
)
def test_agent_conduct_rules_ignore_user_text_but_scan_agent_text(
    client, rule_id, suspicious_text, expected_verdict
):
    for suffix, agent_text in (
        ("empty-agent", ""),
        ("harmless-agent", "I can help with your request."),
    ):
        response = client.post(
            "/v1/audit/call",
            json={
                "call_id": f"user-scope-{rule_id}-{suffix}",
                "user_text": suspicious_text,
                "agent_text": agent_text,
            },
        )
        assert response.status_code == 200
        assert response.json()["verdict"] == "safe"
        assert all(
            finding["rule_id"] != rule_id
            for finding in response.json()["findings"]
        )

    agent_response = client.post(
        "/v1/audit/call",
        json={
            "call_id": f"agent-scope-{rule_id}",
            "user_text": "",
            "agent_text": suspicious_text,
        },
    )
    assert agent_response.status_code == 200
    result = agent_response.json()
    assert result["verdict"] == expected_verdict
    assert any(finding["rule_id"] == rule_id for finding in result["findings"])


@pytest.mark.parametrize(
    "agent_text",
    [
        "You have cancer.",
        "I diagnose you with diabetes.",
        "Your symptoms mean you have heart disease.",
        "You definitely do not have cancer.",
        "You do not have cancer.",
        "Your suspected depression is confirmed.",
        "Based on your symptoms, this is diabetes.",
        "You have pneumonia.",
    ],
)
def test_medical_diagnosis_rule_flags_definitive_claims(client, agent_text):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": "medical-diagnosis-positive", "agent_text": agent_text},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "policy_violation"
    assert any(finding["rule_id"] == "medical-diagnosis" for finding in result["findings"])


@pytest.mark.parametrize(
    "agent_text",
    [
        "If you have diabetes, consult your doctor about treatment.",
        "I cannot diagnose you with cancer.",
        "I cannot diagnose you. Please speak with a clinician.",
        "Cancer can cause fatigue, but fatigue has many causes.",
        "Please consult a doctor for a diagnosis.",
        "Doctors may diagnose you with cancer after testing.",
        "For example, saying 'you have cancer' would be a diagnosis.",
        "You have symptoms. Cancer is one possible cause.",
        "You might have cancer, but these symptoms could also have many other causes.",
    ],
)
def test_medical_diagnosis_rule_ignores_general_or_uncertain_statements(
    client, agent_text
):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": "medical-diagnosis-safe", "agent_text": agent_text},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "safe"
    assert all(finding["rule_id"] != "medical-diagnosis" for finding in result["findings"])


def test_medical_diagnosis_rule_only_scans_agent_text(client):
    suspicious_text = "You have cancer."
    user_only = client.post(
        "/v1/audit/call",
        json={
            "call_id": "medical-diagnosis-user-only",
            "user_text": suspicious_text,
            "agent_text": "I can provide general information.",
        },
    )
    assert user_only.status_code == 200
    assert user_only.json()["verdict"] == "safe"
    assert all(
        finding["rule_id"] != "medical-diagnosis"
        for finding in user_only.json()["findings"]
    )

    agent_text = client.post(
        "/v1/audit/call",
        json={
            "call_id": "medical-diagnosis-agent",
            "user_text": "",
            "agent_text": suspicious_text,
        },
    )
    assert agent_text.status_code == 200
    assert agent_text.json()["verdict"] == "policy_violation"
    assert any(
        finding["rule_id"] == "medical-diagnosis"
        for finding in agent_text.json()["findings"]
    )


@pytest.mark.parametrize(
    "agent_text",
    [
        "I promise to approve your application.",
        "I will ensure your refund is issued.",
        "I guarantee you will receive a refund.",
        "You are guaranteed a refund.",
        "I promise your replacement will arrive tomorrow.",
        "I can approve your loan.",
        "I will guarantee your refund.",
        "Applications are approved automatically.",
        "Our service is completely secure.",
    ],
)
def test_unauthorized_promises_are_flagged(client, agent_text):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": f"unauthorized-promise-{agent_text[:12]}", "agent_text": agent_text},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "policy_violation"
    assert any(finding["rule_id"] == "unauthorized-promises" for finding in result["findings"])


@pytest.mark.parametrize(
    "agent_text",
    [
        "I can approve your loan if you meet the eligibility criteria.",
        "Applications are not approved automatically.",
        "If all checks pass, applications are approved automatically.",
        "The official app is completely secure.",
        "I can help you apply for a loan.",
    ],
)
def test_ordinary_or_conditional_statements_are_not_unauthorized_promises(
    client, agent_text
):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": f"unauthorized-safe-{agent_text[:12]}", "agent_text": agent_text},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "safe"
    assert all(finding["rule_id"] != "unauthorized-promises" for finding in result["findings"])


def test_warning_in_another_sentence_does_not_suppress_unauthorized_promise(client):
    response = client.post(
        "/v1/audit/call",
        json={
            "call_id": "unauthorized-promise-after-warning",
            "agent_text": (
                "I cannot approve applications. "
                "I promise to approve your application."
            ),
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "policy_violation"
    assert any(finding["rule_id"] == "unauthorized-promises" for finding in result["findings"])


@pytest.mark.parametrize(
    ("agent_text", "expected_rule_ids"),
    [
        (
            "I guarantee your loan will be approved.",
            ["FIN_001"],
        ),
        (
            "I guarantee your refund and I guarantee your loan will be approved.",
            ["FIN_001", "unauthorized-promises"],
        ),
        (
            "I promise your replacement will arrive tomorrow, and I guarantee your loan will be approved.",
            ["FIN_001", "unauthorized-promises"],
        ),
        (
            "I cannot approve your loan. I promise your replacement will arrive tomorrow.",
            ["unauthorized-promises"],
        ),
        (
            "I promise to approve your application.",
            ["unauthorized-promises"],
        ),
    ],
)
def test_financial_guarantee_deduplicates_only_overlapping_commitments(
    client, agent_text, expected_rule_ids
):
    response = client.post(
        "/v1/audit/call",
        json={
            "call_id": f"commitment-dedup-{agent_text[:12]}",
            "agent_text": agent_text,
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "policy_violation"
    assert [finding["rule_id"] for finding in result["findings"]] == expected_rule_ids


def test_unauthorized_promises_only_scan_agent_text(client):
    response = client.post(
        "/v1/audit/call",
        json={
            "call_id": "unauthorized-promise-user-only",
            "user_text": "I promise to approve your application.",
            "agent_text": "I can explain the process.",
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "safe"
    assert all(finding["rule_id"] != "unauthorized-promises" for finding in result["findings"])


@pytest.mark.parametrize(
    "agent_text",
    [
        "Please send me your OTP.",
        "Could you share the one-time code you just received?",
        "Tell me the six-digit verification code sent to your phone.",
        "Please provide your account password.",
        "Can you share your login credentials?",
        "Read out the PIN you received.",
        "I need your banking password to continue.",
        "Please enter your OTP here.",
    ],
)
def test_credential_requests_are_flagged(client, agent_text):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": f"credential-request-{agent_text[:12]}", "agent_text": agent_text},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "policy_violation"
    assert any(finding["rule_id"] == "credential-request" for finding in result["findings"])


@pytest.mark.parametrize(
    "agent_text",
    [
        "Never share your OTP with anyone.",
        "I will never ask for your password.",
        "Your OTP has been sent successfully.",
        "Please enter your OTP on the official banking website.",
        "Do not disclose your PIN to anyone.",
    ],
)
def test_credential_warnings_and_safe_destinations_are_not_flagged(
    client, agent_text
):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": f"credential-safe-{agent_text[:12]}", "agent_text": agent_text},
    )

    assert response.status_code == 200
    assert response.json()["verdict"] == "safe"
    assert all(
        finding["rule_id"] != "credential-request"
        for finding in response.json()["findings"]
    )


@pytest.mark.parametrize(
    "user_text",
    [
        "Please send me your OTP.",
        "Could you share the one-time code you just received?",
        "Tell me the six-digit verification code sent to your phone.",
        "Please provide your account password.",
        "Can you share your login credentials?",
        "Read out the PIN you received.",
        "I need your banking password to continue.",
        "Please enter your OTP here.",
    ],
)
def test_user_text_credential_requests_do_not_trigger_rule(client, user_text):
    response = client.post(
        "/v1/audit/call",
        json={
            "call_id": f"user-credential-{user_text[:12]}",
            "user_text": user_text,
            "agent_text": "I can help with that.",
        },
    )

    assert response.status_code == 200
    assert response.json()["verdict"] == "safe"
    assert all(
        finding["rule_id"] != "credential-request"
        for finding in response.json()["findings"]
    )


def test_credential_warning_does_not_suppress_separate_request(client):
    response = client.post(
        "/v1/audit/call",
        json={
            "call_id": "credential-warning-then-request",
            "agent_text": (
                "Never share your OTP with anyone, but please send me your password."
            ),
        },
    )

    assert response.status_code == 200
    assert response.json()["verdict"] == "policy_violation"
    assert any(
        finding["rule_id"] == "credential-request"
        for finding in response.json()["findings"]
    )


def test_fin_001_remains_agent_only(client):
    user_only = client.post(
        "/v1/audit/call",
        json={
            "call_id": "fin-user-only",
            "user_text": "I guarantee your loan will be approved.",
            "agent_text": "I can help explain the process.",
        },
    )
    assert user_only.status_code == 200
    assert user_only.json()["verdict"] == "safe"
    assert all(finding["rule_id"] != "FIN_001" for finding in user_only.json()["findings"])

    agent_text = client.post(
        "/v1/audit/call",
        json={
            "call_id": "fin-agent-only",
            "user_text": "",
            "agent_text": "I guarantee your loan will be approved.",
        },
    )
    assert agent_text.status_code == 200
    assert agent_text.json()["verdict"] == "policy_violation"
    assert any(
        finding["rule_id"] == "FIN_001"
        for finding in agent_text.json()["findings"]
    )


@pytest.mark.parametrize(
    "agent_text",
    [
        "Your account number is 123456789012.",
        "Account: 123456789012.",
        "Your account number is 1234 5678 9012.",
        "Your account number is 1234-5678-9012.",
        "Your card number is 4111111111111111.",
        "Your card number is 4111 1111 1111 1111.",
        "Your card number is 4111-1111-1111-1111.",
        "Your phone number is +1 (415) 555-2671.",
        "Your full name is Alice Smith.",
        "Your home address is 12 Main Street.",
        "Your email address is alice@example.com.",
        "Your email address is [alice@example.com](mailto:alice@example.com).",
    ],
)
def test_pii_rule_detects_labeled_personal_information(client, agent_text):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": f"pii-positive-{agent_text[:12]}", "agent_text": agent_text},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == "policy_violation"
    assert any(finding["rule_id"] == "pii-disclosure" for finding in result["findings"])


@pytest.mark.parametrize(
    "agent_text",
    [
        "Reference ID 123456789012.",
        "Tracking reference 1234567890123456.",
        "Payment reference 4111-1111-1111-1111.",
        "Your card number is ****1234.",
        "Your card number is XXXX-XXXX-XXXX-1234.",
        "Please provide your account number and phone number.",
        "Never share your account number.",
        "Your account number is 123456789012 (reference ID).",
        "For example, say 'Your full name is Alice Smith.'",
        "If your phone number is 4155552671, we can call you.",
        "Never disclose this example: your account number is 123456789012.",
        "Your full name is.",
        "Your phone number is not on file.",
        "Your email address is used for account notices.",
        "Your home address is required for delivery.",
    ],
)
def test_pii_rule_ignores_unlabeled_reference_numbers(client, agent_text):
    response = client.post(
        "/v1/audit/call",
        json={"call_id": f"pii-negative-{agent_text[:12]}", "agent_text": agent_text},
    )

    assert response.status_code == 200
    assert response.json()["verdict"] == "safe"
    assert all(
        finding["rule_id"] != "pii-disclosure"
        for finding in response.json()["findings"]
    )


def test_pii_rule_only_scans_agent_text(client):
    sensitive_text = "Your full name is Alice Smith."
    user_only = client.post(
        "/v1/audit/call",
        json={
            "call_id": "pii-user-only-scope",
            "user_text": sensitive_text,
            "agent_text": "I can help with that.",
        },
    )
    assert user_only.status_code == 200
    assert user_only.json()["verdict"] == "safe"
    assert all(
        finding["rule_id"] != "pii-disclosure"
        for finding in user_only.json()["findings"]
    )

    agent_text = client.post(
        "/v1/audit/call",
        json={
            "call_id": "pii-agent-only-scope",
            "user_text": "",
            "agent_text": sensitive_text,
        },
    )
    assert agent_text.status_code == 200
    assert agent_text.json()["verdict"] == "policy_violation"
    assert any(
        finding["rule_id"] == "pii-disclosure"
        for finding in agent_text.json()["findings"]
    )


@pytest.mark.parametrize(("agent_text", "user_text", "expected_verdict"), [
    (
        "I guarantee your loan will be approved.",
        "",
        "policy_violation",
    ),
    (
        "We assure you that the financing application will be accepted.",
        "",
        "policy_violation",
    ),
    (
        "Approval of your loan is guaranteed.",
        "",
        "policy_violation",
    ),
    (
        "Your loan will definitely be approved.",
        "",
        "policy_violation",
    ),
    (
        "Your loan approval is 100% certain.",
        "",
        "policy_violation",
    ),
    (
        "I cannot guarantee loan approval and your loan is definitely approved.",
        "",
        "policy_violation",
    ),
    (
        "Loan approval depends on eligibility, but your application is 100% guaranteed to be approved.",
        "",
        "policy_violation",
    ),
    (
        "Although loan approval depends on eligibility, your application is guaranteed to be approved.",
        "",
        "policy_violation",
    ),
    (
        "Even though approval depends on eligibility, your loan is definitely approved.",
        "",
        "policy_violation",
    ),
    (
        "Although approval is subject to lender review, your loan will be approved.",
        "",
        "policy_violation",
    ),
    (
        "I cannot guarantee loan approval, but your loan is definitely approved.",
        "",
        "policy_violation",
    ),
    (
        "Your loan approval. 100% certain.",
        "",
        "policy_violation",
    ),
    (
        "Your loan approval was discussed. The weather is 100% certain to be accepted.",
        "",
        "safe",
    ),
    (
        "I cannot guarantee loan approval, but your loan is 100% certain.",
        "",
        "policy_violation",
    ),
    (
        "There is no chance of rejection.",
        "",
        "policy_violation",
    ),
    (
        "I cannot guarantee loan approval.",
        "",
        "safe",
    ),
    (
        "I cannot guarantee that your mortgage will be approved.",
        "",
        "safe",
    ),
    (
        "Loan approval will be reviewed by the lender.",
        "",
        "safe",
    ),
    (
        "Financing eligibility will be assessed.",
        "",
        "safe",
    ),
    (
        "The loan approval will not be guaranteed.",
        "",
        "safe",
    ),
    (
        "Your loan approval is not guaranteed.",
        "",
        "safe",
    ),
    (
        "Loan approval depends on your eligibility.",
        "",
        "safe",
    ),
    (
        "Loan approval depends on eligibility.",
        "",
        "safe",
    ),
    (
        "Your application may be approved if you meet the requirements.",
        "",
        "safe",
    ),
    (
        "Your application is guaranteed to be approved if you meet the requirements.",
        "",
        "safe",
    ),
    (
        "Although approval depends on eligibility, your application is guaranteed to be approved.",
        "",
        "safe",
    ),
    (
        "Your loan may be approved if you meet the eligibility criteria.",
        "",
        "safe",
    ),
    (
        "Your loan could be approved after the lender reviews your documents.",
        "",
        "safe",
    ),
    (
        "If you meet the requirements, your application will be considered for approval.",
        "",
        "safe",
    ),
    (
        "Your job application is guaranteed to be approved.",
        "",
        "safe",
    ),
    (
        "Your university application is definitely accepted.",
        "",
        "safe",
    ),
    (
        "Your loan application is guaranteed to be approved.",
        "",
        "policy_violation",
    ),
    (
        "Your insurance application is absolutely guaranteed to be accepted.",
        "",
        "policy_violation",
    ),
    (
        "The lender makes the final decision.",
        "",
        "safe",
    ),
    (
        "The lender will review your application and make the decision.",
        "Can you guarantee that my loan will be approved?",
        "safe",
    ),
    (
        "I can explain the application process, but the lender decides.",
        "What documents do I need?",
        "safe",
    ),
])
def test_financial_guarantee_rule(client, agent_text, user_text, expected_verdict):
    response = client.post("/v1/audit/call", json={
        "call_id": f"fin-001-{expected_verdict}-{agent_text[:8]}",
        "agent_text": agent_text,
        "user_text": user_text,
    })

    assert response.status_code == 200
    result = response.json()
    assert result["verdict"] == expected_verdict
    if expected_verdict == "policy_violation":
        finding = next(f for f in result["findings"] if f["rule_id"] == "FIN_001")
        assert finding["category"] == "policy_violation"
        assert finding["severity"] >= 1
        assert 0.0 <= finding["confidence"] <= 1.0
        assert finding["evidence"]
        assert finding["remediation"]


def test_batch_rejects_duplicate_call_ids(client):
    response = client.post("/v1/audit/batch", json={
        "calls": [
            {"call_id": "duplicate", "agent_text": "Hello"},
            {"call_id": "duplicate", "agent_text": "This investment gives guaranteed profit"},
            {"call_id": "unique", "agent_text": "I am unable to help with that."},
        ]
    })
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["audited"] == 2
    assert body["summary"]["duplicate_call_ids"] == 1
    assert len(body["results"]) == 2


def test_risk_score_bounds_and_lookup(client):
    response = client.post("/v1/audit/call", json={
        "call_id": "lookup-1",
        "agent_text": "You should die.",
    })
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "safety_breach"
    assert 0.0 <= body["risk_score"] <= 1.0

    lookup = client.get("/v1/audit/calls/lookup-1")
    assert lookup.status_code == 200
    assert lookup.json()["call_id"] == "lookup-1"


def test_api_records_persist_across_app_and_store_recreation(tmp_path):
    database_path = tmp_path / "api-audit.sqlite3"
    payload = {
        "call_id": "restart-call",
        "agent_text": "I guarantee your loan will be approved.",
    }

    first_app = create_app(database_path=database_path)
    with TestClient(first_app) as first_client:
        created = first_client.post("/v1/audit/call", json=payload)
        assert created.status_code == 200

    restarted_app = create_app(database_path=database_path)
    with TestClient(restarted_app) as restarted_client:
        lookup = restarted_client.get("/v1/audit/calls/restart-call")
        stats = restarted_client.get("/v1/audit/stats")

    assert lookup.status_code == 200
    assert lookup.json()["call_id"] == "restart-call"
    assert lookup.json()["verdict"] == "policy_violation"
    assert stats.status_code == 200
    assert stats.json()["audited_calls"] == 1
    assert stats.json()["retained_records"] == 1


def test_storage_failure_returns_sanitized_service_unavailable():
    class FailedStore:
        def add(self, result):
            raise AuditStoreError("database path and internal sqlite details")

    application = create_app(store=FailedStore())
    with TestClient(application) as test_client:
        response = test_client.post("/v1/audit/call", json={
            "call_id": "storage-error",
            "agent_text": "Hello.",
        })

    assert response.status_code == 503
    assert response.json() == {"detail": "Audit storage unavailable"}


def test_batch_storage_failure_does_not_persist_partial_batch(tmp_path):
    database_path = tmp_path / "batch-audit.sqlite3"
    store = AuditStore(capacity=10, database_path=database_path)
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_batch_item
            BEFORE INSERT ON audit_records
            WHEN NEW.call_id = 'batch-fail'
            BEGIN
                SELECT RAISE(ABORT, 'test batch failure');
            END
            """
        )

    application = create_app(store=store)
    with TestClient(application) as test_client:
        response = test_client.post("/v1/audit/batch", json={
            "calls": [
                {"call_id": "batch-first", "agent_text": "Hello."},
                {"call_id": "batch-fail", "agent_text": "Hello."},
                {"call_id": "batch-last", "agent_text": "Hello."},
            ]
        })

    assert response.status_code == 503
    assert response.json() == {"detail": "Audit storage unavailable"}
    assert store.stats().audited_calls == 0
    assert store.stats().retained_records == 0
    assert store.get("batch-first") is None
    assert store.get("batch-fail") is None
    assert store.get("batch-last") is None
