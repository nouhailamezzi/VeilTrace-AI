"""Narrow JSON protocol for the browser-local VeilTrace Python worker."""

from __future__ import annotations

import json
import os
from collections import Counter
from typing import Any

from cybersecurity.detection_engine import detect
from data_engineering.apache_parser import parse_line as parse_apache
from data_engineering.common import calculate_relative_times
from data_engineering.linux_parser import parse_line as parse_linux
from data_engineering.openssh_parser import parse_line as parse_openssh
from privacy import (
    Pseudonymizer,
    build_cloud_payload,
    sanitize_alert,
    sanitize_event,
    validate_cloud_payload,
)
from privacy.pii_detector import detect_text, scan_sensitive
from privacy.privacy_filter import has_sensitive_content, validate_alert


MAX_REQUEST_BYTES = 1_000_000
MAX_RESPONSE_BYTES = 2_500_000
MAX_LOG_LINES = 5_000
MAX_LOG_LINE_CHARS = 16_384
MAX_EVENTS = 5_000
MAX_CONTEXTS = 64
DEMO_CONTEXT_TAG = "A5D3C0DE"
_INVESTIGATION_CONTEXTS: dict[str, Pseudonymizer] = {}

_PARSERS = {
    "OpenSSH": parse_openssh,
    "Linux": parse_linux,
    "Apache": parse_apache,
}


class _RequestError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Unsupported JSON constant: {value}")


def _require_record(
    value: Any,
    label: str,
    required_keys: set[str],
    optional_keys: set[str] | None = None,
) -> dict[str, Any]:
    optional_keys = optional_keys or set()
    if not isinstance(value, dict):
        raise _RequestError("securityRuntime/invalid-input", f"{label} must be an object.")
    keys = set(value)
    if not required_keys.issubset(keys) or keys.difference(
        required_keys.union(optional_keys)
    ):
        raise _RequestError(
            "securityRuntime/invalid-input",
            f"{label} contains missing or unsupported fields.",
        )
    return value


def _serialized_size(value: Any) -> int:
    try:
        return len(
            json.dumps(
                value,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )
    except (TypeError, ValueError):
        raise _RequestError(
            "securityRuntime/invalid-input",
            "Input must contain finite JSON-compatible data.",
        ) from None


def _check_size(value: Any) -> None:
    if _serialized_size(value) > MAX_REQUEST_BYTES:
        raise _RequestError(
            "securityRuntime/input-too-large",
            "Request exceeds the local processing size limit.",
        )


def _parse_logs(request: dict[str, Any]) -> dict[str, Any]:
    record = _require_record(
        request, "Parse request", {"source", "lines"}
    )
    source = record["source"]
    lines = record["lines"]
    parser = _PARSERS.get(source) if isinstance(source, str) else None
    if parser is None:
        raise _RequestError(
            "securityRuntime/invalid-source",
            "Select a supported local log source.",
        )
    if not isinstance(lines, list) or len(lines) > MAX_LOG_LINES:
        raise _RequestError(
            "securityRuntime/invalid-input",
            "Lines must be a bounded array of text records.",
        )
    if any(not isinstance(line, str) for line in lines):
        raise _RequestError(
            "securityRuntime/invalid-input",
            "Each log line must be text.",
        )
    if any(len(line) > MAX_LOG_LINE_CHARS for line in lines):
        raise _RequestError(
            "securityRuntime/input-too-large",
            "A log line exceeds the local processing size limit.",
        )
    _check_size(lines)

    events = [parser(line, index) for index, line in enumerate(lines, start=1)]
    calculate_relative_times(events)
    return {"events": events, "eventCount": len(events)}


def _detect_events(request: dict[str, Any]) -> dict[str, Any]:
    record = _require_record(request, "Detection request", {"events"})
    events = record["events"]
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise _RequestError(
            "securityRuntime/invalid-input",
            "Events must be a bounded array.",
        )
    _check_size(events)
    result = detect(events)
    return {
        "alerts": result.alerts,
        "malformedEventCount": result.malformed_event_count,
    }


def _sanitize_event(request: dict[str, Any]) -> dict[str, Any]:
    record = _require_record(
        request,
        "Sanitization request",
        {"event"},
        {"contextTag"},
    )
    context = _get_context(record.get("contextTag"))
    return {"event": sanitize_event(record["event"], context)}


def _get_context(context_tag: Any) -> Pseudonymizer:
    if context_tag is None:
        return Pseudonymizer()
    if not isinstance(context_tag, str):
        raise _RequestError(
            "securityRuntime/invalid-context",
            "An investigation context identifier is invalid.",
        )
    context = _INVESTIGATION_CONTEXTS.get(context_tag)
    if context is None:
        if len(_INVESTIGATION_CONTEXTS) >= MAX_CONTEXTS:
            raise _RequestError(
                "securityRuntime/context-limit",
                "Clear completed investigation privacy contexts before continuing.",
            )
        context = Pseudonymizer(context_tag=context_tag)
        _INVESTIGATION_CONTEXTS[context_tag] = context
    return context


def _sanitize_records(request: dict[str, Any]) -> dict[str, Any]:
    record = _require_record(
        request,
        "Sanitization request",
        {"events", "alerts", "contextTag"},
    )
    events = record["events"]
    alerts = record["alerts"]
    if (
        not isinstance(events, list)
        or not isinstance(alerts, list)
        or len(events) > MAX_EVENTS
        or len(alerts) > MAX_EVENTS
    ):
        raise _RequestError(
            "securityRuntime/invalid-input",
            "Selected security records exceed the local processing limits.",
        )
    _check_size({"events": events, "alerts": alerts})
    context = _get_context(record["contextTag"])
    return {
        "events": [sanitize_event(event, context) for event in events],
        "alerts": [sanitize_alert(alert, context) for alert in alerts],
    }


def _prepare_cloud_payload_locally(request: dict[str, Any]) -> dict[str, Any]:
    record = _require_record(
        request,
        "Cloud privacy preparation request",
        {"alert", "events", "contextTag"},
    )
    alert = record["alert"]
    events = record["events"]
    if not isinstance(events, list) or not events or len(events) > MAX_EVENTS:
        raise _RequestError(
            "securityRuntime/invalid-evidence",
            "Cloud privacy preparation requires bounded supporting events.",
        )
    _check_size({"alert": alert, "events": events})
    validate_alert(alert)
    if alert["category"] != "security":
        raise _RequestError(
            "securityRuntime/invalid-evidence",
            "Only deterministic security alerts can be prepared for cloud analysis.",
        )

    events_by_id: dict[str, dict[str, Any]] = {}
    for event in events:
        if not isinstance(event, dict) or not isinstance(event.get("event_id"), str):
            raise _RequestError(
                "securityRuntime/invalid-evidence",
                "Supporting events must have normalized evidence identifiers.",
            )
        event_id = event["event_id"]
        if event_id in events_by_id:
            raise _RequestError(
                "securityRuntime/invalid-evidence",
                "Supporting evidence identifiers must be unique.",
            )
        events_by_id[event_id] = event

    evidence_ids = alert["evidence_event_ids"]
    if (
        not evidence_ids
        or len(set(evidence_ids)) != len(evidence_ids)
        or set(events_by_id) != set(evidence_ids)
    ):
        raise _RequestError(
            "securityRuntime/invalid-evidence",
            "Every alert evidence reference must resolve to exactly one local event.",
        )

    context = _get_context(record["contextTag"])
    original_records = {"events": events, "alert": alert}
    detected = scan_sensitive(original_records)
    sanitized_events = [sanitize_event(event, context) for event in events]
    sanitized_alert = sanitize_alert(alert, context)
    sanitized_records = {
        "events": sanitized_events,
        "alert": sanitized_alert,
    }
    remaining = scan_sensitive(sanitized_records, allow_pseudonyms=True)
    if has_sensitive_content(sanitized_records) or remaining:
        raise _RequestError(
            "securityRuntime/privacy-validation-failed",
            "Sensitive content remained after local privacy processing.",
        )

    relative_time = _relative_time_for_alert(alert, events_by_id)
    payload = build_cloud_payload(
        alert,
        authorized=True,
        context=context,
        relative_time=relative_time,
    )
    validate_cloud_payload(payload)

    detected_by_category = Counter(match.kind for match in detected)
    remaining_by_category = Counter(match.kind for match in remaining)
    protected_by_category = {
        category: count - remaining_by_category.get(category, 0)
        for category, count in sorted(detected_by_category.items())
        if count > remaining_by_category.get(category, 0)
    }
    original_size = _serialized_size(original_records)
    sanitized_size = _serialized_size(sanitized_records)
    return {
        "payload": payload,
        "privacyStatistics": {
            "detectedCategories": dict(sorted(detected_by_category.items())),
            "protectedCategories": protected_by_category,
            "detectedValueCount": len(detected),
            "protectedValueCount": len(detected) - len(remaining),
            "remainingSensitiveValueCount": len(remaining),
            "validationOutcome": {
                "eventContracts": "passed",
                "sanitization": "passed",
                "cloudPayloadV1": "passed",
            },
            "originalSelectionBytes": original_size,
            "sanitizedSelectionBytes": sanitized_size,
            "cloudPayloadBytes": _serialized_size(payload),
        },
        "localEvidenceReferences": {
            "alertId": alert["alert_id"],
            "eventIds": list(evidence_ids),
        },
        "validated": True,
        "localOnly": True,
    }


def _clear_context(request: dict[str, Any]) -> dict[str, Any]:
    record = _require_record(request, "Clear context request", {"contextTag"})
    context_tag = record["contextTag"]
    if not isinstance(context_tag, str):
        raise _RequestError(
            "securityRuntime/invalid-context",
            "An investigation context identifier is invalid.",
        )
    return {"cleared": _INVESTIGATION_CONTEXTS.pop(context_tag, None) is not None}


def _relative_time_for_alert(
    alert: dict[str, Any], events_by_id: dict[str, dict[str, Any]]
) -> dict[str, Any] | None:
    evidence = [
        events_by_id[event_id]
        for event_id in alert["evidence_event_ids"]
        if event_id in events_by_id
    ]
    if not evidence:
        return None
    relative = evidence[-1].get("metadata", {}).get("relative_time")
    if not isinstance(relative, dict):
        return None
    result = {
        key: relative.get(key)
        for key in (
            "elapsed_seconds",
            "delta_from_previous_seconds",
            "basis",
        )
        if key in relative
    }
    if result.get("elapsed_seconds") is None and result.get(
        "delta_from_previous_seconds"
    ) is None:
        return None
    return result


def _contract_keys(contract_name: str) -> set[str]:
    module_directory = os.path.dirname(__file__)
    contract_path = os.path.join(module_directory, "contracts", contract_name)
    if not os.path.isfile(contract_path):
        contract_path = os.path.abspath(
            os.path.join(module_directory, "..", "..", "contracts", contract_name)
        )
    try:
        with open(contract_path, "r", encoding="utf-8") as contract_file:
            contract = json.load(contract_file)
    except (OSError, json.JSONDecodeError):
        raise _RequestError(
            "securityRuntime/contract-unavailable",
            "A required local data contract could not be loaded.",
        ) from None
    required = contract.get("required")
    if not isinstance(required, list) or not all(
        isinstance(key, str) for key in required
    ):
        raise _RequestError(
            "securityRuntime/contract-invalid",
            "A required local data contract is malformed.",
        )
    return set(required)


def _run_synthetic_parity(request: dict[str, Any]) -> dict[str, Any]:
    record = _require_record(request, "Parity request", {"fixture"})
    fixture = record["fixture"]
    _check_size(fixture)
    fixture = _require_record(
        fixture,
        "Synthetic fixture",
        {
            "fixture_version",
            "parser_cases",
            "detection",
            "privacy",
            "cloud_payload",
        },
    )
    if fixture["fixture_version"] != "1":
        raise _RequestError(
            "securityRuntime/unsupported-fixture",
            "Only integration fixture version 1 is supported.",
        )

    parser_cases = fixture["parser_cases"]
    if not isinstance(parser_cases, list):
        raise _RequestError(
            "securityRuntime/invalid-fixture",
            "Synthetic parser cases must be an array.",
        )
    parser_by_source = {
        "OpenSSH": parse_openssh,
        "Linux": parse_linux,
        "Apache": parse_apache,
    }
    event_keys = _contract_keys("event-v1.json")
    parser_results = []
    for index, case in enumerate(parser_cases, start=1):
        case = _require_record(
            case,
            "Parser case",
            {"source", "raw_line", "expected_event"},
        )
        parser = parser_by_source.get(case["source"])
        if parser is None or not isinstance(case["raw_line"], str):
            raise _RequestError(
                "securityRuntime/invalid-fixture",
                "A synthetic parser case is invalid.",
            )
        parsed = parser(case["raw_line"], index)
        parser_results.append(
            parsed == case["expected_event"]
            and set(parsed) == event_keys
            and set(case["expected_event"]) == event_keys
        )

    detection = _require_record(
        fixture["detection"],
        "Detection fixture",
        {"input_events", "expected_alerts"},
        {"malformed_event_count"},
    )
    if (
        not isinstance(detection["input_events"], list)
        or not isinstance(detection["expected_alerts"], list)
        or len(detection["input_events"]) > MAX_EVENTS
        or detection.get("malformed_event_count", 0) != 0
    ):
        raise _RequestError(
            "securityRuntime/invalid-fixture",
            "Synthetic detection data is invalid.",
        )
    detection_result = detect(detection["input_events"])
    alert_keys = _contract_keys("alert-v1.json")
    alerts_match = (
        detection_result.alerts == detection["expected_alerts"]
        and all(set(alert) == alert_keys for alert in detection_result.alerts)
        and detection_result.malformed_event_count == 0
    )

    privacy = _require_record(
        fixture["privacy"],
        "Privacy fixture",
        {"input_event", "expected_sanitized_event"},
    )
    sanitized = sanitize_event(
        privacy["input_event"],
        Pseudonymizer(context_tag=DEMO_CONTEXT_TAG),
    )
    privacy_match = sanitized == privacy["expected_sanitized_event"]

    cloud_fixture = _require_record(
        fixture["cloud_payload"],
        "Cloud payload fixture",
        {"accepted_payloads"},
        {"rejections"},
    )
    expected_payloads = cloud_fixture["accepted_payloads"]
    if not isinstance(expected_payloads, list) or (
        "rejections" in cloud_fixture
        and not isinstance(cloud_fixture["rejections"], list)
    ):
        raise _RequestError(
            "securityRuntime/invalid-fixture",
            "Synthetic cloud payload examples are invalid.",
        )
    events_by_id = {
        event["event_id"]: event
        for event in detection["input_events"]
        if isinstance(event, dict) and isinstance(event.get("event_id"), str)
    }
    cloud_context = Pseudonymizer(context_tag=DEMO_CONTEXT_TAG)
    cloud_payloads = []
    for alert in detection_result.alerts:
        if alert["category"] != "security":
            continue
        payload = build_cloud_payload(
            alert,
            authorized=True,
            context=cloud_context,
            relative_time=_relative_time_for_alert(alert, events_by_id),
        )
        validate_cloud_payload(payload)
        cloud_payloads.append(payload)

    cloud_keys = _contract_keys("cloud-payload-v1.json")
    cloud_match = (
        cloud_payloads == expected_payloads
        and all(set(payload) == cloud_keys for payload in cloud_payloads)
    )
    checks = [
        {
            "name": "parser-and-normalized-event-parity",
            "passed": all(parser_results) and len(parser_results) == 3,
            "count": sum(parser_results),
            "total": len(parser_results),
        },
        {
            "name": "deterministic-detection-parity",
            "passed": alerts_match,
            "count": len(detection_result.alerts),
            "total": len(detection["expected_alerts"]),
        },
        {
            "name": "privacy-sanitization-parity",
            "passed": privacy_match,
            "count": int(privacy_match),
            "total": 1,
        },
        {
            "name": "cloud-payload-construction-and-validation",
            "passed": cloud_match,
            "count": len(cloud_payloads),
            "total": len(expected_payloads),
        },
    ]
    return {
        "ok": all(check["passed"] for check in checks),
        "checks": checks,
        "summary": {
            "parserCases": len(parser_cases),
            "eventsAnalyzed": len(detection["input_events"]),
            "alertsProduced": len(detection_result.alerts),
            "cloudPayloadsBuiltAndValidated": len(cloud_payloads),
        },
    }


def _screen_report_text(request: dict[str, Any]) -> dict[str, Any]:
    record = _require_record(request, "Report privacy check", {"texts"})
    texts = record["texts"]
    if (
        not isinstance(texts, list)
        or len(texts) > 2000
        or any(not isinstance(text, str) or len(text) > MAX_LOG_LINE_CHARS for text in texts)
    ):
        raise _RequestError("securityRuntime/invalid-input", "Invalid report text.")
    return {"safe": not any(detect_text(text) for text in texts)}


def _dispatch(request: Any) -> dict[str, Any]:
    record = _require_record(
        request,
        "Worker request",
        {"operation"},
        {
            "source",
            "lines",
            "events",
            "alerts",
            "event",
            "contextTag",
            "alert",
            "relativeTime",
            "events",
            "fixture",
            "texts",
        },
    )
    operation = record["operation"]
    operation_data = {
        key: value for key, value in record.items() if key != "operation"
    }
    if operation == "parse_logs":
        return _parse_logs(operation_data)
    if operation == "detect":
        return _detect_events(operation_data)
    if operation == "sanitize_event":
        return _sanitize_event(operation_data)
    if operation == "screen_report_text":
        return _screen_report_text(operation_data)
    if operation == "sanitize_records":
        return _sanitize_records(operation_data)
    if operation == "clear_context":
        return _clear_context(operation_data)
    if operation == "build_cloud_payload_locally":
        payload_request = _require_record(
            record,
            "Cloud payload request",
            {"operation", "alert"},
            {"relativeTime", "contextTag"},
        )
        context = _get_context(payload_request.get("contextTag"))
        payload = build_cloud_payload(
            payload_request["alert"],
            authorized=True,
            context=context,
            relative_time=payload_request.get("relativeTime"),
        )
        validate_cloud_payload(payload)
        return {"payload": payload, "validated": True, "localOnly": True}
    if operation == "prepare_cloud_payload_locally":
        return _prepare_cloud_payload_locally(operation_data)
    if operation == "run_synthetic_parity":
        return _run_synthetic_parity(operation_data)
    raise _RequestError(
        "securityRuntime/unsupported-operation",
        "The requested local security operation is not supported.",
    )


def handle_request_json(request_json: str) -> str:
    """Return one bounded JSON response for a fixed, non-evaluating operation."""
    try:
        if not isinstance(request_json, str):
            raise _RequestError(
                "securityRuntime/invalid-input",
                "Worker request must be JSON text.",
            )
        if len(request_json.encode("utf-8")) > MAX_REQUEST_BYTES:
            raise _RequestError(
                "securityRuntime/input-too-large",
                "Request exceeds the local processing size limit.",
            )
        request = json.loads(
            request_json,
            parse_constant=_reject_json_constant,
        )
        result = _dispatch(request)
        response = {"ok": True, "result": result}
    except _RequestError as error:
        response = {
            "ok": False,
            "error": {"code": error.code, "message": error.message},
        }
    except (TypeError, ValueError, KeyError):
        response = {
            "ok": False,
            "error": {
                "code": "securityRuntime/invalid-input",
                "message": "Local security input failed validation.",
            },
        }
    except Exception:
        response = {
            "ok": False,
            "error": {
                "code": "securityRuntime/operation-failed",
                "message": "Local Python security operation failed.",
            },
        }
    serialized_response = json.dumps(
        response,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )
    if len(serialized_response.encode("utf-8")) > MAX_RESPONSE_BYTES:
        serialized_response = json.dumps(
            {
                "ok": False,
                "error": {
                    "code": "securityRuntime/output-too-large",
                    "message": "Local security output exceeds the response size limit.",
                },
            },
            separators=(",", ":"),
        )
    return serialized_response
