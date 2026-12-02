"""Tests for the logon session correlator."""

from __future__ import annotations

import json

from adap.telemetry.sessions import SessionCorrelator, read_events, record_from_mapping


def _write_events(path, records) -> None:
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")


def test_records_are_parsed_from_mappings() -> None:
    record = record_from_mapping(
        {
            "event_id": 4624,
            "timestamp": "2026-09-27T08:15:03",
            "computer": "WEB01.lab.local",
            "target_user": "bob",
            "logon_id": "0x3e7",
            "logon_type": 3,
        }
    )
    assert record.event_id == 4624
    assert record.computer == "WEB01.lab.local"
    assert record.target_user == "bob"
    assert record.logon_id == "0x3e7"
    assert record.logon_type == 3


def test_events_are_read_from_jsonl(tmp_path) -> None:
    target = tmp_path / "events.jsonl"
    _write_events(
        target,
        [
            {"event_id": 4624, "timestamp": "2026-09-27T08:15:03", "logon_id": "0x1"},
            {"event_id": 4634, "timestamp": "2026-09-27T08:40:00", "logon_id": "0x1"},
        ],
    )
    records = list(read_events(target))
    assert len(records) == 2
    assert records[0].event_id == 4624


def test_events_are_read_from_csv(tmp_path) -> None:
    target = tmp_path / "events.csv"
    target.write_text(
        "event_id,timestamp,computer,target_user,logon_id\n"
        "4624,2026-09-27 08:15:03,WEB01.lab.local,bob,0x3e7\n",
        encoding="utf-8",
    )
    records = list(read_events(target))
    assert len(records) == 1
    assert records[0].target_user == "bob"


def test_sessions_are_grouped_by_logon_id(demo_events) -> None:
    correlator = SessionCorrelator(demo_events)
    sessions = correlator.build()
    assert len(sessions) == 3
    assert "0x3e7" in sessions
    assert sessions["0x3e7"].user == "bob"
    assert sessions["0x3e7"].computer == "WEB01.lab.local"


def test_processes_are_attached_to_the_session(demo_events) -> None:
    correlator = SessionCorrelator(demo_events)
    sessions = correlator.build()
    processes = sessions["0x3e7"].processes
    assert any("mimikatz" in process for process in processes)


def test_the_process_tree_is_built(demo_events) -> None:
    correlator = SessionCorrelator(demo_events)
    sessions = correlator.build()
    tree = sessions["0x3e7"].process_tree
    assert tree
    assert any(item["creator_process_name"].endswith("cmd.exe") for item in tree)


def test_the_session_duration_is_computed(demo_events) -> None:
    correlator = SessionCorrelator(demo_events)
    sessions = correlator.build()
    assert sessions["0x3e7"].duration_seconds == 1497.0


def test_credential_tooling_is_anomalous(demo_events) -> None:
    correlator = SessionCorrelator(demo_events)
    correlator.build()
    kinds = {anomaly.kind for anomaly in correlator.anomalies}
    assert "credential_tool_execution" in kinds


def test_the_report_contains_sessions_and_anomalies(demo_events) -> None:
    correlator = SessionCorrelator(demo_events)
    correlator.build()
    report = correlator.report()
    assert report["session_count"] == 3
    assert report["event_count"] == len(demo_events)
    assert report["sessions"]
    assert isinstance(report["anomalies"], list)


def test_failed_logons_are_anomalous(demo_events) -> None:
    correlator = SessionCorrelator(demo_events)
    correlator.build()
    kinds = {anomaly.kind for anomaly in correlator.anomalies}
    assert "failed_logon" in kinds
