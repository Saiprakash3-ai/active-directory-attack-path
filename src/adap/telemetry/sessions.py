"""Windows security event correlation.

A lightweight, transparent implementation of the logon-session partitioning
idea from HADES: authentication events are grouped into sessions, sessions are
linked to hosts and users, and process events are attached to the session that
created them. This is a prototype, not a reproduction of HADES.
"""

from __future__ import annotations

import csv
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "EVENT_IDS",
    "Anomaly",
    "EventRecord",
    "LogonSession",
    "SessionCorrelator",
]

EVENT_IDS = {
    4624: "logon_success",
    4625: "logon_failure",
    4634: "logoff",
    4648: "explicit_credential",
    4672: "special_privileges",
    4688: "process_created",
    4768: "kerberos_tgt",
    4769: "kerberos_service_ticket",
    4771: "kerberos_preauth_failed",
    4776: "ntlm_authentication",
    5140: "network_share_access",
    5145: "network_share_detail",
}

_LOGON_TYPE_MAP = {
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    7: "unlock",
    8: "network_cleartext",
    9: "new_credentials",
    10: "remote_interactive",
    11: "cached_interactive",
}

_ACCOUNT_PATTERN = re.compile(r"(?P<sid>S-1-\d+(?:-\d+)+)")
_LOGON_ID_PATTERN = re.compile(r"Logon ID:\s*(0x[0-9a-fA-F]+|\d+)")


@dataclass(slots=True)
class EventRecord:
    """Normalised security event."""

    event_id: int
    timestamp: datetime
    computer: str = ""
    subject_user: str = ""
    subject_domain: str = ""
    target_user: str = ""
    target_domain: str = ""
    logon_id: str = ""
    process_id: str = ""
    creator_process_id: str = ""
    process_name: str = ""
    creator_process_name: str = ""
    logon_type: int = 0
    ip_address: str = ""
    service_name: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def category(self) -> str:
        return EVENT_IDS.get(self.event_id, "unknown")

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "category": self.category,
            "timestamp": self.timestamp.isoformat(),
            "computer": self.computer,
            "subject_user": self.subject_user,
            "subject_domain": self.subject_domain,
            "target_user": self.target_user,
            "target_domain": self.target_domain,
            "logon_id": self.logon_id,
            "process_id": self.process_id,
            "creator_process_id": self.creator_process_id,
            "process_name": self.process_name,
            "creator_process_name": self.creator_process_name,
            "logon_type": self.logon_type,
            "ip_address": self.ip_address,
            "service_name": self.service_name,
        }


@dataclass(slots=True)
class LogonSession:
    """One correlated logon session."""

    session_id: str
    user: str = ""
    domain: str = ""
    computer: str = ""
    logon_type: int = 0
    started_at: datetime | None = None
    ended_at: datetime | None = None
    processes: list[str] = field(default_factory=list)
    process_tree: list[dict[str, str]] = field(default_factory=list)
    source_ips: set[str] = field(default_factory=set)
    event_ids: list[int] = field(default_factory=list)

    @property
    def duration_seconds(self) -> float | None:
        if self.started_at and self.ended_at:
            return (self.ended_at - self.started_at).total_seconds()
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "user": self.user,
            "domain": self.domain,
            "computer": self.computer,
            "logon_type": self.logon_type,
            "logon_type_name": _LOGON_TYPE_MAP.get(self.logon_type, "unknown"),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "duration_seconds": self.duration_seconds,
            "processes": list(self.processes),
            "process_tree": list(self.process_tree),
            "source_ips": sorted(self.source_ips),
            "event_ids": list(self.event_ids),
        }


@dataclass(slots=True)
class Anomaly:
    """A detection raised from the correlated timeline."""

    kind: str
    severity: str
    message: str
    session_id: str = ""
    computer: str = ""
    user: str = ""
    timestamp: datetime | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "message": self.message,
            "session_id": self.session_id,
            "computer": self.computer,
            "user": self.user,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "details": self.details,
        }


class SessionCorrelator:
    """Correlates authentication events into sessions and flags anomalies."""

    def __init__(self, records: Iterable[EventRecord | dict[str, Any]]) -> None:
        self.records = [
            record if isinstance(record, EventRecord) else record_from_mapping(record)
            for record in records
        ]
        self.sessions: dict[str, LogonSession] = {}
        self.anomalies: list[Anomaly] = []

    # -- construction ------------------------------------------------------

    @classmethod
    def from_file(cls, path: str | Path) -> SessionCorrelator:
        records = list(read_events(path))
        return cls(records)

    def build(self) -> dict[str, LogonSession]:
        self.sessions = {}
        self.anomalies = []
        ordered = sorted(self.records, key=lambda r: r.timestamp)
        for record in ordered:
            if record.event_id == 4624:
                self._open_session(record)
            elif record.event_id == 4634:
                self._close_session(record)
            elif record.event_id == 4688:
                self._attach_process(record)
            elif record.event_id == 4648:
                self._explicit_credential(record)
            elif record.event_id == 4672:
                self._special_privileges(record)
            elif record.event_id == 4625:
                self._failed_logon(record)
            if record.logon_id and record.logon_id in self.sessions:
                session = self.sessions[record.logon_id]
                if record.event_id not in session.event_ids:
                    session.event_ids.append(record.event_id)
                if record.ip_address:
                    session.source_ips.add(record.ip_address)
        self._detect_anomalies()
        return self.sessions

    # -- session handling --------------------------------------------------

    def _open_session(self, record: EventRecord) -> None:
        session_id = record.logon_id or f"{record.computer}:{record.target_user}:{int(record.timestamp.timestamp())}"
        session = self.sessions.get(session_id)
        if session is None:
            session = LogonSession(session_id=session_id)
            self.sessions[session_id] = session
        session.user = record.target_user or session.user
        session.domain = record.target_domain or session.domain
        session.computer = record.computer or session.computer
        session.logon_type = record.logon_type or session.logon_type
        if session.started_at is None or record.timestamp < session.started_at:
            session.started_at = record.timestamp
        if record.ip_address:
            session.source_ips.add(record.ip_address)

    def _close_session(self, record: EventRecord) -> None:
        session = self.sessions.get(record.logon_id)
        if session is None:
            return
        if session.ended_at is None or record.timestamp > session.ended_at:
            session.ended_at = record.timestamp

    def _attach_process(self, record: EventRecord) -> None:
        session = self.sessions.get(record.logon_id)
        if session is None:
            return
        if record.process_name and record.process_name not in session.processes:
            session.processes.append(record.process_name)
        session.process_tree.append(
            {
                "process_id": record.process_id,
                "process_name": record.process_name,
                "creator_process_id": record.creator_process_id,
                "creator_process_name": record.creator_process_name,
            }
        )

    def _explicit_credential(self, record: EventRecord) -> None:
        self.anomalies.append(
            Anomaly(
                kind="explicit_credential_use",
                severity="high",
                message=(
                    f"User {record.subject_user}\\{record.subject_domain} supplied explicit credentials "
                    f"to {record.service_name} on {record.computer}"
                ),
                session_id=record.logon_id,
                computer=record.computer,
                user=record.subject_user,
                timestamp=record.timestamp,
                details={"service_name": record.service_name},
            )
        )

    def _special_privileges(self, record: EventRecord) -> None:
        self.anomalies.append(
            Anomaly(
                kind="special_privileges_assigned",
                severity="medium",
                message=f"Privileged token issued to {record.subject_user}\\{record.subject_domain} on {record.computer}",
                session_id=record.logon_id,
                computer=record.computer,
                user=record.subject_user,
                timestamp=record.timestamp,
            )
        )

    def _failed_logon(self, record: EventRecord) -> None:
        self.anomalies.append(
            Anomaly(
                kind="failed_logon",
                severity="low",
                message=(
                    f"Failed logon for {record.target_user}\\{record.target_domain} "
                    f"from {record.ip_address or 'unknown source'}"
                ),
                session_id=record.logon_id,
                computer=record.computer,
                user=record.target_user,
                timestamp=record.timestamp,
                details={"ip_address": record.ip_address},
            )
        )

    # -- anomaly detection -------------------------------------------------

    def _detect_anomalies(self) -> None:
        known_hosts = {s.computer for s in self.sessions.values() if s.computer}
        for session in self.sessions.values():
            if session.logon_type == 10 and session.source_ips:
                self.anomalies.append(
                    Anomaly(
                        kind="rdp_with_source_ip",
                        severity="medium",
                        message=f"Remote interactive logon recorded with source IP on {session.computer}",
                        session_id=session.session_id,
                        computer=session.computer,
                        user=session.user,
                        timestamp=session.started_at,
                    )
                )
            if (
                session.logon_type == 3
                and session.user
                and session.computer
                and session.computer not in known_hosts
            ):
                self.anomalies.append(
                    Anomaly(
                        kind="unknown_host_network_logon",
                        severity="medium",
                        message=f"Network logon by {session.user} to previously unseen host {session.computer}",
                        session_id=session.session_id,
                        computer=session.computer,
                        user=session.user,
                        timestamp=session.started_at,
                    )
                )
            for process in session.processes:
                lowered = process.lower()
                if lowered.endswith((".exe",)):
                    base = lowered.rsplit("\\", 1)[-1]
                    if base in {
                        "mimikatz.exe",
                        "sekurlsa.exe",
                        "kerberos.exe",
                        "rubeus.exe",
                        "mimikatz",
                        "procdump.exe",
                        "ntdsutil.exe",
                    }:
                        self.anomalies.append(
                            Anomaly(
                                kind="credential_tool_execution",
                                severity="critical",
                                message=f"Credential tooling observed in session {session.session_id}: {process}",
                                session_id=session.session_id,
                                computer=session.computer,
                                user=session.user,
                                timestamp=session.started_at,
                                details={"process": process},
                            )
                        )
        self.anomalies.sort(key=lambda a: (a.timestamp or datetime.min.replace(tzinfo=UTC)))

    # -- output ------------------------------------------------------------

    def report(self) -> dict[str, Any]:
        sessions = self.sessions or self.build()
        return {
            "session_count": len(sessions),
            "event_count": len(self.records),
            "sessions": [s.to_dict() for s in sessions.values()],
            "anomalies": [a.to_dict() for a in self.anomalies],
        }


def read_events(path: str | Path) -> Iterator[EventRecord]:
    """Read events from JSONL or CSV exports."""
    file_path = Path(path)
    if file_path.suffix.lower() == ".csv":
        with file_path.open("r", encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                yield record_from_mapping(row)
    else:
        with file_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                yield record_from_mapping(json.loads(line))


def record_from_mapping(payload: dict[str, Any]) -> EventRecord:
    """Build an :class:`EventRecord` from a flat mapping."""
    timestamp_raw = payload.get("timestamp") or payload.get("TimeCreated") or payload.get("time")
    timestamp = timestamp_raw if isinstance(timestamp_raw, datetime) else _parse_timestamp(str(timestamp_raw))
    event_id = int(payload.get("event_id") or payload.get("EventID") or payload.get("Id") or 0)
    logon_id = str(payload.get("logon_id") or payload.get("LogonID") or payload.get("TargetLogonId") or "")
    if not logon_id:
        match = _LOGON_ID_PATTERN.search(str(payload.get("raw_message") or payload.get("Message") or ""))
        logon_id = match.group(1) if match else ""
    return EventRecord(
        event_id=event_id,
        timestamp=timestamp,
        computer=str(payload.get("computer") or payload.get("Computer") or payload.get("ComputerName") or ""),
        subject_user=str(payload.get("subject_user") or payload.get("SubjectUserName") or ""),
        subject_domain=str(payload.get("subject_domain") or payload.get("SubjectDomainName") or ""),
        target_user=str(payload.get("target_user") or payload.get("TargetUserName") or ""),
        target_domain=str(payload.get("target_domain") or payload.get("TargetDomainName") or ""),
        logon_id=logon_id,
        process_id=str(payload.get("process_id") or payload.get("ProcessId") or payload.get("NewProcessId") or ""),
        creator_process_id=str(
            payload.get("creator_process_id") or payload.get("CreatorProcessId") or payload.get("ParentProcessId") or ""
        ),
        process_name=str(payload.get("process_name") or payload.get("ProcessName") or payload.get("NewProcessName") or ""),
        creator_process_name=str(
            payload.get("creator_process_name")
            or payload.get("CreatorProcessName")
            or payload.get("ParentProcessName")
            or ""
        ),
        logon_type=int(payload.get("logon_type") or payload.get("LogonType") or 0),
        ip_address=str(payload.get("ip_address") or payload.get("IpAddress") or ""),
        service_name=str(payload.get("service_name") or payload.get("ServiceName") or ""),
        raw=dict(payload),
    )


def _parse_timestamp(value: str) -> datetime:
    value = value.strip()
    if not value:
        return datetime.now(UTC)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%m/%d/%Y %I:%M:%S %p", "%Y-%m-%dT%H:%M:%S.%f"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(UTC)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
