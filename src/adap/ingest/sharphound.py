"""Validated SharpHound / BloodHound JSON ingestion.

Supports both output generations:

* SharpHound (current) - a set of per-collection JSON files, each with a
  ``meta`` block and a ``data`` array of objects carrying ``Properties`` and
  ``Relationships``.
* BloodHound legacy - a single JSON document with ``nodes`` and ``edges``
  dictionaries.

Both are normalised into :class:`adap.graph.ADGraph` while preserving object
identifiers, relationship types, evidence metadata and collection timestamps.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..graph.model import Edge, EdgeKind, Node, NodeKind

__all__ = [
    "EDGE_KIND_MAP",
    "NODE_KIND_MAP",
    "IngestionError",
    "IngestionReport",
    "SharpHoundIngestor",
    "canonical_direction",
    "load_sharphound_payloads",
]

EDGE_KIND_MAP: dict[str, EdgeKind] = {
    "MemberOf": EdgeKind.MEMBER_OF,
    "MemberOfDirect": EdgeKind.MEMBER_OF_DIRECT,
    "GenericAll": EdgeKind.GENERIC_ALL,
    "GenericWrite": EdgeKind.GENERIC_WRITE,
    "GenericRead": EdgeKind.GENERIC_READ,
    "WriteDacl": EdgeKind.WRITE_DACL,
    "WriteOwner": EdgeKind.WRITE_OWNER,
    "Owns": EdgeKind.OWNS,
    "AddMember": EdgeKind.ADD_MEMBER,
    "AddPrincipal": EdgeKind.ADD_PRINCIPAL,
    "DeleteChild": EdgeKind.DELETE_CHILD,
    "WriteSPN": EdgeKind.WRITE_SPN,
    "ReadSPN": EdgeKind.READ_SPN,
    "WriteAccountRestrictions": EdgeKind.WRITE_ACCOUNT_RESTRICTIONS,
    "DCSync": EdgeKind.DCSYNC,
    "DCSyncAll": EdgeKind.DCSYNC_ALL,
    "GetChanges": EdgeKind.GET_CHANGES,
    "GetChangesAll": EdgeKind.GET_CHANGES_ALL,
    "AllowedToDelegate": EdgeKind.ALLOWED_TO_DELEGATE,
    "AllowedToDelegateTo": EdgeKind.ALLOWED_TO_DELEGATE_TO,
    "AllowedForDelegateTo": EdgeKind.ALLOWED_FOR_DELEGATE_TO,
    "ValidToDelegate": EdgeKind.VALID_TO_DELEGATE,
    "HasSession": EdgeKind.HAS_SESSION,
    "HasSessionInPwCache": EdgeKind.HAS_SESSION_IN_PWCACHE,
    "CanRDP": EdgeKind.CAN_RDP,
    "CanSSH": EdgeKind.CAN_SSH,
    "SQLAdmin": EdgeKind.SQL_ADMIN,
    "HasCredential": EdgeKind.HAS_CREDENTIAL,
    "ReadLAPSPolicy": EdgeKind.READ_LAPS_POLICY,
    "ReadGMSAPolicy": EdgeKind.READ_GMSA_POLICY,
    "AppliedGPO": EdgeKind.APPLIED_GPO,
    "TrustedBy": EdgeKind.TRUSTED_BY,
    "HasTrust": EdgeKind.HAS_TRUST,
}

NODE_KIND_MAP: dict[str, NodeKind] = {
    "User": NodeKind.USER,
    "Computer": NodeKind.COMPUTER,
    "Group": NodeKind.GROUP,
    "Domain": NodeKind.DOMAIN,
    "OU": NodeKind.OU,
    "GPO": NodeKind.GPO,
    "Service": NodeKind.SERVICE,
    "Trust": NodeKind.TRUST,
    "Session": NodeKind.SESSION,
}

# Relationship kinds whose canonical attack direction is the reverse of the
# raw collection direction.
_REVERSED = {
    EdgeKind.HAS_SESSION,
    EdgeKind.HAS_SESSION_IN_PWCACHE,
}

_COLLECTION_SUFFIX_KIND: dict[str, NodeKind] = {
    "users": NodeKind.USER,
    "groups": NodeKind.GROUP,
    "computers": NodeKind.COMPUTER,
    "containers": NodeKind.OU,
    "gpos": NodeKind.GPO,
    "trusts": NodeKind.TRUST,
    "sessions": NodeKind.SESSION,
    "acl": NodeKind.UNKNOWN,
}


class IngestionError(ValueError):
    """Raised when a collection artefact cannot be interpreted."""


@dataclass(slots=True)
class IngestionReport:
    files_read: list[str] = field(default_factory=list)
    nodes: int = 0
    edges: int = 0
    skipped_relationships: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    collected_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_read": self.files_read,
            "nodes": self.nodes,
            "edges": self.edges,
            "skipped_relationships": self.skipped_relationships,
            "warnings": self.warnings,
            "collected_at": self.collected_at,
        }


def canonical_direction(source: str, target: str, kind: EdgeKind) -> tuple[str, str]:
    """Return the attack-traversal direction for a relationship."""
    if kind in _REVERSED:
        return target, source
    return source, target


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _first(properties: dict[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in properties and properties[key] not in (None, ""):
            return properties[key]
    return default


class SharpHoundIngestor:
    """Normalises SharpHound / BloodHound JSON into an :class:`ADGraph`."""

    def __init__(self, graph_name: str = "sharphound") -> None:
        self.graph_name = graph_name
        self.report = IngestionReport()
        self._kind_by_objectid: dict[str, NodeKind] = {}
        self._pending_edges: list[tuple[str, str, EdgeKind, dict[str, Any], list[dict[str, Any]]]] = []
        self._nodes: dict[str, Node] = {}

    # -- public API -----------------------------------------------------

    def ingest_files(self, paths: Sequence[str | Path]) -> Any:

        payloads = load_sharphound_payloads(paths)
        graph = self.ingest_payloads(payloads)
        return graph

    def ingest_payloads(self, payloads: Sequence[tuple[str, dict[str, Any]]]) -> Any:
        from ..graph.graph import ADGraph

        for name, payload in payloads:
            self.report.files_read.append(name)
            if "nodes" in payload and "edges" in payload:
                self._ingest_legacy(name, payload)
            elif "data" in payload:
                self._ingest_modern(name, payload)
            else:
                raise IngestionError(f"{name}: unrecognised collection format")

        graph = ADGraph(name=self.graph_name, domain=self._detect_domain())
        graph.source = "sharphound"
        graph.collected_at = self.report.collected_at
        graph.meta = {"ingestion": self.report.to_dict()}
        for node in self._nodes.values():
            graph.add_node(node)
        for source, target, kind, props, evidence in self._pending_edges:
            if source not in self._nodes or target not in self._nodes:
                continue
            graph.add_edge(
                Edge(
                    source=source,
                    target=target,
                    kind=kind,
                    properties=props,
                    evidence=evidence,
                    collected_at=self.report.collected_at,
                )
            )
        self.report.nodes = len(self._nodes)
        self.report.edges = len(graph.edges)
        return graph

    # -- format handlers -------------------------------------------------

    def _ingest_modern(self, name: str, payload: dict[str, Any]) -> None:
        meta = payload.get("meta") or {}
        collected = meta.get("collected") or meta.get("collectionTime")
        if collected:
            self.report.collected_at = str(collected)
        suffix = self._suffix_from_name(name)
        fallback_kind = _COLLECTION_SUFFIX_KIND.get(suffix, NodeKind.UNKNOWN)
        data = payload.get("data")
        if not isinstance(data, list):
            raise IngestionError(f"{name}: 'data' must be a list")
        for record in data:
            if not isinstance(record, dict):
                self.report.warnings.append(f"{name}: skipping non-object record")
                continue
            self._ingest_modern_record(record, fallback_kind)

    def _ingest_modern_record(self, record: dict[str, Any], fallback_kind: NodeKind) -> None:
        properties = record.get("Properties") or {}
        object_id = str(record.get("ObjectID") or record.get("objectid") or "").upper()
        if not object_id:
            self.report.warnings.append("record without ObjectID skipped")
            return
        label = str(record.get("Name") or properties.get("name") or object_id)
        kind = self._kind_from_properties(properties, fallback_kind)
        self._kind_by_objectid[object_id] = kind
        self._nodes[object_id] = Node(
            id=object_id,
            kind=kind,
            name=label,
            domain=str(properties.get("domain") or properties.get("Domain") or ""),
            objectid=object_id,
            enabled=bool(properties.get("enabled", True)),
            highvalue=bool(properties.get("highvalue", False)),
            properties=dict(properties),
            evidence=[{"source": "sharphound", "raw": record.get("Properties", {})}],
        )
        for rel in record.get("Relationships") or []:
            self._queue_relationship(rel, object_id)

    def _ingest_legacy(self, name: str, payload: dict[str, Any]) -> None:
        meta = payload.get("meta") or {}
        collected = meta.get("collected") or meta.get("collectionTime")
        if collected:
            self.report.collected_at = str(collected)
        nodes = payload.get("nodes")
        edges = payload.get("edges")
        if not isinstance(nodes, dict) or not isinstance(edges, list):
            raise IngestionError(f"{name}: legacy format requires 'nodes' dict and 'edges' list")
        for object_id, record in nodes.items():
            if not isinstance(record, dict):
                continue
            properties = record.get("Properties") or {}
            key = str(record.get("ObjectID") or object_id).upper()
            kind = self._kind_from_properties(properties, NodeKind.UNKNOWN)
            self._kind_by_objectid[key] = kind
            self._nodes[key] = Node(
                id=key,
                kind=kind,
                name=str(record.get("Name") or properties.get("name") or key),
                domain=str(properties.get("domain") or ""),
                objectid=key,
                enabled=bool(properties.get("enabled", True)),
                highvalue=bool(properties.get("highvalue", False)),
                properties=dict(properties),
                evidence=[{"source": "sharphound", "raw": properties}],
            )
        for rel in edges:
            if not isinstance(rel, dict):
                continue
            source = str(rel.get("Source") or rel.get("source") or "").upper()
            target = str(rel.get("Target") or rel.get("target") or "").upper()
            raw_type = str(rel.get("Type") or rel.get("type") or "")
            edge_kind = EDGE_KIND_MAP.get(raw_type)
            if edge_kind is None:
                self._count_skip(raw_type)
                continue
            if source not in self._nodes or target not in self._nodes:
                self.report.warnings.append(f"edge {source}->{target} dropped: unknown endpoint")
                continue
            props = dict(rel.get("Properties") or {})
            if "collection_time" in rel:
                props.setdefault("collection_time", rel["collection_time"])
            edge_source, edge_target = canonical_direction(source, target, edge_kind)
            self._pending_edges.append((edge_source, edge_target, edge_kind, props, []))

    # -- helpers ---------------------------------------------------------

    def _queue_relationship(self, rel: Any, owner_id: str) -> None:
        if not isinstance(rel, dict):
            return
        raw_type = str(rel.get("Type") or rel.get("type") or "")
        kind = EDGE_KIND_MAP.get(raw_type)
        if kind is None:
            self._count_skip(raw_type or "<missing>")
            return
        target_id = str(rel.get("Target") or rel.get("TargetId") or "").upper()
        if not target_id:
            self.report.warnings.append(f"relationship '{raw_type}' on {owner_id} has no target")
            return
        props = dict(rel.get("Properties") or {})
        evidence = [{"source": "sharphound", "type": raw_type, "owner": owner_id}]
        if "collected" in rel:
            evidence.append({"collected": rel["collected"]})
        self._pending_edges.append((owner_id, target_id, kind, props, evidence))

    def _count_skip(self, raw_type: str) -> None:
        self.report.skipped_relationships[raw_type] = self.report.skipped_relationships.get(raw_type, 0) + 1

    @staticmethod
    def _suffix_from_name(name: str) -> str:
        stem = Path(name).name.lower()
        for suffix in _COLLECTION_SUFFIX_KIND:
            if stem.endswith(suffix) or f"_{suffix}" in stem:
                return suffix
        return ""

    @staticmethod
    def _kind_from_properties(properties: dict[str, Any], fallback: NodeKind) -> NodeKind:
        raw = str(properties.get("objecttype") or properties.get("ObjectType") or "").lower()
        if raw:
            if raw in NODE_KIND_MAP:
                return NODE_KIND_MAP[raw]
            if "group" in raw:
                return NodeKind.GROUP
            if "computer" in raw:
                return NodeKind.COMPUTER
            if "user" in raw or "person" in raw:
                return NodeKind.USER
            if "domain" in raw and "dnsdomain" not in raw:
                return NodeKind.DOMAIN
            if "organizational" in raw or raw == "ou":
                return NodeKind.OU
            if "policy" in raw:
                return NodeKind.GPO
            if "trust" in raw:
                return NodeKind.TRUST
        return fallback

    def _detect_domain(self) -> str:
        for node in self._nodes.values():
            if node.kind == NodeKind.DOMAIN and node.name:
                return node.name
        for node in self._nodes.values():
            if node.domain:
                return node.domain
        return ""


def load_sharphound_payloads(paths: Iterable[str | Path]) -> list[tuple[str, dict[str, Any]]]:
    """Read collection artefacts from files or directories."""
    payloads: list[tuple[str, dict[str, Any]]] = []
    for raw_path in paths:
        path = Path(raw_path)
        candidates = sorted(path.rglob("*.json")) if path.is_dir() else [path]
        for candidate in candidates:
            try:
                payload = json.loads(candidate.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise IngestionError(f"{candidate}: invalid JSON ({exc})") from exc
            if not isinstance(payload, dict):
                raise IngestionError(f"{candidate}: top level must be an object")
            payloads.append((str(candidate), payload))
    if not payloads:
        raise IngestionError("no collection artefacts found")
    return payloads


def iter_modern_records(payload: dict[str, Any]) -> Iterator[dict[str, Any]]:
    data = payload.get("data") or []
    for record in data:
        if isinstance(record, dict):
            yield record
