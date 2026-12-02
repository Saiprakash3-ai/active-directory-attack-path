"""Core AD graph model: nodes, edges, and the typed relationship registry."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "EDGE_PROFILES",
    "NODE_KINDS",
    "Edge",
    "EdgeKind",
    "EdgeProfile",
    "Node",
    "NodeKind",
]


class NodeKind(enum.StrEnum):
    """Object classes in the on-premises AD schema."""

    USER = "user"
    COMPUTER = "computer"
    GROUP = "group"
    DOMAIN = "domain"
    OU = "ou"
    GPO = "gpo"
    SERVICE = "service"
    TRUST = "trust"
    SESSION = "session"
    UNKNOWN = "unknown"


class EdgeKind(enum.StrEnum):
    """Relationship types, normalised from BloodHound/SharpHound vocabulary."""

    MEMBER_OF = "MemberOf"
    MEMBER_OF_DIRECT = "MemberOfDirect"

    GENERIC_ALL = "GenericAll"
    GENERIC_WRITE = "GenericWrite"
    GENERIC_READ = "GenericRead"
    WRITE_DACL = "WriteDacl"
    WRITE_OWNER = "WriteOwner"
    OWNS = "Owns"
    ADD_MEMBER = "AddMember"
    ADD_PRINCIPAL = "AddPrincipal"
    DELETE_CHILD = "DeleteChild"
    WRITE_SPN = "WriteSPN"
    READ_SPN = "ReadSPN"
    WRITE_ACCOUNT_RESTRICTIONS = "WriteAccountRestrictions"

    DCSYNC = "DCSync"
    DCSYNC_ALL = "DCSyncAll"
    GET_CHANGES = "GetChanges"
    GET_CHANGES_ALL = "GetChangesAll"

    ALLOWED_TO_DELEGATE = "AllowedToDelegate"
    ALLOWED_TO_DELEGATE_TO = "AllowedToDelegateTo"
    ALLOWED_FOR_DELEGATE_TO = "AllowedForDelegateTo"
    VALID_TO_DELEGATE = "ValidToDelegate"

    HAS_SESSION = "HasSession"
    HAS_SESSION_IN_PWCACHE = "HasSessionInPwCache"
    CAN_RDP = "CanRDP"
    CAN_SSH = "CanSSH"
    SQL_ADMIN = "SQLAdmin"
    HAS_CREDENTIAL = "HasCredential"

    READ_LAPS_POLICY = "ReadLAPSPolicy"
    READ_GMSA_POLICY = "ReadGMSAPolicy"

    APPLIED_GPO = "AppliedGPO"
    TRUSTED_BY = "TrustedBy"
    HAS_TRUST = "HasTrust"

    UNKNOWN = "Unknown"


@dataclass(frozen=True, slots=True)
class EdgeProfile:
    """Static semantics attached to a relationship type."""

    category: str
    traversable: bool
    risk_weight: float
    requires_auth: str
    label: str


def _p(
    category: str,
    traversable: bool,
    risk_weight: float,
    requires_auth: str,
    label: str,
) -> EdgeProfile:
    return EdgeProfile(category, traversable, risk_weight, requires_auth, label)


EDGE_PROFILES: dict[EdgeKind, EdgeProfile] = {
    EdgeKind.MEMBER_OF: _p("membership", True, 0.20, "member", "member of"),
    EdgeKind.MEMBER_OF_DIRECT: _p("membership", True, 0.20, "member", "direct member of"),
    EdgeKind.GENERIC_ALL: _p("acl", True, 1.00, "write-dacl-owner", "full control"),
    EdgeKind.GENERIC_WRITE: _p("acl", True, 0.75, "write-property", "write access"),
    EdgeKind.GENERIC_READ: _p("acl", False, 0.05, "read", "read access"),
    EdgeKind.WRITE_DACL: _p("acl", True, 0.90, "write-dacl", "can rewrite the DACL"),
    EdgeKind.WRITE_OWNER: _p("acl", True, 0.85, "write-owner", "owns the object"),
    EdgeKind.OWNS: _p("acl", True, 0.95, "owner", "owns the object"),
    EdgeKind.ADD_MEMBER: _p("acl", True, 0.85, "write-member", "can add members"),
    EdgeKind.ADD_PRINCIPAL: _p("acl", True, 0.80, "write-member", "can add principals"),
    EdgeKind.DELETE_CHILD: _p("acl", True, 0.55, "write-child", "can delete children"),
    EdgeKind.WRITE_SPN: _p("credential", True, 0.80, "write-spn", "can write SPNs"),
    EdgeKind.READ_SPN: _p("credential", False, 0.05, "read", "can read SPNs"),
    EdgeKind.WRITE_ACCOUNT_RESTRICTIONS: _p("acl", True, 0.60, "write-property", "can relax account restrictions"),
    EdgeKind.DCSYNC: _p("replication", True, 1.00, "replication", "can replicate directory"),
    EdgeKind.DCSYNC_ALL: _p("replication", True, 1.00, "replication", "can replicate directory"),
    EdgeKind.GET_CHANGES: _p("replication", True, 0.90, "replication", "can request dir changes"),
    EdgeKind.GET_CHANGES_ALL: _p("replication", True, 0.90, "replication", "can request all dir changes"),
    EdgeKind.ALLOWED_TO_DELEGATE: _p("delegation", True, 0.90, "delegation", "delegation allowed"),
    EdgeKind.ALLOWED_TO_DELEGATE_TO: _p("delegation", True, 0.85, "delegation", "delegation allowed to"),
    EdgeKind.ALLOWED_FOR_DELEGATE_TO: _p("delegation", True, 0.85, "delegation", "delegation allowed for"),
    EdgeKind.VALID_TO_DELEGATE: _p("delegation", True, 0.70, "delegation", "valid delegation target"),
    EdgeKind.HAS_SESSION: _p("session", True, 0.45, "session", "has an active session"),
    EdgeKind.HAS_SESSION_IN_PWCACHE: _p("session", True, 0.50, "session", "session credential cached"),
    EdgeKind.CAN_RDP: _p("remote-access", True, 0.45, "remote-access", "remote desktop access"),
    EdgeKind.CAN_SSH: _p("remote-access", True, 0.45, "remote-access", "ssh access"),
    EdgeKind.SQL_ADMIN: _p("remote-access", True, 0.70, "sql-admin", "sql admin rights"),
    EdgeKind.HAS_CREDENTIAL: _p("credential", True, 0.80, "credential-material", "holds credential material"),
    EdgeKind.READ_LAPS_POLICY: _p("credential", True, 0.70, "read-policy", "can read LAPS policy"),
    EdgeKind.READ_GMSA_POLICY: _p("credential", True, 0.70, "read-policy", "can read gMSA policy"),
    EdgeKind.APPLIED_GPO: _p("policy", True, 0.60, "policy-write", "GPO applies to"),
    EdgeKind.TRUSTED_BY: _p("trust", True, 0.65, "trust", "trusted by"),
    EdgeKind.HAS_TRUST: _p("trust", True, 0.50, "trust", "has trust to"),
    EdgeKind.UNKNOWN: _p("unknown", False, 0.10, "unknown", "unclassified relationship"),
}

NODE_KINDS: frozenset[NodeKind] = frozenset(NodeKind)


@dataclass(slots=True)
class Node:
    """A graph node representing one directory or host object."""

    id: str
    kind: NodeKind = NodeKind.UNKNOWN
    name: str = ""
    domain: str = ""
    objectid: str = ""
    enabled: bool = True
    highvalue: bool = False
    properties: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    collected_at: str | None = None

    @property
    def label(self) -> str:
        return self.name or self.id

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind.value,
            "name": self.name,
            "domain": self.domain,
            "objectid": self.objectid,
            "enabled": self.enabled,
            "highvalue": self.highvalue,
            "properties": self.properties,
            "evidence": self.evidence,
            "collected_at": self.collected_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Node:
        kind_raw = str(payload.get("kind", "unknown"))
        try:
            kind = NodeKind(kind_raw.lower())
        except ValueError:
            kind = NodeKind.UNKNOWN
        return cls(
            id=str(payload["id"]),
            kind=kind,
            name=str(payload.get("name", "")),
            domain=str(payload.get("domain", "")),
            objectid=str(payload.get("objectid", "")),
            enabled=bool(payload.get("enabled", True)),
            highvalue=bool(payload.get("highvalue", False)),
            properties=dict(payload.get("properties") or {}),
            evidence=list(payload.get("evidence") or []),
            collected_at=payload.get("collected_at"),
        )


@dataclass(slots=True)
class Edge:
    """A directed relationship between two nodes."""

    source: str
    target: str
    kind: EdgeKind = EdgeKind.UNKNOWN
    properties: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    collected_at: str | None = None

    @property
    def profile(self) -> EdgeProfile:
        return EDGE_PROFILES.get(self.kind, EDGE_PROFILES[EdgeKind.UNKNOWN])

    @property
    def traversable(self) -> bool:
        return self.profile.traversable

    @property
    def key(self) -> str:
        return self.kind.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "kind": self.kind.value,
            "properties": self.properties,
            "evidence": self.evidence,
            "collected_at": self.collected_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Edge:
        kind_raw = str(payload.get("kind", "Unknown"))
        try:
            kind = EdgeKind(kind_raw)
        except ValueError:
            kind = EdgeKind.UNKNOWN
        return cls(
            source=str(payload["source"]),
            target=str(payload["target"]),
            kind=kind,
            properties=dict(payload.get("properties") or {}),
            evidence=list(payload.get("evidence") or []),
            collected_at=payload.get("collected_at"),
        )
