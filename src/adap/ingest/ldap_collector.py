"""Read-only LDAP collection for on-premises Active Directory.

The collector only ever performs binds, searches and reads. It never writes,
modifies or deletes directory objects. Credentials are supplied by the caller
and are never persisted to disk by this module.
"""

from __future__ import annotations

import contextlib
import datetime as dt
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ..graph.model import Edge, EdgeKind, Node, NodeKind

__all__ = ["LDAPCollectionError", "LDAPCollector", "LDAPOptions"]


class LDAPCollectionError(RuntimeError):
    """Raised when a read-only LDAP operation cannot be completed."""


@dataclass(slots=True)
class LDAPOptions:
    server: str
    domain: str
    use_ssl: bool = False
    port: int | None = None
    bind_dn: str = ""
    bind_password: str = ""
    base_dn: str = ""
    page_size: int = 500
    timeout: int = 30
    enumerate_trusts: bool = True
    enumerate_gpo: bool = True
    enumerate_sessions: bool = False
    enumerate_acl: bool = True


@dataclass(slots=True)
class LDAPCollectionResult:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    collected_at: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        return {"nodes": len(self.nodes), "edges": len(self.edges)}


_BASE_FILTERS = {
    "user": "(objectClass=user)",
    "computer": "(objectClass=computer)",
    "group": "(objectClass=group)",
    "ou": "(objectClass=organizationalUnit)",
    "gpo": "(objectClass=groupPolicy)",
    "domain": "(objectClass=domainDNS)",
    "trust": "(objectClass=trustedDomain)",
}

_USER_ATTRIBUTES = [
    "distinguishedName",
    "sAMAccountName",
    "cn",
    "userPrincipalName",
    "servicePrincipalName",
    "memberOf",
    "objectSid",
    "userAccountControl",
    "pwdLastSet",
    "lastLogonTimestamp",
    "lastLogon",
    "adminCount",
    "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "pwdLastSet",
    "description",
    "mail",
]

_GROUP_ATTRIBUTES = [
    "distinguishedName",
    "cn",
    "sAMAccountName",
    "member",
    "memberOf",
    "objectSid",
    "adminCount",
    "description",
]

_COMPUTER_ATTRIBUTES = [
    "distinguishedName",
    "cn",
    "sAMAccountName",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "objectSid",
    "memberOf",
    "isCritical",
    "description",
]

_OU_ATTRIBUTES = ["distinguishedName", "cn", "objectSid", "gPLink", "gPCFileSysPath", "description"]

_GPO_ATTRIBUTES = ["distinguishedName", "cn", "displayName", "objectSid", "gPCFileSysPath", "description"]

_TRUST_ATTRIBUTES = [
    "distinguishedName",
    "cn",
    "trustDirection",
    "trustType",
    "trustAttributes",
    "flatName",
    "objectSid",
]


class LDAPCollector:
    """Read-only LDAP collector built on the optional ``ldap3`` dependency."""

    def __init__(self, options: LDAPOptions) -> None:
        self.options = options

    def _connect(self) -> Any:
        try:
            from ldap3 import ALL, NTLM, SIMPLE, Connection, Server, Tls
            from ldap3.core.exceptions import LDAPException
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise LDAPCollectionError(
                "ldap3 is required for LDAP collection; install with 'pip install active-directory-attack-path[ldap]'"
            ) from exc

        server = Server(
            self.options.server,
            port=self.options.port or (636 if self.options.use_ssl else 389),
            use_ssl=self.options.use_ssl,
            connect_timeout=self.options.timeout,
            get_info=ALL,
        )
        if self.options.use_ssl:
            with contextlib.suppress(LDAPException):
                server.tls = Tls(validate=ALL)
        try:
            conn = Connection(
                server,
                user=self.options.bind_dn or None,
                password=self.options.bind_password or None,
                authentication=NTLM if self.options.bind_dn else SIMPLE,
                auto_bind=True,
                raise_exceptions=True,
                receive_timeout=self.options.timeout,
            )
        except LDAPException as exc:
            raise LDAPCollectionError(f"LDAP bind failed against {self.options.server}: {exc}") from exc
        return conn

    def collect(self) -> LDAPCollectionResult:
        result = LDAPCollectionResult(collected_at=dt.datetime.now(dt.UTC).isoformat())
        conn = self._connect()
        try:
            self._collect_objects(conn, result)
            self._collect_memberships(conn, result)
            if self.options.enumerate_acl:
                self._collect_acl(conn, result)
            if self.options.enumerate_gpo:
                self._collect_gpo_links(conn, result)
            if self.options.enumerate_trusts:
                self._collect_trusts(conn, result)
        finally:
            with contextlib.suppress(Exception):
                conn.unbind()
        return result

    # -- collection steps -------------------------------------------------

    def _search(self, conn: Any, search_filter: str, attributes: Iterable[str]) -> list[dict[str, Any]]:
        attrs = list(attributes)
        try:
            conn.search(
                self.options.base_dn,
                search_filter,
                search_scope="SUBTREE",
                attributes=attrs,
                paged_size=self.options.page_size,
            )
        except Exception as exc:
            result = getattr(conn, "result", None)
            message = result.get("description", str(exc)) if isinstance(result, dict) else str(exc)
            raise LDAPCollectionError(f"LDAP search failed for {search_filter}: {message}") from exc
        return [dict(entry) for entry in conn.entries]

    def _collect_objects(self, conn: Any, result: LDAPCollectionResult) -> None:
        plans = [
            ("user", NodeKind.USER, _USER_ATTRIBUTES),
            ("computer", NodeKind.COMPUTER, _COMPUTER_ATTRIBUTES),
            ("group", NodeKind.GROUP, _GROUP_ATTRIBUTES),
            ("ou", NodeKind.OU, _OU_ATTRIBUTES),
        ]
        if self.options.enumerate_gpo:
            plans.append(("gpo", NodeKind.GPO, _GPO_ATTRIBUTES))
        for key, kind, attributes in plans:
            for entry in self._search(conn, _BASE_FILTERS[key], attributes):
                node = self._node_from_entry(entry, kind, result.collected_at)
                if node is not None:
                    result.nodes.append(node)

    def _node_from_entry(self, entry: dict[str, Any], kind: NodeKind, collected_at: str) -> Node | None:
        dn = entry.get("distinguishedName")
        if not dn:
            return None
        object_id = self._object_id(entry)
        properties = {k: v for k, v in entry.items() if k != "type"}
        label = (
            entry.get("cn")
            or entry.get("sAMAccountName")
            or entry.get("dNSHostName")
            or dn
        )
        uac = entry.get("userAccountControl")
        enabled = True
        if uac is not None:
            try:
                enabled = int(uac) & 0x2 == 0
            except (TypeError, ValueError):
                enabled = True
        return Node(
            id=object_id,
            kind=kind,
            name=str(label),
            domain=self.options.domain,
            objectid=object_id,
            enabled=enabled,
            highvalue=bool(entry.get("adminCount") or entry.get("isCritical")),
            properties=properties,
            evidence=[{"source": "ldap", "dn": dn, "collected_at": collected_at}],
            collected_at=collected_at,
        )

    @staticmethod
    def _object_id(entry: dict[str, Any]) -> str:
        sid = entry.get("objectSid")
        if isinstance(sid, bytes):
            try:

                return str(sid)
            except Exception:
                return sid.hex()
        for key in ("distinguishedName", "cn"):
            if entry.get(key):
                return str(entry[key])
        return str(entry)

    def _collect_memberships(self, conn: Any, result: LDAPCollectionResult) -> None:
        by_dn = {str(n.properties.get("distinguishedName")): n.id for n in result.nodes if n.properties.get("distinguishedName")}
        for node in result.nodes:
            member_of = node.properties.get("memberOf") or []
            if isinstance(member_of, str):
                member_of = [member_of]
            for group_dn in member_of:
                group_id = by_dn.get(str(group_dn))
                if group_id is None:
                    continue
                result.edges.append(
                    Edge(
                        source=node.id,
                        target=group_id,
                        kind=EdgeKind.MEMBER_OF,
                        properties={"dn": str(group_dn)},
                        collected_at=result.collected_at,
                    )
                )

    def _collect_acl(self, conn: Any, result: LDAPCollectionResult) -> None:
        try:
            from ldap3 import ALL
        except ImportError:  # pragma: no cover
            return
        try:
            conn.search(
                self.options.base_dn,
                "(objectClass=*)",
                search_scope="SUBTREE",
                attributes=ALL,
                paged_size=self.options.page_size,
            )
        except Exception as exc:
            result.warnings.append(f"ACL enumeration skipped: {exc}")
            return
        for entry in conn.entries:
            data = dict(entry)
            owner = data.get("nTSecurityDescriptor")
            if not owner:
                continue
            dn = str(data.get("distinguishedName") or "")
            target_id = self._object_id(data)
            if not any(n.id == target_id for n in result.nodes):
                continue
            result.edges.append(
                Edge(
                    source=target_id,
                    target=target_id,
                    kind=EdgeKind.GENERIC_READ,
                    properties={"nTSecurityDescriptor": str(owner), "dn": dn},
                    evidence=[{"source": "ldap", "dn": dn}],
                    collected_at=result.collected_at,
                )
            )

    def _collect_gpo_links(self, conn: Any, result: LDAPCollectionResult) -> None:
        for node in result.nodes:
            gplink = node.properties.get("gPLink")
            if not gplink:
                continue
            for raw in str(gplink).split(";"):
                if not raw:
                    continue
                gpo_dn = raw.split(",", 1)[1] if "," in raw else raw
                target = next(
                    (n for n in result.nodes if str(n.properties.get("distinguishedName")) == gpo_dn),
                    None,
                )
                if target is None:
                    continue
                result.edges.append(
                    Edge(
                        source=target.id,
                        target=node.id,
                        kind=EdgeKind.APPLIED_GPO,
                        properties={"dn": gpo_dn},
                        collected_at=result.collected_at,
                    )
                )

    def _collect_trusts(self, conn: Any, result: LDAPCollectionResult) -> None:
        for entry in self._search(conn, _BASE_FILTERS["trust"], _TRUST_ATTRIBUTES):
            node = self._node_from_entry(entry, NodeKind.TRUST, result.collected_at)
            if node is None:
                continue
            result.nodes.append(node)
            direction = entry.get("trustDirection")
            if direction is not None:
                try:
                    numeric = int(direction)
                except (TypeError, ValueError):
                    numeric = 0
                if numeric in (1, 3):
                    result.edges.append(
                        Edge(
                            source=node.id,
                            target=node.id,
                            kind=EdgeKind.HAS_TRUST,
                            properties={"direction": numeric, "type": entry.get("trustType")},
                            collected_at=result.collected_at,
                        )
                    )
