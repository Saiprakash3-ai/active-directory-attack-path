"""Generate the demo Active Directory graph used by the tests and the docs."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from adap.graph.graph import ADGraph
from adap.graph.model import Edge, EdgeKind, Node, NodeKind

DOMAIN = "lab.local"


def build() -> ADGraph:
    graph = ADGraph(name="lab-demo", domain=DOMAIN, collected_at="2026-09-27T00:00:00Z")

    users = [
        ("u-alice", "alice", False),
        ("u-bob", "bob", False),
        ("u-carol", "carol", False),
        ("u-dave", "dave", False),
        ("u-service", "svc_backup", True),
        ("u-web", "svc_web", True),
        ("u-krbtgt", "krbtgt", True),
    ]
    for node_id, name, highvalue in users:
        graph.add_node(
            Node(
                id=node_id,
                kind=NodeKind.USER,
                name=f"{name}@{DOMAIN}",
                domain=DOMAIN,
                highvalue=highvalue,
                properties={
                    "samaccountname": name,
                    "serviceprincipalname": (
                        ["http/web01.lab.local"] if name == "svc_web" else []
                    ),
                    "dontrequirepreauth": name == "svc_backup",
                },
            )
        )

    groups = [
        ("g-users", "domain users", False),
        ("g-backup", "backup operators", False),
        ("g-service", "service accounts", False),
        ("g-admins", "domain admins", True),
    ]
    for node_id, name, highvalue in groups:
        graph.add_node(
            Node(
                id=node_id,
                kind=NodeKind.GROUP,
                name=f"{name}@{DOMAIN}",
                domain=DOMAIN,
                highvalue=highvalue,
                properties={"samaccountname": name.replace(" ", "")},
            )
        )

    graph.add_node(
        Node(
            id="c-web01",
            kind=NodeKind.COMPUTER,
            name=f"web01.{DOMAIN}",
            domain=DOMAIN,
            properties={"samaccountname": "web01$"},
        )
    )
    graph.add_node(
        Node(
            id="c-dc01",
            kind=NodeKind.COMPUTER,
            name=f"dc01.{DOMAIN}",
            domain=DOMAIN,
            highvalue=True,
            properties={"samaccountname": "dc01$"},
        )
    )
    graph.add_node(
        Node(
            id="d-root",
            kind=NodeKind.DOMAIN,
            name=DOMAIN,
            domain=DOMAIN,
            highvalue=True,
            properties={"distinguishedname": "DC=lab,DC=local"},
        )
    )
    graph.add_node(
        Node(
            id="ou-servers",
            kind=NodeKind.OU,
            name="servers",
            domain=DOMAIN,
            properties={"distinguishedname": "OU=servers,DC=lab,DC=local"},
        )
    )
    graph.add_node(
        Node(
            id="gpo-default",
            kind=NodeKind.GPO,
            name="Default Domain Policy",
            domain=DOMAIN,
            properties={"distinguishedname": "CN=Default Domain Policy,CN=System,DC=lab,DC=local"},
        )
    )

    edges = [
        ("u-alice", "g-users", EdgeKind.MEMBER_OF),
        ("u-bob", "g-users", EdgeKind.MEMBER_OF),
        ("u-carol", "g-backup", EdgeKind.MEMBER_OF),
        ("u-dave", "g-service", EdgeKind.MEMBER_OF),
        ("u-service", "g-service", EdgeKind.MEMBER_OF),
        ("u-web", "g-service", EdgeKind.MEMBER_OF),
        ("g-backup", "g-admins", EdgeKind.MEMBER_OF),
        ("g-users", "g-admins", EdgeKind.MEMBER_OF),
        ("g-admins", "d-root", EdgeKind.DCSYNC),
        ("u-carol", "u-service", EdgeKind.GENERIC_ALL),
        ("u-carol", "u-service", EdgeKind.WRITE_SPN),
        ("u-dave", "u-web", EdgeKind.READ_SPN),
        ("u-bob", "u-web", EdgeKind.READ_SPN),
        ("u-bob", "c-web01", EdgeKind.HAS_SESSION),
        ("u-alice", "c-dc01", EdgeKind.CAN_RDP),
        ("u-alice", "d-root", EdgeKind.DCSYNC),
        ("u-carol", "d-root", EdgeKind.WRITE_DACL),
        ("u-dave", "d-root", EdgeKind.WRITE_OWNER),
        ("c-web01", "ou-servers", EdgeKind.APPLIED_GPO),
        ("ou-servers", "gpo-default", EdgeKind.APPLIED_GPO),
        ("u-web", "u-service", EdgeKind.ALLOWED_TO_DELEGATE_TO),
        ("u-service", "c-dc01", EdgeKind.HAS_SESSION),
        ("u-bob", "u-alice", EdgeKind.HAS_SESSION_IN_PWCACHE),
        ("g-service", "u-web", EdgeKind.GENERIC_WRITE),
        ("u-bob", "g-service", EdgeKind.MEMBER_OF_DIRECT),
    ]

    for source, target, kind in edges:
        graph.add_edge(Edge(source=source, target=target, kind=kind))

    return graph


if __name__ == "__main__":
    destination = Path(__file__).resolve().parents[1] / "data" / "demo_ad_graph.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    graph = build()
    destination.write_text(json.dumps(graph.to_dict(), indent=2), encoding="utf-8")
    stats = graph.stats()
    print(f"wrote {destination}")
    print(f"nodes {stats.nodes} edges {stats.edges}")
