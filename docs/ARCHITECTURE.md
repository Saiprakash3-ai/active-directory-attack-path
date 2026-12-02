# Architecture

## Module layout

```
src/adap/
  graph/          the graph model and its serialisation
    model.py      Node, Edge, NodeKind, EdgeKind, EDGE_PROFILES
    graph.py      ADGraph: the container, JSON format, attack subgraph
  ingest/         collection into the graph model
    sharphound.py SharpHound and legacy BloodHound JSON
    ldap_collector.py read-only LDAP collection
  engine/         the analysis
    paths.py      path enumeration
    chokepoints.py the four benchmark metrics
    structural.py clustering and propagation models
    remediation.py intervention candidates and the planners
  telemetry/      logon event correlation
    sessions.py   SessionCorrelator, Anomaly, read_events
  exploit/        protocol-level and detection logic
    asn1.py       DER codec
    krb_crypto.py MD4, RC4, n-fold, AES-CTS, checksums
    kerberos.py   RFC 4120 messages, roasting, S4U2Self
    client.py     the Kerberos client
    lab.py        the loopback lab KDC
    chain.py      path to exploitation chain synthesis
    sddl.py       SDDL parsing and ACL findings
    techniques.py ATT&CK technique catalogue
  cli.py          the typer command line
  api.py          the FastAPI surface
```

## Data flow

```
SharpHound JSON ─┐
                 ├─> ingest ─> ADGraph ─┬─> engine.paths
LDAP (read-only) ┘                       ├─> engine.chokepoints
                                         ├─> engine.structural
                                         └─> engine.remediation
                                                      │
                                                      v
                                              remediation plan
                                                      │
                                                      v
                                            exploit.chain ─> step library
                                                      │
                                                      v
                                            ATT&CK technique catalogue
```

The Kerberos implementation sits beside the graph engine rather than inside
it. The graph tells you *which* relationships exist; the Kerberos module is
what lets you verify that a technique does what the edge claims.

## The graph model

`ADGraph` wraps a `networkx.MultiDiGraph` and keeps typed `Node` and `Edge`
objects alongside it. The typed objects are the source of truth for
metadata; the networkx graph exists to answer structural questions cheaply.

Each `EdgeKind` has an `EdgeProfile` that declares whether the relationship
is traversable for attack-path purposes, its risk weight, the authentication
it requires and a human label. Traversability is the mechanism that keeps
read-only edges such as `ReadSPN` out of the attack graph while still
recording them in the collected data.

The JSON format is versioned with `schema_version` and round-trips without
loss:

```json
{
  "schema_version": "1.0",
  "graph": {"name": "...", "domain": "...", "collected_at": "...", "source": "..."},
  "nodes": [{"id": "...", "kind": "user", "name": "...", "highvalue": false}],
  "edges": [{"source": "...", "target": "...", "kind": "MemberOf"}]
}
```

Edges that reference an object outside the collection are kept on load and
reported by `validate()`, because a real collection routinely references
objects it did not collect.

## Path enumeration

`PathEngine` works on the *attack subgraph*: the multi-digraph collapsed into
a simple digraph of traversable edges. Each collapsed edge keeps the maximum
risk weight of the relationships it represents and the list of kinds that
produced it.

Two enumeration modes are available:

- `shortest_paths()` enumerates shortest paths for every reachable
  entry/target pair.
- `k_shortest_paths()` returns the k shortest paths for a single pair, using
  the risk-weighted cost function so that the most dangerous route ranks
  first.

Entry points are users and computers. Critical targets are the high-value
objects plus the domain object itself.

## The chokepoint metrics

`ChokepointAnalyzer` computes four metrics over the same candidate set:

| Metric | Implementation | What it catches |
| --- | --- | --- |
| Shortest-path hits | Enumerated shortest paths, node counted per path | Objects on the shortest route |
| Betweenness centrality | `networkx.betweenness_centrality` | Structurally central objects |
| Connection score | For each reachable entry/target pair, the nodes on any path between them | Objects whose removal severs a connection |
| Reachability delta | The pair is disconnected when the candidate is removed | The actual intervention effect |

The composite score is a weighted sum of the four normalised terms. The
individual terms are always reported next to it.

Entry points and critical targets are excluded from the candidate set: you
cannot harden an entry identity out of existence, and a target is by
definition the thing you are trying to protect.

## Remediation planning

`RemediationPlanner` turns chokepoints into `Intervention` candidates with a
cost, a risk reduction and a service impact. Two planners consume them:

- `GreedyPlanner` takes the best risk-reduction-per-cost candidates until the
  budget or the target is reached. It is the baseline.
- `ILPPlanner` formulates the choice as a binary integer program solved with
  HiGHS through `scipy.optimize.milp`:

  ```
  maximise    sum(risk_i * x_i)
  subject to  sum(cost_i * x_i) <= budget
              sum(impact_i * x_i) <= max_service_impact
              sum(risk_i * x_i) >= target_reduction * sum(risk_i)
              x_i in {0, 1}
  ```

  The risk floor is a soft target: when the budget cannot satisfy it, the
  solver drops the floor, returns the best feasible plan and reports
  `target_met: false`.

Evaluation of a selected set is graph-theoretic rather than model-based: the
nodes in the set are removed from the attack subgraph and the entry/target
pairs are recounted. That keeps the reported effect honest.

## Structural analysis and propagation

`extract_features` builds a numeric feature matrix over the graph — degree,
pagerank, clustering coefficient, reachability and edge-weight statistics.

`StructuralAnalyzer` runs three unsupervised models over the scaled matrix:

- DBSCAN, which produces the cluster/noise partition.
- HDBSCAN, when scikit-learn provides it, which handles variable density.
- Isolation Forest, which flags outliers by anomaly score.

The consensus is the set of nodes that at least two of the three models flag,
which keeps single-model artefacts from driving a decision.

`PropagationSimulator` runs a susceptible-infected simulation over the attack
subgraph, seeded at the entry identities, and repeats it to obtain a median
time to compromise. It also builds a continuous-time Markov chain over the
same graph to produce a hitting-time estimate, which is the continuous
analogue of the median step count.

## Telemetry

`SessionCorrelator` partitions authentication events by logon identifier and
reconstructs a timeline per session: start and end times, process tree, source
addresses and the logon type. The anomaly pass looks for credential tooling
execution, privilege assignment, remote interactive logons from unexpected
sources, network logons to unseen hosts and failed logons.

This is the lightweight version of the logon-session partitioning idea: the
events are grouped by the identifier the operating system already gives them,
so no clustering is required and the result stays explainable.

## The exploit layer

### DER codec

`asn1.py` implements the subset of DER the protocol needs: tag classes,
length encoding, minimal-length integers, context-specific explicit tags,
application tags, bit strings and generalised time. Integers use the shortest
two's-complement form, which matters: the checksum type `-138` must encode as
`02 02 ff 76` and not as a five byte value.

### Cryptography

`krb_crypto.py` implements:

- MD4 (RFC 1320) with the correct round constants and word schedules.
- RC4.
- The n-fold function (RFC 3961).
- AES key derivation and CBC with ciphertext stealing (RFC 3961, RFC 3962).
- The RFC 4757 `CHKSUM` function and the HMAC-SHA1-96 checksums.

Key derivation constants per usage are the RFC values: the per-usage constant
is `0x55 | 0xAA | 0x99` with the usage number in the high bytes.

### Messages

`kerberos.py` implements the message structures and the parsers. The
important details:

- Application tags: ticket 1, AS-REQ 10, AS-REP 11, TGS-REQ 12, TGS-REP 13,
  KRB-ERROR 30.
- `KDC-REQ` is a SEQUENCE of explicit-tagged fields; `req-body` is field 4.
- `KDC-REP` carries the full ticket as a nested application-1 TLV.
- S4U2Self (`MS-SFU` 2.2.1) computes the checksum over the `S4UByteArray`:
  the name type as a little-endian 32-bit integer, the raw name components,
  the user realm and the string `Kerberos`.

The roasting exporter produces Hashcat and John formats with the right field
order and mode numbers, including the RC4/AES split where the checksum and
ciphertext are ordered differently.

### Lab KDC

`lab.py` serves a small directory on the loopback interface. It implements
pre-authentication: the client sends a `PA-ENC-TIMESTAMP` encrypted with the
client long-term key, the KDC decrypts it with the account key and compares
the timestamp against the KDC clock with a skew tolerance. A wrong password
produces `KDC_ERR_PREAUTH_FAILED`, and a missing timestamp produces
`KDC_ERR_PREAUTH_REQUIRED`.

Accounts may be created with `requires_preauth=False`, which reproduces the
AS-REP roasting case: the KDC answers with an AS-REP whose enc-part is
encrypted with the client long-term key, ready for offline cracking.

### Chain synthesis

`chain.py` maps each edge kind to a step template that names the action, the
ATT&CK technique, the prerequisites and the artefacts the step produces. A
step is *ready* when its prerequisites are satisfied either by an earlier
step of the chain or by the capability that the relationship itself grants —
a `DCSync` edge grants replication rights, a `HasSession` edge grants
administrative protocol access.

## CLI and API

`cli.py` is a typer application with `graph`, `sessions`, `sddl`, `exploit`
and `serve` command groups. `api.py` is a thin FastAPI wrapper: the request
body carries the graph, the query parameters carry the analysis options, and
every endpoint returns plain JSON. Neither layer contains analysis logic, so
the CLI and the API cannot drift apart.
