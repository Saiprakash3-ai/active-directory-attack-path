# Research grounding

This document records what the toolkit is built on, what it claims, and what
it deliberately does **not** claim. The framing is hypothesis-driven: the
published work motivates design choices here, and the toolkit's own numbers
are produced on synthetic and lab graphs, not on the datasets behind the
papers.

---

## The five papers

### A — Unsupervised detection of attack paths with DBSCAN and a Markov model

*MDPI, 2024.* Combines unsupervised clustering (DBSCAN) over graph features
with a compartmental infection model and a Markov chain to estimate the time
to compromise of the domain administrator.

**What it informs here**

- The structural analysis stage is unsupervised by default. There is no
  labelled "attack path" training set; the models find structure in the
  collected graph.
- The propagation module reports both a discrete susceptible-infected
  simulation and a continuous-time hitting time, mirroring the paper's use
  of a Markov chain.
- The central quantity reported is a **median** time to compromise, not a
  mean, because the distribution of compromise time in a directory graph is
  heavily right-skewed.

**What it does not transfer**

The paper's reported detection rates are properties of its own dataset and
feature set. This toolkit reports its own measurements on whatever graph it
is given. No equivalence to the paper's accuracy figures is claimed or
implied.

### B — Graph schema for attack-path representation

*Springer, 2024.* Defines the graph schema used to represent attack paths
and the relationships that compose them.

**What it informs here**

- The relationship taxonomy in `graph/model.py` is explicit and typed. Every
  edge kind declares a category, a traversability flag, a risk weight and
  the authentication it implies.
- Traversability is separate from presence. A collected `ReadSPN` edge is
  retained as evidence but excluded from the attack subgraph, because being
  able to read an attribute is not the same as being able to traverse it.
- The graph JSON format is versioned so that a schema change is explicit
  rather than silent.

**What it does not transfer**

The schema in this repository is scoped to **on-premises Active Directory**.
Microsoft Entra ID and other directory clouds have different object models,
different relationship semantics and different attack primitives. They are
not modelled here and the tooling will not silently mis-handle them: the
collector targets LDAP and the Kerberos implementation targets KDC protocols.

### C — Connection-based chokepoint detection

*IEEE CSF, 2025.* Identifies the objects whose removal disconnects entry
identities from critical targets, and reports a substantial path-omission
rate for shortest-path-only analysis.

**What it informs here**

- The connection metric exists because shortest-path-only analysis misses
  chokepoints. A node that is not on a shortest path can still be the only
  route between an entry identity and a critical target.
- The intervention metric is measured by removal and recounting, not by
  estimating from a centrality score.
- Four metrics are reported together precisely so that no single paper's
  heuristic drives the ranking alone.

**What it does not transfer**

The paper's specific omission percentage is a property of that paper's
dataset, its edge taxonomy and its entry/target definitions. This toolkit
reports its own omission figures on the graph under analysis; the number in
the paper is not reproduced, claimed or used as a baseline.

### D — Logon-session partitioning for attack detection

*HADES, 2026.* Partitions authentication telemetry into logon sessions to
reduce the noise of raw event streams and surface attacker behaviour inside
otherwise noisy sessions.

**What it informs here**

- `telemetry/sessions.py` reconstructs sessions from the logon identifier
  the operating system already assigns, then builds a per-session timeline:
  process tree, source addresses, logon type, host, duration.
- Anomaly detection operates on the reconstructed session, not on the raw
  event. That is the whole point of the paper's partitioning step.
- The implementation is deliberately lightweight. The paper's full approach
  is a research system; this is an explainable production-shaped subset.

**What it does not transfer**

This is a prototype of the idea, not the paper's system. No detection-rate
comparison is claimed.

### E — ILP/SMT remediation planning

*VACIR, 2026.* Formulates remediation selection as an integer program over
attack paths, balancing risk reduction against cost and operational impact.

**What it informs here**

- The remediation planner is an optimisation, not a ranking. A greedy
  ranking can select an expensive set that misses the target; the ILP can
  trade cost against impact explicitly.
- Two constraints are modelled: a cost budget and a service-impact cap. The
  impact cap is the operational guardrail that keeps a plan from breaking
  production.
- The objective maximises risk reduction, and the risk floor is treated as a
  soft constraint so the solver can report `target_met: false` instead of
  returning nothing.

**What it does not transfer**

The runtime and optimality numbers reported by the paper's authors were
obtained on their instances and their solver configuration. The numbers this
toolkit prints come from HiGHS via `scipy.optimize.milp` on the graph under
analysis.

---

## The benchmark: four metrics per intervention

Every candidate intervention is evaluated on four independent metrics.

| # | Metric | Definition | Implementation | Primary source |
| --- | --- | --- | --- | --- |
| 1 | Shortest-path hits | Count of enumerated shortest paths that traverse the candidate | Path enumeration over the attack subgraph | B, C |
| 2 | Betweenness centrality | Fraction of shortest-path pairs whose shortest path traverses the candidate | `networkx.betweenness_centrality` | C |
| 3 | Connection-based reachability | Share of reachable entry/target pairs for which the candidate lies on some path | Pairwise connection analysis | C |
| 4 | Entries disconnected from critical targets | Reachability delta when the candidate is removed | Removal and recount of entry/target pairs | C, E |

The composite score is a weighted sum of the four normalised terms. The
individual terms are always reported next to the composite so that an
analyst who disagrees with the weighting can re-rank without re-running the
collection.

Removal-based evaluation is graph-theoretic and exact with respect to the
supplied graph. It does not model the chance that an attacker finds an
alternative route outside the collected data, and it should not be read as a
probability.

---

## Kerberos and credential exposure: verified against specifications

The credential-exposure techniques are implemented from the specifications so
that every byte is inspectable and every step is reproducible.

| Concern | Specification | Implementation detail verified |
| --- | --- | --- |
| Message encoding | RFC 4120 | Explicit tags; `pvno` `[1]`, `req-body` `[4]`; application tags for ticket (1), AS-REQ (10), AS-REP (11), TGS-REQ (12), KRB-ERROR (30) |
| Key derivation | RFC 3961, RFC 3962 | PBKDF2-HMAC-SHA1 with 4096 iterations, salt `REALM+account`, per-usage constants `0x55\|0xAA\|0x99` |
| RC4-HMAC | RFC 4757 | `usage_str` mapping `{3: 8, 23: 13}` packed little-endian; 8-byte confounder prepended to the plaintext |
| Ciphertext stealing | RFC 3962 | CBC with zero IV, last two blocks swapped, output truncated to `len % 16 or 16` |
| MD4 | RFC 1320 | Round 2 and round 3 constants, and the round 3 word schedule |
| S4U2Self checksum | MS-SFU 2.2.1 | `S4UByteArray` = LE32 name-type + raw name components + realm + `Kerberos`; `Ksign = HMAC-MD5(K, b"signaturekey\0")`; checksum type `-138` encoded minimally as `02 02 ff 76` |
| Roast output formats | Hashcat / John conventions | `13100`/`19600`/`19700` for TGS, `18200`/`32100`/`32200` for AS-REP; RC4 and AES field orders differ and are handled separately |

The encoders were checked byte-for-byte against an independent
implementation and the captured vectors are checked in as regression tests
(`tests/vectors.py`). Two real defects were found and fixed this way: an
incorrect MD4 round-3 schedule, and ciphertext-stealing truncation that used
the block size instead of the plaintext length.

The salt rules follow the KDC's own convention: `REALM+account` for an
AS-REP enc-part and `REALM+service-account` for a ticket enc-part, with the
realm uppercased.

---

## Posture

- The analysis engine is read-only. It reads a graph that was already
  collected.
- The LDAP collector binds, searches and reads. It does not modify objects.
- The remediation planner produces a plan. It does not apply it.
- The Kerberos client defaults to the bundled loopback lab KDC. The lab
  implements pre-authentication, so credential validation behaves the way a
  real KDC behaves rather than the way a toy server behaves.
- The techniques are the ones published in the MITRE ATT&CK catalogue, mapped
  to the relationships in the graph by `exploit/techniques.py`.
