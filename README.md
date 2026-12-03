# Active Directory Attack Path

[![CI](https://github.com/Saiprakash3-ai/active-directory-attack-path/actions/workflows/ci.yml/badge.svg)](https://github.com/Saiprakash3-ai/active-directory-attack-path/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Graph-based attack path intelligence, risk-aware remediation and lab-first
exploitation research tooling for **on-premises Active Directory**.

`adap` takes the directory graph you already have (SharpHound, BloodHound or
the read-only LDAP collector), enumerates the paths an attacker can walk,
ranks the chokepoints that matter, plans the hardening work that breaks the
most paths for the least operational pain, and ships a protocol-real Kerberos
implementation so the credential-exposure techniques can be reproduced and
verified against a local lab KDC instead of a production domain.

Everything in this repository is **read-only against your directory**. The
analysis engine never writes to AD. The Kerberos module implements the
protocol, and its default target is the bundled loopback lab KDC.

---

## Why this exists

Most attack path tooling answers one of two questions badly: "which paths
exist?" or "which object should I fix first?". This project answers both, and
adds a third: "is the technique you are about to run actually going to work,
and can you prove it?"

| Capability | What it does |
| --- | --- |
| Path enumeration | Shortest and bounded all-simple-path enumeration between entry identities and critical targets, filtered by relationship kind |
| Chokepoint metrics | Four benchmark metrics per candidate: shortest-path hits, betweenness centrality, connection-based reachability, and entries disconnected by the intervention |
| Structural analysis | DBSCAN, HDBSCAN and Isolation Forest over graph features with a consensus flag for high-risk nodes |
| Propagation model | Susceptible-infected simulation plus a continuous-time hitting-time estimate for time to compromise |
| Remediation planning | Greedy baseline and a HiGHS-backed ILP that maximises risk reduction under a cost budget and a service-impact cap |
| Session correlation | Logon-event partitioning into sessions with anomaly detection for credential tooling, unusual hosts and privilege assignment |
| ACL analysis | SDDL parsing against the Microsoft-published schemaIDGUIDs, flagging DCSync rights, shadow credentials, SPN writes, delegation writes and pre-authentication removal |
| Kerberos lab | A from-scratch MD4/RC4/AES-CTS implementation, RFC 4120 message encoding, AS-REQ/TGS-REQ exchanges, S4U2Self, and Hashcat/John roast exports |
| CLI and HTTP API | The same engine behind `adap` on the terminal and `adap serve` over HTTP |

---

## Install

```bash
python -m pip install -e .[dev]
```

Or install a published build:

```bash
# From the package index served by GitHub Pages
python -m pip install --extra-index-url https://saiprakash3-ai.github.io/active-directory-attack-path/ active-directory-attack-path

# Or from a release asset (no index required)
python -m pip install https://github.com/Saiprakash3-ai/active-directory-attack-path/releases/download/v0.1.0/active_directory_attack_path-0.1.0-py3-none-any.whl
```

The index is a plain PEP 503 simple index, so `--extra-index-url` keeps
PyPI available for the dependencies. `--index-url` on its own also resolves
the project, but then the dependencies have to come from the index as well.

Python 3.11 or newer. The core dependencies are `networkx`, `numpy`,
`scikit-learn`, `scipy`, `fastapi`, `typer` and `rich`. `ldap3` is optional
and only used by the read-only collector.

## Quick start

```bash
# Analyse the bundled demo graph
adap graph stats      --graph-path data/demo_ad_graph.json
adap graph paths      --graph-path data/demo_ad_graph.json
adap graph chokepoints --graph-path data/demo_ad_graph.json --top-n 10
adap graph remediate  --graph-path data/demo_ad_graph.json --budget 8
adap graph chain      --graph-path data/demo_ad_graph.json --source u-bob --target d-root

# Review a security descriptor
adap sddl "O:BAG:BAD:PAI(A;;FA;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1-2-3-1002)"

# Correlate authentication events
adap sessions --events data/demo_events.jsonl

# Serve the HTTP API
adap serve --host 127.0.0.1 --port 8000
```

### Collect a graph

```bash
# SharpHound / BloodHound JSON
adap graph ingest --output data/domain.json data/collection/*.json

# Or read straight from LDAP (read-only bind and search)
python - <<'PY'
from adap.ingest.ldap_collector import LDAPCollector, LDAPOptions
collector = LDAPCollector(LDAPOptions(host="dc01.lab.local", bind_dn="LAB\\reader", bind_password="..."))
graph = collector.collect()
graph.write_json("data/domain.json")
PY
```

### Reproduce the credential exposure techniques locally

The lab KDC speaks real Kerberos on the loopback interface. It implements
pre-authentication, so a wrong password is rejected the way a real KDC
rejects it.

```bash
# Terminal 1: start the lab KDC
adap exploit lab --realm LAB.LOCAL --port 8888 --seconds 300

# Terminal 2: collect roastable material
adap exploit roast --host 127.0.0.1 --port 8888 \
    --user alice --password 'AlicePassw0rd!' --realm LAB.LOCAL \
    --spn http/web01.lab.local --service-account svc_web --json
```

The output contains ready-to-crack Hashcat and John formats with the correct
mode numbers (13100/19600/19700 for Kerberoast, 18200/32100/32200 for
AS-REP roasting).

Lab accounts:

| Account | Password | Notes |
| --- | --- | --- |
| `alice` | `AlicePassw0rd!` | Pre-authentication required |
| `svc_web` | `SvcWebPassw0rd!` | Holds `http/web01.lab.local` |
| `svc_backup` | `BackupPassw0rd!` | Pre-authentication required |
| `legacy` | `LegacyPassw0rd!` | No pre-authentication, AS-REP roastable |

---

## The four chokepoint metrics

Every intervention is scored with four independent metrics so that a ranking
is never an artefact of one heuristic.

1. **Shortest-path hits** — how many enumerated shortest paths traverse the
   node.
2. **Betweenness centrality** — the structural share of shortest paths that
   pass through the node.
3. **Connection-based reachability** — the share of reachable entry/target
   pairs whose connectivity depends on the node. A node can be valuable even
   when it is not on a shortest path.
4. **Entries disconnected from critical targets** — the reachability delta
   produced by removing the node. This is the intervention metric: it is the
   number of entry identities that can no longer reach a critical target
   once the node is hardened.

The composite score weights the four terms, and every term is reported
alongside it so an analyst can disagree with the weighting without re-running
the analysis.

## Remediation planning

The planner turns the chokepoint metrics into candidate hardening actions,
then solves for the best set under two constraints:

- a **cost budget**, and
- a **service impact cap**, which keeps a plan from breaking production.

The ILP maximises total risk reduction. If the requested reduction target
cannot be met inside the budget, the plan is still returned, and
`target_met` is reported as false rather than silently returning a weaker
plan.

```bash
adap graph remediate --graph-path data/domain.json \
    --budget 20 --target-reduction 0.6 --max-service-impact 1.0 --strategy ilp
```

## HTTP API

`adap serve` exposes the engine over HTTP. Every endpoint takes a graph
document or a path to one.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Liveness probe |
| GET | `/version` | Toolkit version |
| GET | `/edge-kinds` | Relationship kinds, categories and risk weights |
| POST | `/graph/stats` | Node and edge counts, validation issues |
| POST | `/graph/paths` | Enumerated attack paths |
| POST | `/graph/chokepoints` | The four chokepoint metrics |
| POST | `/graph/structure` | Unsupervised clustering consensus |
| POST | `/graph/propagate` | Compromise propagation and time to compromise |
| POST | `/graph/remediate` | Remediation plan |
| POST | `/ingest/sharphound` | Ingest a SharpHound or legacy export |
| POST | `/telemetry/sessions` | Correlate events into sessions |
| POST | `/sddl/analyse` | Analyse a security descriptor |

```bash
curl -s localhost:8000/graph/chokepoints \
  -H 'content-type: application/json' \
  -d '{"path": "data/demo_ad_graph.json", "top_n": 5}' | jq
```

---

## Kerberos implementation notes

The Kerberos module is written from the specifications, not wrapped around an
existing library, because the point is to be able to read every byte that
goes on the wire.

- **RFC 4120** — ASN.1 DER encoding and decoding, explicit tags, application
  tags, `PrincipalName`, `KDC-REQ`, `KDC-REP`, `KRB-ERROR`, `Ticket`,
  `EncryptedData`, `PA-DATA`, `Checksum`.
- **RFC 4757** — RC4-HMAC string-to-key, the `CHKSUM` function and the
  `KERB_CHECKSUM_HMAC_MD5` checksum required by S4U2Self.
- **RFC 3961 / RFC 3962** — AES key derivation, n-fold, CBC with
  ciphertext stealing, HMAC-SHA1-96.
- **RFC 1320** — MD4, implemented from the specification.
- **MS-SFU** — S4U2Self, including the `S4UByteArray` checksum buffer.

The encoders are verified against regression vectors captured from an
independent implementation (see `tests/vectors.py`), and the round-trip
behaviour of the cryptography is covered by `tests/test_crypto.py`.

## Testing

```bash
pytest -q          # 239 tests
ruff check src tests scripts
mypy
```

The lab tests bind a loopback socket and are marked `lab`:

```bash
pytest -q -m "not lab"   # skip the socket tests
```

## Releasing

`main` is protected: every change lands through a pull request, the `ci-gate`
check must pass, and at least one review is required. The `ci-gate` job
aggregates the whole matrix, so it is the single required status check.

To cut a release:

```bash
# 1. bump the version in pyproject.toml and commit through a PR
# 2. tag and push
git tag v0.1.1
git push origin v0.1.1
# 3. publish the GitHub release; this triggers the Publish workflow
gh release create v0.1.1 --generate-notes
```

The `Publish` workflow builds, runs `twine check --strict`, and uploads to
PyPI. It authenticates with either mechanism, and you only need one:

- **Trusted publishing (preferred).** Register this repository as a trusted
  publisher on PyPI: owner `Saiprakash3-ai`, repository
  `active-directory-attack-path`, workflow `publish.yml`, environment
  `pypi`. No secret is stored anywhere.
- **API token.** Create a PyPI API token scoped to this project, add it as the
  `PYPI_API_TOKEN` repository secret, and the workflow uses it instead.

The `pypi` GitHub environment restricts deployments to the `main` branch and
`v*` tags, so a workflow run from a fork cannot publish.

The `Publish index` workflow also runs on every release. It rebuilds the
distributions and republishes the PEP 503 simple index on GitHub Pages, so
the project stays installable with `pip` whether or not the PyPI upload
succeeds.

See [docs/PUBLISHING.md](docs/PUBLISHING.md) for the full setup, including
the trusted publisher registration and the troubleshooting notes.

## Scope and safety

- The analysis engine is read-only. It reads a graph you collected.
- The LDAP collector only binds, searches and reads.
- The Kerberos client targets the bundled lab KDC by default. Pointing it at
  another host is your decision and your authorisation.
- No remediation action is executed against a directory. The planner emits a
  plan; it does not apply it.

## Licence

MIT. See [LICENSE](LICENSE).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module layout and data flow
- [docs/RESEARCH.md](docs/RESEARCH.md) — the research this is built on and
  what it deliberately does not claim
- [docs/PUBLISHING.md](docs/PUBLISHING.md) — releasing to PyPI

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the ground rules. In short: no
inline comments, annotate public functions, keep it read-only against
directories, and pin any cryptographic encoding change to a regression
vector.

Security reports go through GitHub Security Advisories — see
[SECURITY.md](SECURITY.md).
