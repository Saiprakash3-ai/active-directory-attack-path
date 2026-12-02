# Contributing

Thanks for taking a look. This is a research-grade toolkit, so the bar is
that the code is verifiable and the claims are bounded.

## Getting set up

```bash
python -m pip install -e ".[dev]"
pytest -q
ruff check src tests scripts
mypy
```

Python 3.11 or newer. The project targets 3.11, 3.12 and 3.13 in CI on both
Linux and Windows.

## Ground rules

- **No comments.** Docstrings are fine and encouraged. Inline `#` comments
  are not used in this codebase; keep it that way.
- **Type annotations on public functions.** `mypy` runs with
  `disallow_untyped_defs = false`, but new public functions should still be
  annotated.
- **Line length is 110.** `ruff` enforces it.
- **Read-only against directories.** Nothing in this repository may modify a
  directory object, an ACL or a credential store. If a feature would need to
  do that, it belongs outside this project.

## What a good pull request looks like

- A test that fails before the change and passes after it.
- A note in `docs/RESEARCH.md` if the change alters how a published result is
  interpreted or bounded.
- No new runtime dependency without a matching entry in `pyproject.toml` and
  `requirements.txt`.

## The cryptographic code

`src/adap/exploit/krb_crypto.py` and `src/adap/exploit/kerberos.py` implement
RFC 3961, RFC 3962, RFC 4120, RFC 4757 and RFC 1320 from the specifications.
Changes there are reviewed against the specification text, not against
another implementation.

The encoders are pinned to regression vectors in `tests/vectors.py`. If you
change an encoding, regenerate the vectors and say so in the pull request
body, with the source of truth you compared against.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open a public issue for a vulnerability
report.
