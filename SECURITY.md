# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub Security Advisories
on this repository. Do not open a public issue for a vulnerability report.

Please include:

- the affected component,
- the steps to reproduce,
- the expected and observed behaviour,
- the environment (OS, Python version, package versions).

## Scope and posture

This toolkit performs **read-only** analysis of Active Directory data that you
have already collected, and it implements the Kerberos protocol against a
bundled loopback lab KDC by default.

- The graph engine does not write to a directory.
- The LDAP collector binds, searches and reads.
- The remediation planner produces a plan; it does not apply it.
- The Kerberos client targets the loopback lab KDC unless explicitly pointed
  elsewhere.

If you point the Kerberos client at a host you are not authorised to test,
you are the operator of that action and you are responsible for it.

## Credentials

Never commit credentials. The repository has a `.gitignore` entry for
`secrets/` and `scope.local.yaml`, and the lab accounts in
`src/adap/exploit/lab.py` are fixed demo values for an isolated realm.
