# PyPI publishing

Two things must be true before the `Publish` workflow can upload to PyPI.
Either one is sufficient on its own.

## Option 1 — Trusted publishing (preferred, no stored secret)

This is the recommended path. Nothing is stored in GitHub; the workflow
proves its identity to PyPI with a short-lived OIDC token.

### Step 1 — register the publisher

Create a PyPI account if you do not have one, then open
<https://pypi.org/manage/account/publishing/> and add a pending publisher
with exactly these values:

| Field | Value |
| --- | --- |
| Provider | GitHub |
| Owner | `Saiprakash3-ai` |
| Repository name | `active-directory-attack-path` |
| Workflow name | `publish.yml` |
| Environment name | `pypi` |

The workflow name must be the file name, not the workflow display name. The
workflow in this repository is named `Publish` but the file is
`publish.yml`, and PyPI matches on the file name.

Registering it as a *pending* publisher is enough for the very first upload,
which is what creates the project.

### Step 2 — publish a release

```bash
gh release create v0.1.0 --generate-notes
```

That triggers `Publish`, which builds, verifies and uploads. Once the project
exists on PyPI, move the pending publisher to the project's publishing
settings so it is tied to the project rather than the name.

## Option 2 — API token

Use this if you would rather not deal with trusted publishing.

### Step 1 — create a token

At <https://pypi.org/manage/account/token/> create an API token scoped to
the `active-directory-attack-path` project. Name it something recognisable,
such as `adap-github-actions`.

### Step 2 — store it in GitHub

```bash
export GH_TOKEN=<your github token>
python scripts/publish_to_pypi.py --token pypi-AgEIcHlwaS5vcmc...
```

The script builds the distributions, runs `twine check --strict`, uploads to
PyPI, and stores the token as the `PYPI_API_TOKEN` repository secret so the
workflow can use it on later releases.

To only store the secret without uploading:

```bash
export GH_TOKEN=<your github token>
python scripts/publish_to_pypi.py --token pypi-... --skip-github-secret
```

## Verification

After a successful publish:

```bash
python -m pip install active-directory-attack-path
python -m pip install --upgrade active-directory-attack-path
```

Or check the index directly:

```bash
curl -s https://pypi.org/pypi/active-directory-attack-path/json | jq .info.version
```

## Troubleshooting

**`invalid-publisher: valid token, but no corresponding publisher`**

The OIDC token was minted correctly but PyPI does not recognise the
publisher. Check that the owner, repository name, workflow file name and
environment name on the PyPI side match the table above exactly, including
the `.yml` suffix on the workflow.

**`Tag "v0.1.0" is not allowed to deploy to pypi due to environment
protection rules`**

The `pypi` environment restricts deployments to the `main` branch and `v*`
tags. Add the tag pattern if the release tag does not match:

```bash
curl -X POST \
  -H "Authorization: Bearer $GH_TOKEN" \
  -H "Content-Type: application/json" \
  https://api.github.com/repos/Saiprakash3-ai/active-directory-attack-path/environments/pypi/deployment-branch-policies \
  -d '{"type":"tag","name":"v*"}'
```

**`NonInteractive: Credential not found for API token`**

No credential reached the upload step. Either the `PYPI_API_TOKEN` secret is
missing (use trusted publishing) or the workflow is running outside the
`pypi` environment, which is where the secret is scoped.
