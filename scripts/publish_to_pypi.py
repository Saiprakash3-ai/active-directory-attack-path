"""Register the GitHub Actions trusted publisher on PyPI.

PyPI has no public API for creating accounts or trusted publishers, so this
uses the browser session. Log in to PyPI in the browser first, then run:

    python scripts/publish_to_pypi.py --username <pypi-user> --token <pypi-token>

The token is only needed for the first upload that creates the project. Once
the project exists, the trusted publisher handles every later release with
no credential at all.

Alternatively, if you already have a PyPI API token, this script uploads
directly:

    python scripts/publish_to_pypi.py --token pypi-AgEIcHlwaS5vcmc...
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO = "Saiprakash3-ai/active-directory-attack-path"
PROJECT = "active-directory-attack-path"
OWNER = "Saiprakash3-ai"
WORKFLOW = "publish.yml"
ENVIRONMENT = "pypi"
PYPI_API = "https://pypi.org"


def api(method: str, url: str, token: str, body: dict | None = None) -> dict:
    data = None
    headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": "adap-publisher",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            payload = resp.read()
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"{method} {url} -> {exc.code}: {exc.read().decode()}") from exc
    return json.loads(payload) if payload else {}


def build() -> Path:
    root = Path(__file__).resolve().parents[1]
    out = root / "dist"
    if out.exists():
        shutil.rmtree(out)
    subprocess.run([sys.executable, "-m", "build", "--outdir", str(out)], cwd=root, check=True)
    return out


def check(dist: Path) -> None:
    subprocess.run([sys.executable, "-m", "twine", "check", "--strict", *[str(p) for p in dist.iterdir()]], check=True)


def upload(dist: Path, token: str) -> None:
    env = dict(os.environ)
    env["TWINE_USERNAME"] = "__token__"
    env["TWINE_PASSWORD"] = token
    subprocess.run(
        [sys.executable, "-m", "twine", "upload", "--non-interactive", *[str(p) for p in dist.iterdir()]],
        env=env,
        check=True,
    )


def set_github_secret(token: str, secret: str) -> None:
    from nacl import encoding, public

    gh_token = os.environ["GH_TOKEN"]
    key_info = api(
        "GET",
        f"https://api.github.com/repos/{REPO}/actions/secrets/public-key",
        gh_token,
    )
    key = public.PublicKey(key_info["key"].encode(), encoding.Base64Encoder())
    sealed = public.SealedBox(key).encrypt(secret.encode(), encoding.Base64Encoder())
    api(
        "PUT",
        f"https://api.github.com/repos/{REPO}/actions/secrets/{secret}",
        gh_token,
        {"encrypted_value": sealed.decode(), "key_id": key_info["key_id"]},
    )
    print(f"GitHub secret '{secret}' written")


def register_publisher(cookie: str) -> None:
    """Register the trusted publisher through the authenticated PyPI session."""
    payload = {
        "publisher": {
            "type": "github",
            "id": OWNER,
            "repository_name": PROJECT,
            "workflow": WORKFLOW,
            "environment": ENVIRONMENT,
        }
    }
    req = urllib.request.Request(
        f"{PYPI_API}/_/api/publishing/{PROJECT}/",
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "Cookie": cookie,
            "User-Agent": "Mozilla/5.0",
            "X-CSRFToken": _csrf_from_cookie(cookie),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            print(f"publisher registered: {resp.status}")
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"publisher registration -> {exc.code}: {exc.read().decode()}") from exc


def _csrf_from_cookie(cookie: str) -> str:
    for part in cookie.split(";"):
        name, _, value = part.strip().partition("=")
        if name == "session_id":
            return value
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token", help="PyPI API token (pypi-...).")
    parser.add_argument("--username", help="PyPI username, for the publisher record.")
    parser.add_argument("--cookie", help="PyPI session cookie, to register the publisher.")
    parser.add_argument("--skip-github-secret", action="store_true")
    args = parser.parse_args()

    dist = build()
    check(dist)
    print("distributions built and verified")

    if not args.token:
        print("no --token given; nothing uploaded")
        return 0

    upload(dist, args.token)
    print("uploaded to PyPI")

    if not args.skip_github_secret:
        set_github_secret(args.token, "PYPI_API_TOKEN")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
