"""Build a PEP 503 simple index from the distributions in a directory."""

import hashlib
import html
import shutil
from pathlib import Path


def build_index(source: Path, target: Path, project: str) -> None:
    """Write a PEP 503 compliant simple index for one project."""
    normalized = project.lower().replace("_", "-").replace(".", "-")
    project_dir = target / normalized
    project_dir.mkdir(parents=True, exist_ok=True)

    entries = []
    for dist in sorted(source.iterdir()):
        if dist.name.endswith((".whl", ".tar.gz")):
            digest = hashlib.sha256(dist.read_bytes()).hexdigest()
            entries.append((dist.name, digest))

    links = []
    for name, digest in entries:
        quoted = html.escape(name, quote=True)
        links.append(
            f'    <a href="{quoted}#sha256={digest}">{quoted}</a><br/>'
        )

    index = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "  <head>\n"
        '    <meta charset="utf-8">\n'
        '    <meta name="pypi:repository-version" content="1.0">\n'
        f"    <title>Links for {html.escape(project)}</title>\n"
        "  </head>\n"
        "  <body>\n"
        f"    <h1>Links for {html.escape(project)}</h1>\n"
        + "\n".join(links)
        + "\n  </body>\n</html>\n"
    )
    (project_dir / "index.html").write_text(index, encoding="utf-8")

    root = target / "index.html"
    root.write_text(
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "  <head>\n"
        '    <meta charset="utf-8">\n'
        "    <title>Simple index</title>\n"
        "  </head>\n"
        "  <body>\n"
        f'    <a href="{normalized}/">{html.escape(project)}</a><br/>\n'
        "  </body>\n</html>\n",
        encoding="utf-8",
    )

    for name, _ in entries:
        shutil.copy2(source / name, project_dir / name)

    print(f"index written to {target} with {len(entries)} distribution(s)")


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 4:
        print(f"usage: {sys.argv[0]} <dist-dir> <target-dir> <project-name>")
        raise SystemExit(2)
    build_index(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
