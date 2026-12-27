"""Generate THIRD-PARTY.txt notices for a release binary build."""

import argparse
import json
import re
import subprocess
import tomllib
from collections import defaultdict
from pathlib import Path

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
LOCAL_PATH_RE = re.compile(rb"file://|/(home|Users|root|tmp|var/tmp|dev/shm)/|[.]cargo/")


def collect_dependencies(target: str, features: list[str]):
    cmd = [
        "cargo",
        "metadata",
        "--locked",
        "--format-version",
        "1",
        "--filter-platform",
        target,
        "--no-default-features",
    ]
    if features:
        cmd.extend(["--features", ",".join(features)])
    data = json.loads(subprocess.check_output(cmd))
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n["deps"] for n in data["resolve"]["nodes"]}
    members = set(data["workspace_members"])
    (root_id,) = [i for i in members if packages[i]["name"] == "oxi-env-exec"]

    pending, seen = [root_id], set()
    while pending:
        ident = pending.pop()
        if ident in seen:
            continue
        seen.add(ident)
        pkg = packages[ident]
        if any("proc-macro" in t["kind"] for t in pkg["targets"]):
            continue
        if ident not in members:
            yield pkg
        for dep in nodes[ident]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                pending.append(dep["pkg"])


def read_notice(path: Path) -> bytes:
    if path.resolve() != path:
        raise SystemExit(f"Invalid license path: {path}")
    text = path.read_bytes()
    if not text.strip() or LOCAL_PATH_RE.search(text):
        raise SystemExit(f"Empty notice or local path in notice: {path}")
    return text


MIT_TEMPLATE = b"""Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def collect_documents(root: Path, pkg: dict):
    licenses = set()
    if pkg.get("license_file"):
        licenses.add(root / pkg["license_file"])
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        upper = path.name.upper()
        if upper.startswith(("LICENSE", "LICENCE", "UNLICENSE", "COPYING")) or (
            path.parent.name.upper() == "LICENSES"
        ):
            licenses.add(path)
        elif upper.startswith(("COPYRIGHT", "NOTICE", "AUTHORS")):
            yield str(path.relative_to(root)), read_notice(path)
    if licenses:
        for path in sorted(licenses):
            yield str(path.relative_to(root)), read_notice(path)
        return
    declared = pkg.get("license") or ""
    if "Apache-2.0" in declared:
        apache = Path("LICENSE").resolve()
        yield "Repository Apache-2.0 LICENSE", read_notice(apache)
        return
    if declared == "MIT":
        yield "Standard MIT License text", MIT_TEMPLATE
        return
    raise SystemExit(f"Missing license text for {pkg['name']} {pkg['version']} ({declared})")


def main():
    parser = argparse.ArgumentParser(description="Generate THIRD-PARTY.txt for oxi-env-exec")
    parser.add_argument("--target", required=True, help="Rust target triple")
    parser.add_argument(
        "--features",
        default="",
        help="Comma-separated Cargo features (empty for default core)",
    )
    args = parser.parse_args()
    features = [f.strip() for f in args.features.split(",") if f.strip()]

    lock = tomllib.loads(Path("Cargo.lock").read_text())
    checksums = {
        (p["name"], p["version"]): p["checksum"]
        for p in lock["package"]
        if p.get("source") == REGISTRY
    }

    packages = sorted(
        collect_dependencies(args.target, features),
        key=lambda p: (p["name"], p["version"]),
    )
    texts = defaultdict(list)
    feature_label = ",".join(features) if features else "default-core"
    print(f"oxi-env-exec ({args.target}, features: {feature_label}), normal Cargo dependencies")
    print("Package, version, declared license, source URL, SHA-256\n")
    for pkg in packages:
        name, version, source = pkg["name"], pkg["version"], pkg["source"]
        label = f"{name} {version}"
        if source != REGISTRY:
            raise SystemExit(f"Unexpected non-crates.io source for {label}: {source}")
        url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
        checksum = checksums[name, version]
        print(label, pkg.get("license") or "See license file", url, checksum)
        root = Path(pkg["manifest_path"]).parent.resolve()
        for title, text in collect_documents(root, pkg):
            texts[text].append(f"{label} / {title}")

    for text, titles in texts.items():
        print("\n" + "=" * 72)
        print(*titles, sep="\n")
        print("\n" + text.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    main()
