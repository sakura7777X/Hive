#!/usr/bin/env python3
"""Packs one release into a single file that can set up a server from nothing.

    python deploy/kit/make_kit.py --version 0.1.8 --programs dist --web apps/web/dist --out dist

Takes the built programs (the names the install scripts download), the built web entry, and
from this repository the install scripts, service files and guides, and writes
`hive-<version>-kit.tar.gz` into --out. Optional: --desktop (an installer, repeatable) and
--front-site (a folder with site/ and door.js, see deploy/front-site/install.sh).

Nothing in the kit is secret: no keys, no domain, no entry path. The guides in docs/guide say
how to use it. Standard library only; runs on Linux, macOS and Windows.
"""

import argparse
import hashlib
import io
import sys
import tarfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SERVER = "hive-server-x86_64-unknown-linux-musl"
# What a first deployment cannot do without; other platforms' programs are added when present.
REQUIRED = [
    SERVER,
    "hive-agent-x86_64-unknown-linux-musl",
    "hive-agent-compact-x86_64-unknown-linux-musl",
    "hive-x86_64-unknown-linux-musl",
    "hive-agent-x86_64-pc-windows-msvc.exe",
    "hive-x86_64-pc-windows-msvc.exe",
]
TEXT = {".sh", ".md", ".service", ".timer", ".toml", ".txt"}


class Kit:
    """The files of the kit by path; text files keep LF whatever this machine checked out."""

    def __init__(self, root: str):
        self.root = root
        self.files: dict[str, tuple[bytes, bool]] = {}

    def add(self, path: str, data: bytes, run: bool = False) -> None:
        if path in self.files:
            sys.exit(f"twice in the kit: {path}")
        self.files[path] = (data, run)

    def copy(self, path: str, source: Path, run: bool = False) -> None:
        data = source.read_bytes()
        if source.suffix in TEXT or source.name == "Caddyfile":
            data = data.replace(b"\r\n", b"\n")
        self.add(path, data, run)

    def tree(self, path: str, folder: Path) -> None:
        files = sorted(p for p in folder.rglob("*") if p.is_file())
        if not files:
            sys.exit(f"nothing in {folder}")
        for p in files:
            self.copy(f"{path}/{p.relative_to(folder).as_posix()}", p)

    def sums(self, under: str = "") -> bytes:
        rows = []
        for path, (data, _) in sorted(self.files.items()):
            if path.startswith(under):
                rows.append(f"{hashlib.sha256(data).hexdigest()}  {path[len(under):]}\n")
        return "".join(rows).encode()

    def write(self, out: Path) -> None:
        now = int(time.time())
        with tarfile.open(out, "w:gz", format=tarfile.PAX_FORMAT, compresslevel=9) as tar:
            for path, (data, run) in sorted(self.files.items()):
                info = tarfile.TarInfo(f"{self.root}/{path}")
                info.size, info.mtime = len(data), now
                info.mode = 0o755 if run else 0o644
                info.uname = info.gname = "root"
                tar.addfile(info, io.BytesIO(data))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--version", required=True, help="e.g. 0.1.8 (no leading v)")
    ap.add_argument("--programs", required=True, type=Path)
    ap.add_argument("--web", required=True, type=Path, help="the built web entry (index.html inside)")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--desktop", action="append", default=[], type=Path)
    ap.add_argument("--front-site", type=Path)
    a = ap.parse_args()

    missing = [n for n in REQUIRED if not (a.programs / n).is_file()]
    if missing:
        sys.exit("missing programs: " + ", ".join(missing))
    if not (a.web / "index.html").is_file():
        sys.exit(f"no index.html in {a.web}")

    kit = Kit(f"hive-{a.version}")
    deploy = REPO / "deploy"
    readme = (deploy / "kit" / "README.md").read_text(encoding="utf-8")
    kit.add("README.md", readme.replace("{{VERSION}}", a.version).encode())
    for guide in sorted((REPO / "docs" / "guide").glob("*.md")):
        kit.copy(f"docs/{guide.name}", guide)

    kit.copy("server/hive-server", a.programs / SERVER, run=True)
    kit.tree("server/web", a.web)
    kit.copy("server/Caddyfile", deploy / "caddy" / "Caddyfile")
    kit.copy("server/hive-server.service", deploy / "systemd" / "hive-server.service")
    for part in ("geo", "ddns"):
        for f in sorted((deploy / part).iterdir()):
            kit.copy(f"server/{part}/{f.name}", f, run=f.suffix == ".sh")

    for name in ("install.sh", "install-home.sh", "install.ps1"):
        kit.copy(f"releases/{name}", deploy / "install" / name)
    programs = f"releases/v{a.version}/"
    for f in sorted(a.programs.iterdir()):
        if f.is_file() and f.name.startswith(("hive-agent-", "hive-x86_64-", "hive-aarch64-")):
            kit.copy(programs + f.name, f)
    kit.add(programs + "SHA256SUMS", kit.sums(programs))

    if a.front_site:
        kit.tree("front-site/site", a.front_site / "site")
        kit.copy("front-site/door.js", a.front_site / "door.js")
        kit.copy("front-site/install.sh", deploy / "front-site" / "install.sh")
    for f in a.desktop:
        kit.copy(f"desktop/{f.name}", f)

    kit.add("SHA256SUMS", kit.sums())
    a.out.mkdir(parents=True, exist_ok=True)
    out = a.out / f"hive-{a.version}-kit.tar.gz"
    kit.write(out)
    print(f"{out}  {out.stat().st_size} bytes, {len(kit.files)} files")


if __name__ == "__main__":
    main()
