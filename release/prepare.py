"""Build with cargo-dist and assemble only the files meant for public download."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import urlopen
import zipfile

# Native GitHub runners and SHA-256 pins for cargo-dist 0.34.0 itself.
RUNNERS = {
    "aarch64-apple-darwin": ("macos-15", "d1eec30e63eed23e5a5bd48fe96eae314799811bffca254ec1d2264638ba1890"),
    "x86_64-apple-darwin": ("macos-15-intel", "6aa89bb1e7c18f51ae8b148ce2fc6ab00ac46ed8173d4f2ed9afa12101218773"),
    "aarch64-unknown-linux-gnu": ("ubuntu-22.04-arm", "58efb33edf01342875bfd0c3ce2befa9d73075579ca1b3e5dd75b98c88f92e83"),
    "x86_64-unknown-linux-gnu": ("ubuntu-22.04", "7fee44ff3ff71ed0064b32d4ec62fee6b58bd37c5887b12a86aedddc5af0c7b5"),
    "x86_64-pc-windows-msvc": ("windows-2025", "7bb53fbc998321f77a3bbb044084a52747c8ed041cf6d6a604802aa57b9c80c6"),
}
DIST = Path("target/distrib")
PUBLIC = Path("target/public")


def archive_name(target):
    return "adorn-cli-" + target + (".zip" if "windows" in target else ".tar.gz")


def installer_name(target):
    return "install.ps1" if "windows" in target else "install.sh"


def installer(name, version, checksums):
    content = Path("release", name + ".in").read_text().replace("@VERSION@", version)
    for target, digest in checksums.items():
        if installer_name(target) != name:
            continue
        key = f"@SHA256_{target}@"
        if content.count(key) != 1:
            raise SystemExit(f"Expected one placeholder for {target}")
        content = content.replace(key, digest)
    return content


def build(target, dist_version):
    host = subprocess.check_output(["rustc", "-vV"], text=True).splitlines()
    if f"host: {target}" not in host:
        raise SystemExit(f"Expected a native {target} runner")
    if shutil.which("dist"):
        dist = "dist"
    else:
        ext = "zip" if os.name == "nt" else "tar.xz"
        url = f"https://github.com/axodotdev/cargo-dist/releases/download/v{dist_version}/cargo-dist-{target}.{ext}"
        with urlopen(url, timeout=60) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != RUNNERS[target][1]:
            raise SystemExit("cargo-dist checksum mismatch")
        exe = "dist.exe" if os.name == "nt" else "dist"
        dist = Path("target/tools") / exe
        dist.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                dist.write_bytes(archive.read(exe))
        else:
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                dist.write_bytes(archive.extractfile(f"cargo-dist-{target}/{exe}").read())
            dist.chmod(0o755)

    if subprocess.check_output([dist, "--version"], text=True).strip() != f"cargo-dist {dist_version}":
        raise SystemExit(f"Expected cargo-dist {dist_version}")
    subprocess.run([dist, "build", "--artifacts=local", "--target", target], check=True)
    subprocess.run(["git", "diff", "--exit-code", "--", "Cargo.lock"], check=True)


def verify_archive(path):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            if archive.namelist() != ["adorn.exe"] or archive.testzip() is not None:
                raise SystemExit(f"Unexpected ZIP contents in {path}")
    else:
        root = path.name.removesuffix(".tar.gz")
        with tarfile.open(path) as archive:
            files = [m for m in archive if not (m.isdir() and m.name == root)]
            if len(files) != 1 or files[0].name != f"{root}/adorn" or not files[0].isfile():
                raise SystemExit(f"Unexpected tar contents in {path}")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    checksum = path.with_name(path.name + ".sha256").read_text().strip()
    if checksum not in (f"{digest} *{path.name}", f"{digest}  {path.name}"):
        raise SystemExit(f"Invalid checksum for {path}")
    return digest


def assemble(version):
    # Never publish the distribution directory wholesale. It may contain build metadata.
    checksums = {}
    with tempfile.TemporaryDirectory(dir=DIST.parent) as directory:
        stage = Path(directory)
        for target in RUNNERS:
            name = archive_name(target)
            digest = verify_archive(DIST / name)
            shutil.copyfile(DIST / name, stage / name)
            (stage / (name + ".sha256")).write_bytes(f"{digest} *{name}\n".encode())
            checksums[target] = digest
        for name in ("install.sh", "install.ps1"):
            content = installer(name, version, checksums)
            if "@SHA256_" in content:
                raise SystemExit(f"Unknown target in {name}")
            (stage / name).write_bytes(content.encode())
        if PUBLIC.exists():
            shutil.rmtree(PUBLIC)
        stage.rename(PUBLIC)


if __name__ == "__main__":
    workspace = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version=1", "--no-deps"]
    ))
    version = next(p["version"] for p in workspace["packages"] if p["name"] == "adorn-cli")
    config = workspace["metadata"]["dist"]
    if set(config["targets"]) != RUNNERS.keys():
        raise SystemExit("The runner matrix must cover every configured target")
    if not re.fullmatch(r"(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}", version):
        raise SystemExit("Only stable X.Y.Z releases are supported")

    match sys.argv[1:]:
        case ["plan"]:
            tag = f"v{version}"
            if os.getenv("GITHUB_REF_TYPE") == "tag" and os.getenv("GITHUB_REF_NAME") != tag:
                raise SystemExit(f"Expected tag {tag}")
            matrix = [{"target": t, "runner": r} for t, (r, _) in RUNNERS.items()]
            print(f"tag={tag}")
            print("matrix=" + json.dumps({"include": matrix}))
        case ["build", target] if target in RUNNERS:
            build(target, config["cargo-dist-version"])
        case ["assemble"]:
            assemble(version)
        case _:
            raise SystemExit("Usage: python release/prepare.py plan | build TARGET | assemble")
