"""Run the installer against a local copy of the runner's native archive."""

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from threading import Thread

from prepare import DIST, archive_name, installer, installer_name, verify_archive


def exercise(target, tag, root, origin):
    version = tag.removeprefix("v")
    name = archive_name(target)
    digest = verify_archive(DIST / name)
    download = root / "adornhq/devtools/releases/download" / tag / name
    download.parent.mkdir(parents=True)
    shutil.copyfile(DIST / name, download)
    script = installer(installer_name(target), version, {target: digest})
    script = script.replace("https://github.com", origin)
    home = root / "Test User"
    home.mkdir()
    env = os.environ.copy()
    if os.name == "nt":
        # Never touch the real user's PATH. Use an isolated key for this test.
        import winreg
        key = "Software\\AdornTest-" + root.name
        script = script.replace("CreateSubKey('Environment')", f"CreateSubKey('{key}')")
        assert key in script
        env["LOCALAPPDATA"] = str(home)
        exe = home / "Adorn/bin/adorn.exe"
        command = ["pwsh", "-NoProfile", "-NonInteractive", "-Command",
                   f"$ErrorActionPreference = 'Stop'; irm {origin}/install.ps1 | iex"]
        unsupported = {"PROCESSOR_ARCHITECTURE": "ARM64", "PROCESSOR_ARCHITEW6432": ""}
    else:
        env.update(HOME=str(home), SHELL="/bin/bash")
        exe = home / ".local/bin/adorn"
        command = ["sh", "-c", f"curl -fsSL {origin}/install.sh | sh"]
        fake = root / "bin"
        fake.mkdir()
        (fake / "uname").write_text("#!/bin/sh\necho unsupported\n")
        (fake / "uname").chmod(0o755)
        unsupported = {"PATH": f"{fake}:{env['PATH']}"}

    (root / installer_name(target)).write_text(script)

    def install(*, overrides=None, fail=False):
        result = subprocess.run(command, env={**env, **(overrides or {})}, timeout=90)
        if bool(result.returncode) != fail:
            raise SystemExit(f"Unexpected install exit status {result.returncode}")

    install(overrides=unsupported, fail=True)
    assert not exe.exists()
    install()
    assert subprocess.check_output([exe, "--version"], text=True).strip() == f"adorn {version}"
    subprocess.run([exe, "--help"], check=True)
    subprocess.run([exe, "update", "--help"], check=True)
    commands = json.loads(subprocess.check_output([exe, "commands", "--json"]))
    available = {(c["group"], c["name"]) for c in commands}
    assert {("marketplaces", "list"), ("publishers", "change"), ("appearance", "update"),
            ("customers", "get-app")} <= available
    binary = exe.read_bytes()
    install()
    assert exe.read_bytes() == binary
    exe.write_bytes(b"old version")
    install()
    assert exe.read_bytes() == binary
    if os.name == "nt":
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as reg:
            path, _ = winreg.QueryValueEx(reg, "Path")
            assert path.split(";").count(str(exe.parent)) == 1
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
    else:
        assert (home / ".bashrc").read_text().count(".local/bin") == 1

    # Corrupt bytes and a missing asset must both leave an existing install usable.
    download.write_bytes(b"corrupt")
    install(fail=True)
    assert exe.read_bytes() == binary
    download.unlink()
    install(fail=True)
    assert exe.read_bytes() == binary


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        handler = partial(SimpleHTTPRequestHandler, directory=folder)
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                exercise(*sys.argv[1:], Path(folder), f"http://127.0.0.1:{server.server_port}")
            finally:
                server.shutdown()
