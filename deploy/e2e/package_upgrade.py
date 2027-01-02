# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The upgrade of a Compose package with real Docker: an installation of a
released Community package, left on the machine, upgraded by this package
(deploy/compose) with its data. It pulls images and runs two stacks (a few
minutes):

    python3 deploy/e2e/package_upgrade.py <the deploy/compose folder of a released package> [<image tag>]

The folder comes from brutor-agent-control-packages-<tag>.tar.gz of a
release; the image tag is the one this package runs (default: the old
package's release; this package's own once it is published).

Everything runs in copies under a temporary folder, with a Compose project,
volume and network names of its own (brutortest<random>-...) and ports 2xxxx,
so no other installation on the machine is touched; it removes what it made.
What it holds:

  1. the old package starts and its administrator creates a resource group;
  2. stopped (its data kept), this package's plain start refuses that data,
     names the old folder and the two choices, and starts nothing; an upgrade
     from a decoy folder (the old package with another DB_PASSWORD) is refused,
     as its password does not open the database, and leaves nothing behind;
  3. ./docker-start.sh --upgrade-from <old folder> backs up into the old
     folder, carries its .env, labels the volumes and starts: the old
     administrator signs in with the old password and the group is there;
  4. a second plain start is quiet, and Compose offers to recreate nothing.

Nothing secret is printed. Exit status 0: every step held.
"""

from __future__ import annotations

import json
import re
import secrets
import shutil
import subprocess
import urllib.request
from pathlib import Path

import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import person  # noqa: E402 - beside this file

COMMUNITY = Path(__file__).resolve().parents[1] / "compose"
PORTS = {"BRUTOR_ADMIN_CONSOLE_PORT": "23012", "BRUTOR_CONTROL_PLANE_PORT": "25060",
         "BRUTOR_GATEWAY_PORT": "28110", "DB_PORT": "25442", "WITNESS_PORT": "28310"}
BASE = f"http://localhost:{PORTS['BRUTOR_CONTROL_PLANE_PORT']}"


def _isolate(src: Path, dst: Path, prefix: str, version: str | None) -> None:
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("enterprise", "upgrade-backups"))
    compose = dst / "docker-compose.yml"
    text = compose.read_text()
    text = re.sub(r"^name: brutor-agent-control$", f"name: {prefix}-agent-control", text, flags=re.M)
    text = re.sub(r"^    name: brutor-", f"    name: {prefix}-", text, flags=re.M)
    compose.write_text(text)
    env = (dst / ".env").read_text()
    for name, port in PORTS.items():
        env = re.sub(rf"^{name}=.*$", f"{name}={port}", env, flags=re.M)
    if version:
        env = re.sub(r"^BRUTOR_VERSION=.*$", f"BRUTOR_VERSION={version}", env, flags=re.M)
    (dst / ".env").write_text(env)


def _run(folder: Path, *args: str) -> subprocess.CompletedProcess:
    script = "docker-start.sh" if (folder / "docker-start.sh").exists() else "start.sh"
    return subprocess.run(["bash", script, "--no-cloud-ranges", *args], cwd=folder,
                          capture_output=True, text=True, timeout=1200, stdin=subprocess.DEVNULL)


def _value(folder: Path, name: str) -> str:
    return re.search(rf"^{name}=(.*)$", (folder / ".env").read_text(), re.M).group(1)


def _call(method: str, path: str, token: str = "", body: dict | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(
        f"http://localhost:{PORTS['BRUTOR_CONTROL_PLANE_PORT']}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        return error.code, {}


def _sign_in(password: str, keep: Path) -> str:
    # The administrator has a second factor, before the upgrade and after it.
    return person.sign_in(BASE, "admin", password, str(keep))


def _groups(token: str) -> list[str]:
    status, body = _call("GET", "/v1/admin/resource-groups", token)
    assert status == 200
    items = body if isinstance(body, list) else body.get("groups") or body.get("items") or body.get("resource_groups") or []
    return [g.get("name") for g in items]


def upgrade(source: Path, images: str, tmp_path: Path) -> None:
    prefix = f"brutortest{secrets.token_hex(3)}"
    old, new = tmp_path / "old", tmp_path / "new"
    _isolate(source, old, prefix, None)
    images = images or _value(old, "BRUTOR_VERSION")
    _isolate(COMMUNITY, new, prefix, images)
    try:
        # 1. The old installation, with something of its own.
        done = _run(old)
        assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-3000:]
        old_password = _value(old, "BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD")
        status, _ = _call("POST", "/v1/admin/resource-groups", _sign_in(old_password, tmp_path / "authenticator"),
                          {"name": "upgrade-probe", "display_name": "Upgrade probe", "description": "before"})
        assert status in (200, 201)
        subprocess.run(["docker", "compose", "down"], cwd=old, capture_output=True, check=True)

        # 2. A plain start of the new package on that data: refused.
        done = _run(new)
        assert done.returncode == 1
        assert "hold data no installation is named on" in done.stderr, done.stderr
        assert f"--upgrade-from {old.resolve()}" in done.stderr
        assert not subprocess.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={prefix}-agent-control"],
                                  capture_output=True, text=True).stdout.strip()

        # A decoy: the old package's folder with another database password.
        decoy = tmp_path / "decoy"
        shutil.copytree(old, decoy)
        (decoy / ".env").write_text(re.sub(r"^DB_PASSWORD=.*$", "DB_PASSWORD=" + secrets.token_hex(24),
                                            (decoy / ".env").read_text(), flags=re.M))
        done = _run(new, "--upgrade-from", str(decoy))
        assert done.returncode == 1, done.stdout[-3000:] + done.stderr[-3000:]
        assert "does not open with DB_USER and DB_PASSWORD" in done.stderr, done.stderr[-3000:]
        assert not (decoy / "upgrade-backups").exists() or not any((decoy / "upgrade-backups").iterdir())
        assert not subprocess.run(["docker", "ps", "-aq", "--filter", f"name={prefix}-agent-control-upgrade-"],
                                  capture_output=True, text=True).stdout.strip()

        # 3. The upgrade.
        done = _run(new, "--upgrade-from", str(old))
        assert done.returncode == 0, done.stdout[-4000:] + done.stderr[-4000:]
        assert "Upgraded: Community Edition" in done.stdout
        assert "doesn't match configuration" not in done.stdout + done.stderr
        assert (old / "UPGRADED.txt").exists() and (old / "docker-compose.yml.upgraded").exists()
        backups = list((old / "upgrade-backups").iterdir())
        assert len(backups) == 1 and list(backups[0].glob("postgres-*.dump"))
        assert _value(new, "BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD") == old_password
        assert "upgrade-probe" in _groups(_sign_in(old_password, tmp_path / "authenticator"))
        labels = subprocess.run(["docker", "volume", "inspect", "-f", '{{index .Labels "ai.brutor.installation"}}',
                                 f"{prefix}-postgres-data"], capture_output=True, text=True).stdout.strip()
        assert labels == _value(new, "BRUTOR_DEPLOYMENT_ID")
        for secret in (old_password, _value(new, "DB_PASSWORD"), _value(new, "ENCRYPTION_KEY")):
            assert secret not in done.stdout + done.stderr

        # 4. Again, as any later start.
        subprocess.run(["docker", "compose", "down"], cwd=new, capture_output=True, check=True)
        done = _run(new)
        assert done.returncode == 0, done.stderr[-3000:]
        assert "another installation" not in done.stderr and "Recreate" not in done.stdout + done.stderr
    finally:
        for folder in (new, old):
            if (folder / "docker-compose.yml").exists():
                subprocess.run(["docker", "compose", "down", "--remove-orphans"], cwd=folder, capture_output=True)
        volumes = subprocess.run(["docker", "volume", "ls", "-q", "--filter", f"name={prefix}-"],
                                 capture_output=True, text=True).stdout.split()
        if volumes:
            subprocess.run(["docker", "volume", "rm", *volumes], capture_output=True)


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3) or not (Path(argv[1]) / "docker-compose.yml").is_file():
        print(__doc__)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        upgrade(Path(argv[1]).resolve(), argv[2] if len(argv) == 3 else "", Path(tmp))
    print("package upgrade: every step held")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
