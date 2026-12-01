# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`keyring`: the installation keyring from the command line.

    <entry> keyring status
    <entry> keyring stage [--activation-delay SECONDS]
    <entry> keyring activate
    <entry> keyring retire --kid KID [--split-asserted-ids]
    <entry> keyring reencrypt
    <entry> keyring verify
    <entry> keyring rewrap --new-master-key-file PATH
    <entry> keyring rewrap --backend NAME

The same changes as the rotation API (`app/services/keyring/service.py`),
for an operator at the console of the installation, and the one change the
API does not make: `rewrap --new-master-key-file`, which re-wraps every key
version's root under a new `ENCRYPTION_KEY` before the components restart
with it. `rewrap --backend` re-wraps every root under a key backend's current
key, as the API does. The new master
secret is read from a file (`-` for standard input), never from the command
line. `verify` opens every stored envelope with this process's keyring and
writes nothing (exit status 1 when one does not open): the check after a
restore, or after a move to the Enterprise Edition. Nothing printed is key
material. Every change is a key event and a
record in the admin audit log of the tenant `default`, with the operator.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import uuid
from datetime import datetime, timezone
from typing import List, Optional

from app.services.keyring.errors import KeyringError

COMMAND = "keyring"


def _operator() -> str:
    try:
        return f"cli:{getpass.getuser()}"
    except Exception:  # noqa: BLE001 - no user name: the command still says it was the command line
        return "cli"


def _read_secret(source: str) -> bytes:
    text = sys.stdin.read() if source == "-" else open(source, encoding="utf-8").read()
    return text.rstrip("\r\n").encode("utf-8")


def _record(engine, action: str, kid: Optional[str], success: bool, details: dict) -> None:
    from sqlalchemy.orm import Session

    from app.database.models.admin import TenantAdminAuditLog

    with Session(bind=engine) as db:
        db.add(TenantAdminAuditLog(
            id=str(uuid.uuid4()), tenant_id="default", admin_id=None, action=action,
            resource_type="keyring_version", resource_id=kid, request_method="CLI",
            request_path=f"{COMMAND} {action}", success=success,
            details={"operator": _operator(), **details}, timestamp=datetime.now(timezone.utc),
        ))
        db.commit()


def main(arguments: List[str]) -> int:
    parser = argparse.ArgumentParser(prog=COMMAND, description="The installation keyring: status and rotation.")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status", help="the versions, their states and the re-encryption report")
    stage = sub.add_parser("stage", help="stage a new key version")
    stage.add_argument("--activation-delay", type=int, default=None, metavar="SECONDS")
    sub.add_parser("activate", help="record the staged version's activation (after its time)")
    retire = sub.add_parser("retire", help="retire a decrypt_only version nothing is left under")
    retire.add_argument("--kid", required=True)
    retire.add_argument("--split-asserted-ids", action="store_true",
                        help="retire the keying version though it keys the asserted run and session ids: "
                             "every asserted run and session then starts anew")
    sub.add_parser("reencrypt", help="run the re-encryption job now")
    sub.add_parser("verify", help="open every stored envelope and write nothing")
    rewrap = sub.add_parser("rewrap", help="re-wrap every root under a key backend's current key, or under a new "
                                           "ENCRYPTION_KEY")
    target = rewrap.add_mutually_exclusive_group(required=True)
    target.add_argument("--backend", metavar="NAME", help="local or a configured provider backend")
    target.add_argument("--new-master-key-file", metavar="PATH")
    options = parser.parse_args(arguments)

    from app.database import engine
    from app.services.config_manager import ConfigManager
    from app.services.keyring import reencrypt, service
    from app.services.oauth.encryption_service import EncryptionService

    encryption = EncryptionService(config_manager=ConfigManager(validate=False))
    actor = _operator()
    try:
        if options.action == "status":
            sys.stdout.write(json.dumps(service.status(engine, encryption.master), indent=2, default=str) + "\n")
            return 0
        if options.action == "verify":
            results = reencrypt.verify_all(engine, encryption)
            out = [r.to_dict() if r else {"store": c.name, "error": err} for c, r, err in results]
            sys.stdout.write(json.dumps(out, indent=2) + "\n")
            failed = [c.name for c, r, err in results if err is not None or r.failed]
            opened = sum(r.opened for _c, r, _e in results if r)
            if failed:
                sys.stderr.write(f"keyring verify: values that do not open in: {', '.join(failed)}\n")
                return 1
            sys.stderr.write(f"keyring verify: every stored envelope opens ({opened})\n")
            return 0
        if options.action == "reencrypt":
            service.activate_due(engine)
            results = reencrypt.run_locked(engine, encryption)
            if results is None:
                sys.stderr.write("keyring: another process is running the re-encryption job\n")
                return 1
            out = [r.to_dict() if r else {"store": c.name, "error": err} for c, r, err in results]
            sys.stdout.write(json.dumps(out, indent=2) + "\n")
            _record(engine, "keyring_reencrypt", None, True,
                    {"rewrapped": sum(r.rewrapped for _c, r, _e in results if r)})
            return 0 if all(err is None for _c, _r, err in results) else 1
        if options.action == "stage":
            delay = options.activation_delay or service.DEFAULT_ACTIVATION_DELAY_SECS
            change = service.stage(engine, encryption.master, actor, delay)
        elif options.action == "activate":
            change = service.activate(engine, actor)
            if change is None:
                sys.stdout.write("keyring: nothing is staged\n")
                return 0
        elif options.action == "retire":
            change = service.retire(engine, actor, options.kid, options.split_asserted_ids)
        elif options.backend:
            change = service.rewrap_under(engine, encryption.master, actor, options.backend)
        else:
            change = service.rewrap(engine, encryption.master, _read_secret(options.new_master_key_file), actor)
    except KeyringError as e:
        _record(engine, f"keyring_{options.action}", getattr(options, "kid", None), False, {"error": str(e)})
        sys.stderr.write(f"keyring {options.action}: refused: {e}\n")
        return 1
    _record(engine, change.action, change.kid, True, change.details)
    sys.stdout.write(json.dumps({"action": change.action, "kid": change.kid, **change.details}, indent=2) + "\n")
    if options.action == "rewrap" and not options.backend:
        sys.stdout.write("Restart every component (control plane, core gateway, KB workers) with the new "
                         "ENCRYPTION_KEY now: until then, none of them can load a changed keyring.\n")
    return 0
