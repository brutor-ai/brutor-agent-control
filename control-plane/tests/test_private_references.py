# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Nothing in this repository cites a record its reader cannot open: an
internal design document, a review finding, a plan step, a decision, the
nickname of a build, the day something was decided. The rule or the reason
is written where it applies.

Both editions are in this repository, and what it says reaches the reader in
more places than its comments: the OpenAPI documents the Admin Console is
generated from, the database column comments, the CLI's output and the error
messages. The rules, the public standards that may be cited and the scanner's
own examples are in `scripts/private_references.py` at the repository root:
the one scanner, which every component's test imports.

A migration is named by its full revision id (`a193_approval_window_epochs`),
which is the name of a file under `alembic/versions/`; the short number on
its own is the nickname of a build and is reported.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from tests import siblings

ROOT = Path(__file__).resolve().parents[1]

# The one scanner, at the repository root.
SCANNER = "scripts/private_references.py"
private_references = siblings.repository_module(SCANNER, ROOT)
Declared = private_references.Declared

# Tracked files the scan does not read: this file spells out what it looks
# for; the seed icons are base64 image data, in which any letter and number
# can stand together.
NOT_SCANNED = (
    "tests/test_private_references.py",
    "app/database/seed_icons.py",
)

# Public things this repository cites beyond the scanner's own lists.
DECLARED = Declared(
    rfcs={
        1123: "Requirements for Internet Hosts -- Application and Support",
        3161: "Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)",
        4180: "Common Format and MIME Type for Comma-Separated Values (CSV) Files",
        4193: "Unique Local IPv6 Unicast Addresses",
        4514: "Lightweight Directory Access Protocol (LDAP): String Representation of Distinguished Names",
        5322: "Internet Message Format",
        5952: "A Recommendation for IPv6 Address Text Representation",
        6598: "IANA-Reserved IPv4 Prefix for Shared Address Space",
        6962: "Certificate Transparency",
        9111: "HTTP Caching",
        9942: "CBOR Object Signing and Encryption (COSE) Receipts",
    },
    sections={
        "164.": "45 CFR Part 164, the HIPAA Security and Breach Notification Rules",
        "{section}": "a section of 45 CFR Part 164 filled into a HIPAA citation",
    },
    terms={
        "P50": "the 50th percentile of a latency distribution",
        "P95": "the 95th percentile of a latency distribution",
        "P99": "the 99th percentile of a latency distribution",
        "R1": "DeepSeek R1, a published model",
        "M3": "MiniMax M3, a published model",
        "K2": "Moonshot Kimi K2, a published model",
        "K3": "Moonshot Kimi K3, a published model",
        "F401": "pyflakes: a module is imported and not used",
        "F811": "pyflakes: a name is defined again before it is used",
        "A10": "NVIDIA A10, a GPU model",
        "a100": "NVIDIA A100, a GPU model, as a node label",
    },
    names={
        "brutor-cli": "the CLI's crate (cli/crates/brutor-cli) in this repository's cli/: public",
    },
    dated={
        "app/database/provider_data/": "model catalogues: release and retirement dates of models",
        "scripts/gen_framework_docs.py": "writes the framework catalogues' dates into the docs pages",
        "app/services/compliance/catalogs/": (
            "framework catalogues: the day each legal text was checked, the day obligations apply"
        ),
        "tests/fixtures/seed_recording_community.json": "recorded seed rows: the model catalogue",
        "tests/fixtures/assurance_report_corpus.json": "recorded Assurance Reports: the instants of the runs they report",
        "enterprise/tests/fixtures/seed_recording_enterprise.json": "recorded seed rows: the model catalogue",
        "THIRD_PARTY_LICENSES": "generated: third-party licence texts, quoted as their authors wrote them",
        "enterprise/THIRD_PARTY_LICENSES": "generated: third-party licence texts, quoted as their authors wrote them",
    },
)

# References that stay for now, each with the reason. Each entry is the
# scanner's line for it; when the reason goes away the line disappears and the
# entry has to be deleted here (the second test fails until it is). Nothing is
# added to this list to make the first test pass.
KNOWN: dict = {}

# The Enterprise package (`enterprise/`) is not published: its reader works
# with the private repositories it talks to, reads or tests against, and it
# names them. The Community tree names none of them.
WORKS_WITH = "the Enterprise package works with it: it reads, calls or tests against it"
NAMED_BY_THE_ENTERPRISE_PACKAGE = {
    "brutor-discovery-sdk": WORKS_WITH,
    "brutor-gateway-kb-uploader": WORKS_WITH,
    "brutor-gateway-test": WORKS_WITH,
    "brutor-kb-connector-sync": WORKS_WITH,
    "brutor-license": WORKS_WITH,
    "brutor-mcp-registry": WORKS_WITH,
    "brutor-trial-service": WORKS_WITH,
}


def _named_by_the_enterprise_package(line: str) -> bool:
    name, _, rest = line.partition(":")
    kind, _, cited = rest.partition(": ")[2].partition(": ")
    return (
        name.startswith("enterprise/")
        and kind == "private repository or record"
        and cited.lower() in NAMED_BY_THE_ENTERPRISE_PACKAGE
    )


COMMUNITY_FILES = 1200


def _scan() -> tuple[list[str], int]:
    report, read = private_references.scan(str(ROOT), NOT_SCANNED, DECLARED)
    return [line for line in report if not _named_by_the_enterprise_package(line)], read


def test_nothing_cites_a_record_the_reader_cannot_open():
    report, read = _scan()
    # The Community tree alone (1,238 files in the public layout when this was set, the history being
    # one baseline revision); the Enterprise
    # half (`enterprise/tests/test_private_references.py`) holds a checkout
    # with `enterprise/` to more than 1,500.
    assert read > COMMUNITY_FILES, f"the scan read only {read} files"
    left = [line for line in report if line not in KNOWN]
    assert not left, (
        f"{len(left)} references to private records "
        "(write the rule out, or delete):\n" + "\n".join(left)
    )


def test_every_known_reference_is_still_there():
    report, _ = _scan()
    gone = sorted(set(KNOWN) - set(report))
    assert not gone, "no longer found; delete from KNOWN:\n" + "\n".join(gone)


def test_every_name_the_enterprise_package_may_carry_is_needed():
    if not (ROOT / "enterprise").is_dir():
        siblings.absent(f"the Enterprise package is not in this tree: {ROOT / 'enterprise'} does not exist")
    report, _ = private_references.scan(str(ROOT), NOT_SCANNED, DECLARED)
    named = {line.rsplit(": ", 1)[1].lower() for line in report if _named_by_the_enterprise_package(line)}
    for name, reason in NAMED_BY_THE_ENTERPRISE_PACKAGE.items():
        assert name in private_references.PRIVATE_REPOSITORIES, name
        assert len(reason) > 20, name
        assert name in named, f"enterprise/ no longer names {name}; delete it"


def test_the_reference_scan_finds_each_kind_and_leaves_public_standards_alone():
    private_references.check_the_scanner()


# The root workflow runs the one scanner over the repository root; each
# component's suite scans its own directory with it.
ROOT_SCAN = f"python3 {SCANNER} . "


def test_the_scanner_is_the_one_at_the_repository_root():
    """No component carries a copy of the scanner: there is one file, and the
    root workflow runs it."""
    root = siblings.monorepo_root(ROOT)
    if root is None:
        siblings.absent(f"{ROOT} is not the {siblings.THIS}/ directory of a git repository: no root to look at")
    copies = [
        path
        for path in subprocess.run(
            ["git", "-C", str(root), "ls-files", "*private_references.py"], capture_output=True, text=True, check=True
        ).stdout.splitlines()
        if path.rsplit("/", 1)[-1] == "private_references.py" and path != SCANNER
    ]
    assert copies == [], f"copies of {SCANNER}; import the one at the root instead"
    workflow = root / ".github" / "workflows" / "repository.yml"
    if not workflow.is_file():
        siblings.absent(f"{workflow} does not exist: nothing runs the scanner over the repository root")
    assert ROOT_SCAN in workflow.read_text(encoding="utf-8"), f"{workflow} does not run {ROOT_SCAN.strip()}"
