#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A Brutor.* NuGet package is pushed author-signed with Brutor's code-signing certificate, unless
the owner has turned author signing off, explicitly.

    nuget_signature.py mode VALUE [--output FILE]
        VALUE is the repository variable NUGET_AUTHOR_SIGNING. Writes `author=required` or
        `author=disabled` to FILE ($GITHUB_OUTPUT; appended) or prints it, and the mode to the
        log. Fails closed: only the exact value
        `disabled` turns author signing off; unset, `required` or anything else is `required`
        (an unexpected value is named in a warning), and a release without the pinned
        certificate then stops at the signing job with the reason
    nuget_signature.py pin PIN_FILE
        exits 2 when the pin is missing or is not one SHA-256 fingerprint: the certificate is not
        registered yet, and nothing may be signed or pushed
    nuget_signature.py check VERIFY_OUTPUT --pin PIN_FILE [--repository] [--today YYYY-MM-DD]
        reads the output of `dotnet nuget verify --all -v detailed <package>` and exits 1 unless:
          - the package verified ("Successfully verified package");
          - it has an author signature, made with the certificate whose SHA-256 fingerprint is
            the pinned one (a package signed by any other certificate fails);
          - the author signature is timestamped (RFC 3161), so it stays valid after the
            certificate expires;
          - the certificate is valid for more than RENEW_DAYS more days (the job fails before the
            certificate expires, naming the renewal);
          - with --repository (a package downloaded from nuget.org after the push): nuget.org's
            repository countersignature or signature is there too.
    nuget_signature.py check-repository VERIFY_OUTPUT --owner OWNER
        author signing is off (NUGET_AUTHOR_SIGNING=disabled): exits 1 unless the package nuget.org
        serves verified and carries nuget.org's repository signature naming OWNER (the nuget.org
        account) among its owners. That says nuget.org served the package the account published,
        not who built it; the run summary says the author signature is off

The pin is `scripts/nuget-certificate.sha256`: one line, the certificate's SHA-256 fingerprint
(upper-case hex, as `dotnet nuget verify` prints it), committed when the owner registers the
certificate on the nuget.org account. It is public: a fingerprint names a certificate, it is not
a secret. Standard library only.
"""
import argparse
import datetime
import re
import sys

RENEW_DAYS = 30
FINGERPRINT = re.compile(r"^[0-9A-F]{64}$")
NO_PIN = ("no code-signing certificate is pinned (%s): the owner registers Brutor's certificate on "
          "the nuget.org account and commits its SHA-256 fingerprint there; until then no Brutor.* "
          "package is signed or pushed. To publish with nuget.org's repository signature only, the "
          "owner sets the repository variable NUGET_AUTHOR_SIGNING to disabled")


AUTHOR_SIGNING_VARIABLE = "NUGET_AUTHOR_SIGNING"


def author_signing(value):
    """("required" | "disabled", a warning or None) for the variable's value. Only the exact
    `disabled` turns author signing off."""
    if value == "disabled":
        return "disabled", ("%s=disabled: the packages are pushed without Brutor's author signature; "
                            "nuget.org's repository signature is the only one" % AUTHOR_SIGNING_VARIABLE)
    if value in (None, "", "required"):
        return "required", None
    return "required", ("%s is %r, neither `required` nor `disabled`: author signing stays required"
                        % (AUTHOR_SIGNING_VARIABLE, value))


class Refused(Exception):
    pass


def read_pin(path):
    try:
        with open(path, encoding="utf-8") as fh:
            lines = [l.strip() for l in fh if l.strip() and not l.lstrip().startswith("#")]
    except FileNotFoundError:
        raise Refused(NO_PIN % path)
    if len(lines) != 1 or not FINGERPRINT.match(lines[0].upper()):
        raise Refused(NO_PIN % path)
    return lines[0].upper()


def _sections(text):
    """{signature type: the lines of its section} of a detailed verify output (trace lines dropped)."""
    out, cur = {}, None
    for line in text.splitlines():
        if line.startswith("trace:"):
            continue
        m = re.match(r"^Signature type: (\w+)\s*$", line)
        if m:
            cur = m.group(1)
            out[cur] = []
            continue
        if cur is not None:
            if line.startswith("Successfully verified package") or re.match(r"^Verifying \S+\s*$", line):
                cur = None
                continue
            out[cur].append(line)
    return out


def _date(s):
    return datetime.datetime.strptime(s.strip(), "%m/%d/%Y %H:%M:%S").date()


def problems(text, pin, today, repository=False):
    out = []
    if not re.search(r"^Successfully verified package '[^']+'\.\s*$", text, re.M):
        out.append("the package did not verify")
    sections = _sections(text)
    author = sections.get("Author")
    if author is None:
        out.append("no author signature (a repository signature alone says who served the package, not who built it)")
    else:
        body = "\n".join(author)
        signer = body.split("Timestamp:", 1)[0]
        m = re.search(r"^\s+SHA256 hash: ([0-9A-F]{64})\s*$", signer, re.M)
        if not m:
            out.append("the author certificate has no SHA-256 fingerprint in the output")
        elif m.group(1) != pin:
            out.append("the author certificate is %s, not the pinned %s" % (m.group(1), pin))
        if not re.search(r"^Timestamp: .+$", body, re.M):
            out.append("the author signature is not timestamped")
        v = re.search(r"^\s+Valid from: (.+?) to (.+?)\s*$", signer, re.M)
        if not v:
            out.append("the author certificate's validity is not in the output")
        else:
            left = (_date(v.group(2)) - today).days
            if left <= RENEW_DAYS:
                out.append("the code-signing certificate expires on %s (%d days): the owner renews it, registers "
                           "the new one on nuget.org and updates scripts/nuget-certificate.sha256"
                           % (_date(v.group(2)).isoformat(), left))
    if repository and "Repository" not in sections:
        out.append("no nuget.org repository signature: the package is not the one nuget.org serves")
    return out


def repository_problems(text, owner):
    """Why a package nuget.org serves, published without an author signature, fails (empty: it passes)."""
    out = []
    if not re.search(r"^Successfully verified package '[^']+'\.\s*$", text, re.M):
        out.append("the package did not verify")
    repository = _sections(text).get("Repository")
    if repository is None:
        out.append("no nuget.org repository signature: the package is not the one nuget.org serves")
    else:
        m = re.search(r"^Owners: (.+?)\s*$", "\n".join(repository), re.M)
        owners = [o.strip() for o in m.group(1).split(",")] if m else []
        if owner not in owners:
            out.append("nuget.org's repository signature does not name the owner %s (owners: %s)"
                       % (owner, ", ".join(owners) or "none"))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pin")
    p.add_argument("pin_file")
    c = sub.add_parser("check")
    c.add_argument("verify_output")
    c.add_argument("--pin", required=True)
    c.add_argument("--repository", action="store_true")
    c.add_argument("--today", type=lambda s: datetime.date.fromisoformat(s), default=datetime.date.today())
    m = sub.add_parser("mode")
    m.add_argument("value", nargs="?", default="")
    m.add_argument("--output")
    r = sub.add_parser("check-repository")
    r.add_argument("verify_output")
    r.add_argument("--owner", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "mode":
        mode, warning = author_signing(a.value)
        if warning:
            print("::warning::%s" % warning)
        if a.output:
            with open(a.output, "a", encoding="utf-8") as fh:
                fh.write("author=%s\n" % mode)
            print("author signing: %s" % mode)
        else:
            print("author=%s" % mode)
        return 0
    if a.cmd == "check-repository":
        with open(a.verify_output, encoding="utf-8") as fh:
            found = repository_problems(fh.read(), a.owner)
        for f in found:
            print("::error::%s: %s" % (a.verify_output, f))
        if not found:
            print("%s: nuget.org's repository signature, owner %s; no author signature is required (%s=disabled)"
                  % (a.verify_output, a.owner, AUTHOR_SIGNING_VARIABLE))
        return 1 if found else 0
    try:
        pin = read_pin(a.pin_file if a.cmd == "pin" else a.pin)
    except Refused as e:
        print("::error::%s" % e)
        return 2
    if a.cmd == "pin":
        print("pinned certificate %s" % pin)
        return 0
    with open(a.verify_output, encoding="utf-8") as fh:
        found = problems(fh.read(), pin, a.today, a.repository)
    for f in found:
        print("::error::%s: %s" % (a.verify_output, f))
    if not found:
        print("%s: author-signed with the pinned certificate, timestamped" % a.verify_output)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
