# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A stand-in for Sigstore in the installers' tests: no network, no keys.

A "bundle" here is JSON naming the sha256 of the bytes it signs, the certificate identity and the
OIDC issuer: what a real Sigstore bundle binds. `sign` writes one; the `cosign` and `gh`
commands below verify one the way the real tools do (the blob's digest, then the exact identity
and issuer asked for), so the installers' decisions are what is under test: which identity they
demand, that they refuse what does not verify, and that they never install it.

    fake_sigstore.py cosign verify-blob --bundle B --certificate-identity I
                                         --certificate-oidc-issuer O [--trusted-root F] FILE
    fake_sigstore.py cosign verify-blob-attestation --bundle B --type slsaprovenance1
                                         --certificate-identity I --certificate-oidc-issuer O
                                         [--trusted-root F] FILE
    fake_sigstore.py gh attestation verify FILE --repo R --signer-workflow W --source-ref REF
                                         --cert-oidc-issuer O --deny-self-hosted-runners

Every call is appended to $FAKE_SIGSTORE_LOG. Any other flag (a regexp identity, an ignored
transparency log) is refused, so an installer that loosens its check fails its tests.
"""
import hashlib
import json
import os
import sys

ISSUER = "https://token.actions.githubusercontent.com"


def digest(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def sign(path, identity, issuer=ISSUER):
    """<path>.sigstore.json: a bundle binding path's bytes to identity and issuer."""
    with open(path + ".sigstore.json", "w", encoding="utf-8") as fh:
        json.dump({"fake": {"sha256": digest(path), "identity": identity, "issuer": issuer}}, fh)


def attest(path, repo, workflow, ref):
    """<path>.provenance.json: the attestation `gh attestation verify` finds for path's bytes."""
    with open(path + ".provenance.json", "w", encoding="utf-8") as fh:
        json.dump({"sha256": digest(path), "repo": repo, "workflow": workflow, "ref": ref}, fh)


def attest_blob(path, identity, issuer=ISSUER):
    """<path>.provenance.sigstore.json: the SLSA provenance of path's bytes, attested keyless with
    cosign (`cosign attest-blob --type slsaprovenance1`) as identity."""
    with open(path + ".provenance.sigstore.json", "w", encoding="utf-8") as fh:
        json.dump({"fake": {"sha256": digest(path), "identity": identity, "issuer": issuer,
                            "type": "slsaprovenance1"}}, fh)


def _flags(args, allowed, switches=()):
    out, rest, i = {}, [], 0
    while i < len(args):
        a = args[i]
        if a in switches:
            out[a] = True
            i += 1
        elif a.startswith("--"):
            if a not in allowed:
                raise SystemExit("fake: flag %s is not one the installers may use" % a)
            out[a] = args[i + 1]
            i += 2
        else:
            rest.append(a)
            i += 1
    return out, rest


def cosign(args):
    if args[:1] not in (["verify-blob"], ["verify-blob-attestation"]):
        raise SystemExit("fake cosign: only verify-blob and verify-blob-attestation")
    attestation = args[0] == "verify-blob-attestation"
    allowed = {"--bundle", "--certificate-identity", "--certificate-oidc-issuer", "--trusted-root"}
    f, rest = _flags(args[1:], allowed | ({"--type"} if attestation else set()))
    if set(f) < {"--bundle", "--certificate-identity", "--certificate-oidc-issuer"} or len(rest) != 1:
        raise SystemExit("fake cosign: %s needs --bundle, an exact identity, the issuer and one file" % args[0])
    if attestation and f.get("--type") != "slsaprovenance1":
        raise SystemExit("fake cosign: the installers verify the SLSA provenance (--type slsaprovenance1)")
    if "--trusted-root" in f and not os.path.isfile(f["--trusted-root"]):
        raise SystemExit("fake cosign: no trusted root")
    try:
        with open(f["--bundle"], encoding="utf-8") as fh:
            b = json.load(fh)["fake"]
    except (OSError, ValueError, KeyError):
        print("Error: bundle does not parse", file=sys.stderr)
        return 1
    if b["sha256"] != digest(rest[0]):
        print("Error: invalid signature when validating ASN.1 encoded signature", file=sys.stderr)
        return 1
    if b["identity"] != f["--certificate-identity"]:
        print("Error: none of the expected identities matched what was in the certificate, got subjects [%s]"
              % b["identity"], file=sys.stderr)
        return 1
    if b["issuer"] != f["--certificate-oidc-issuer"]:
        print("Error: expected oidc issuer not found in certificate", file=sys.stderr)
        return 1
    if attestation and b.get("type") != f["--type"]:
        print("Error: none of the attestations matched the predicate type", file=sys.stderr)
        return 1
    print("Verified OK", file=sys.stderr)
    return 0


def gh(args):
    if args[:2] != ["attestation", "verify"]:
        raise SystemExit("fake gh: only attestation verify")
    f, rest = _flags(args[2:], {"--repo", "--signer-workflow", "--source-ref", "--cert-oidc-issuer"},
                     switches=("--deny-self-hosted-runners",))
    if not f.get("--deny-self-hosted-runners") or len(rest) != 1:
        raise SystemExit("fake gh: the installers deny self-hosted runners")
    # The attestation of these bytes, wherever the installer put its private copy.
    found = None
    for d in os.environ.get("FAKE_PROVENANCE_DIRS", "").split(os.pathsep):
        p = os.path.join(d, os.path.basename(rest[0]) + ".provenance.json")
        if d and os.path.isfile(p):
            found = p
    if not found:
        print("Error: no attestations found", file=sys.stderr)
        return 1
    with open(found, encoding="utf-8") as fh:
        p = json.load(fh)
    want = {"sha256": digest(rest[0]), "repo": f.get("--repo"), "workflow": f.get("--signer-workflow"),
            "ref": f.get("--source-ref")}
    if p != want or f.get("--cert-oidc-issuer") != ISSUER:
        print("Error: verifying with issuer \"sigstore.dev\": no matching attestation", file=sys.stderr)
        return 1
    return 0


def main(argv):
    with open(os.environ["FAKE_SIGSTORE_LOG"], "a", encoding="utf-8") as fh:
        fh.write(json.dumps(argv) + "\n")
    tool, args = argv[0], argv[1:]
    return {"cosign": cosign, "gh": gh}[tool](args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
