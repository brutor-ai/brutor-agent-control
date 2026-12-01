#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The SLSA v1 build provenance predicate of the running GitHub Actions job, for `cosign attest`.

The release workflows attest what they publish with cosign, keyless, as Sigstore attestations
(`cosign attest --type slsaprovenance1` for an image, `cosign attest-blob` for a release asset):
GitHub's own artifact attestations are not available to a private repository on every plan, and
Sigstore's are, the same way in both repositories. cosign wraps this predicate in an in-toto
statement whose subject is the image's or the file's digest, and signs it with the job's OIDC
identity; the certificate names the workflow at the release ref.

The predicate is the one GitHub's attestations write (build type
https://actions.github.io/buildtypes/workflow/v1), so a reader of either finds the same fields:

  - buildDefinition.externalParameters.workflow: the workflow file, its repository and the ref
    it ran at (the top-level workflow: a reusable one is the caller's);
  - buildDefinition.internalParameters.github: the event, the repository's and owner's ids and
    the runner environment;
  - buildDefinition.resolvedDependencies: the repository at the commit that was built;
  - runDetails: the builder (the runner environment) and the run's URL, attempt included.

Everything comes from the job's environment (the GITHUB_* and RUNNER_ENVIRONMENT variables the
runner sets); a missing or malformed one refuses, so a predicate never names a guessed value.
Standard library only.

    python3 scripts/slsa_provenance.py OUT.json     # writes the predicate
    python3 scripts/slsa_provenance.py --self-test
"""
import json
import os
import re
import sys

BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"

REQUIRED = ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_REPOSITORY_ID", "GITHUB_REPOSITORY_OWNER_ID",
            "GITHUB_WORKFLOW_REF", "GITHUB_REF", "GITHUB_SHA", "GITHUB_EVENT_NAME", "GITHUB_RUN_ID",
            "GITHUB_RUN_ATTEMPT", "RUNNER_ENVIRONMENT")

# <owner>/<repository>/.github/workflows/<file>@<ref>
WORKFLOW_REF = re.compile(r"^(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(?P<path>\.github/workflows/[^@]+\.ya?ml)@(?P<ref>refs/\S+)$")
SHA = re.compile(r"^[0-9a-f]{40}$")
DIGITS = re.compile(r"^[0-9]+$")


class Refused(Exception):
    pass


def predicate(env):
    """The predicate of the job whose environment is `env`; Refused when it is incomplete."""
    missing = [k for k in REQUIRED if not env.get(k)]
    if missing:
        raise Refused("not in the job's environment: %s" % ", ".join(missing))
    m = WORKFLOW_REF.match(env["GITHUB_WORKFLOW_REF"])
    if not m:
        raise Refused("GITHUB_WORKFLOW_REF is not <owner>/<repository>/.github/workflows/<file>@<ref>: %r"
                      % env["GITHUB_WORKFLOW_REF"])
    if m.group("repo") != env["GITHUB_REPOSITORY"]:
        raise Refused("the workflow %s is not of the repository %s" % (m.group("repo"), env["GITHUB_REPOSITORY"]))
    if not SHA.match(env["GITHUB_SHA"]):
        raise Refused("GITHUB_SHA is not a commit: %r" % env["GITHUB_SHA"])
    for k in ("GITHUB_REPOSITORY_ID", "GITHUB_REPOSITORY_OWNER_ID", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        if not DIGITS.match(env[k]):
            raise Refused("%s is not a number: %r" % (k, env[k]))
    server = env["GITHUB_SERVER_URL"].rstrip("/")
    if not server.startswith("https://"):
        raise Refused("GITHUB_SERVER_URL is not https: %r" % server)
    repo_url = "%s/%s" % (server, env["GITHUB_REPOSITORY"])
    return {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {
                "workflow": {
                    "ref": m.group("ref"),
                    "repository": repo_url,
                    "path": m.group("path"),
                },
            },
            "internalParameters": {
                "github": {
                    "event_name": env["GITHUB_EVENT_NAME"],
                    "repository_id": env["GITHUB_REPOSITORY_ID"],
                    "repository_owner_id": env["GITHUB_REPOSITORY_OWNER_ID"],
                    "runner_environment": env["RUNNER_ENVIRONMENT"],
                },
            },
            "resolvedDependencies": [
                {
                    "uri": "git+%s@%s" % (repo_url, env["GITHUB_REF"]),
                    "digest": {"gitCommit": env["GITHUB_SHA"]},
                },
            ],
        },
        "runDetails": {
            "builder": {"id": "%s/actions/runner/%s" % (server, env["RUNNER_ENVIRONMENT"])},
            "metadata": {
                "invocationId": "%s/actions/runs/%s/attempts/%s"
                                % (repo_url, env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"]),
            },
        },
    }


SAMPLE = {
    "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_REPOSITORY": "brutor-ai/brutor-agent-control",
    "GITHUB_REPOSITORY_ID": "1",
    "GITHUB_REPOSITORY_OWNER_ID": "2",
    "GITHUB_WORKFLOW_REF": "brutor-ai/brutor-agent-control/.github/workflows/publish-images.yml@refs/tags/v1.2.3",
    "GITHUB_REF": "refs/tags/v1.2.3",
    "GITHUB_SHA": "a" * 40,
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_RUN_ID": "3",
    "GITHUB_RUN_ATTEMPT": "1",
    "RUNNER_ENVIRONMENT": "github-hosted",
}


def self_test():
    p = predicate(SAMPLE)
    assert p["buildDefinition"]["externalParameters"]["workflow"] == {
        "ref": "refs/tags/v1.2.3", "repository": "https://github.com/brutor-ai/brutor-agent-control",
        "path": ".github/workflows/publish-images.yml"}
    assert p["buildDefinition"]["resolvedDependencies"][0]["digest"] == {"gitCommit": "a" * 40}
    for k in REQUIRED:
        try:
            predicate(dict(SAMPLE, **{k: ""}))
        except Refused:
            continue
        raise AssertionError("an empty %s is accepted" % k)
    print("slsa_provenance: self-test passed")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    if len(argv) != 1 or argv[0].startswith("-"):
        print(__doc__.strip().split("\n\n")[-1], file=sys.stderr)
        return 2
    try:
        p = predicate(os.environ)
    except Refused as e:
        print("slsa_provenance: %s" % e, file=sys.stderr)
        return 1
    with open(argv[0], "w", encoding="utf-8") as fh:
        json.dump(p, fh, indent=1, sort_keys=True)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
