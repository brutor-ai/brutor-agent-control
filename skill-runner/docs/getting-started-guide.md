# Getting started: the Skill Runner from source

This guide runs the Skill Runner on your machine, sends it one script by
hand, and then puts it behind a Core Gateway that runs from source. For what
skills are and how an agent uses them, read
<https://docs.brutor.ai/agent-skills/>; for the sandbox as an operator sees
it, <https://docs.brutor.ai/agent-skills/sandbox/>.

The runner runs every script in a sandbox of its own (Linux namespaces, no
capabilities, a private root, seccomp, Landlock where the kernel has it,
network only through its egress proxy) and
checks that sandbox when it starts. The sandbox needs Linux: on macOS or
Windows run the runner in its container, as below. A runner whose self-test
fails starts, answers `503` on `/health` and runs nothing.

## 1. What you need

- Docker (the runner image builds from the `Dockerfile` here, with the Core
  Gateway's pinned toolchain, Rust 1.100.0), or a Linux host with Rust 1.100,
  unprivileged user namespaces (kernel 5.14 or later) for `cargo run`, and the
  interpreters for the scripts you will run on `PATH`: `python3`, `bash`,
  `node`, and `tsx` for TypeScript.
- `openssl`, `curl` and `python3` for the steps below.
- Nothing else for steps 2 and 3: the runner needs no database, no Redis and
  no other service.

## 2. Start it

```bash
docker build -t brutor-skill-runner-dev .
export BRUTOR_SKILL_RUNNER_JWT_SECRET="$(openssl rand -hex 32)"
docker run -d --name skill-runner-dev -p 127.0.0.1:8210:8210 \
  --read-only --tmpfs /tmp:size=256m,mode=1777 --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --security-opt seccomp=../deploy/compose/skill-runner-seccomp.json \
  -e BRUTOR_SKILL_RUNNER_JWT_SECRET brutor-skill-runner-dev
```

These are the packages' settings; the seccomp profile is Docker's default plus
`unshare` and `sethostname`, which the sandbox needs (under Docker's default
profile the self-test fails), less the set-id calls and `memfd_create`, with
`ioctl` only for the requests the runner and its scripts use. The runner refuses to start if the secret is
missing or shorter than 32 characters.

```bash
curl -s http://localhost:8210/health
# {"status":"ok",
#  "sandbox":{"backend":"native","memory_limit":{"mechanism":"rlimit","detail":"the cgroup file system at /sys/fs/cgroup is read-only …"},
#   "checks":{"core_unreachable":"pass",…},"checked_at":"…"}}
```

`memory_limit` says how a script's memory limit is held. In a container, as
here and in the packages, it is `rlimit`: each process is capped by the
kernel and the runner sums them every 20 ms, so a burst shorter than that
can pass the limit (never the container's own memory limit, and with no
privilege gained; the packages are the same). With a cgroup v2 subtree delegated to the runner's user
(a Linux host with systemd `Delegate=yes`; for Docker,
`--security-opt writable-cgroups=true` and the container's cgroup given to
uid 10001) it is `cgroup`: the kernel caps each sandbox at its limit
(<https://docs.brutor.ai/agent-skills/sandbox/#memory-limit>).

If port 8210 is taken, something else is already running a runner: the local
development infrastructure in `control-plane/docker-compose.yml`
publishes its `skill-runner` container on that port.

## 3. First run, by hand

The runner accepts a request only with a token signed with the shared secret
whose `exec` claim equals the request's `execution_id`, whose `sha` claim
is the SHA-256 of the request's content manifest, and whose `aud` claim is
this runner's instance (`/health` names it; it changes every time the runner
starts); every file sent must be in that manifest. The session is a workspace
key as the Core Gateway derives it: `ws-` and 64 lowercase hex digits. In the
same shell:

```bash
sha() { printf '%s' "$1" | openssl dgst -sha256 -r | cut -d' ' -f1; }
SCRIPT='print("hello from the skill runner")'
# The content manifest, format 2 (the only one the runner accepts): every
# field of the version, its canonical SKILL.md and brutor.skill.yaml, and each
# file's SHA-256 and length over its exact bytes, then the bundle digest. The
# Control Plane's database writes it; by hand, Python does.
MANIFEST=$(python3 - "$SCRIPT" <<'PY'
import hashlib, sys
sha = lambda t: hashlib.sha256(t.encode()).hexdigest()
dl = lambda t: f"{sha(t)} {len(t.encode())}"
script, body = sys.argv[1], "# hello"
skill_md = f'---\nname: "hello"\ndescription: "hello"\n---\n{body}'
fields = {"description": "hello", "disclosure_mode": "PROGRESSIVE", "gateway_config": "{}",
          "name": "hello", "skill_md_content": body, "version": "1.0.0"}
order = ["allowed_tools", "compatibility", "description", "disclosure_mode", "gateway_config",
         "license", "metadata", "name", "skill_md_content", "version"]
listing = f"brutor-skill-bundle 1\n{dl(skill_md)} SKILL.md\n{dl(script)} hello.py\n"
bundle = "sha256:" + sha(listing)
sidecar = f'format: brutor.skill/1\nversion: "1.0.0"\ndisclosure_mode: progressive\nbundle_digest: "{bundle}"\n'
attrs = sha('{"args_schema": null, "description": null}')
print("brutor-skill-manifest 2\n"
      + "".join(f"field {c} {dl(fields[c])}\n" if c in fields else f"field {c} absent\n" for c in order)
      + f"risk_classes undeclared\nskill_md {dl(skill_md)}\nsidecar {dl(sidecar)}\n"
      + f"script {dl(script)} PYTHON SANDBOX {attrs} hello.py\nbundle {bundle}", end="")
PY
)
MANIFEST="$MANIFEST
"
CONTENT_HASH=$(sha "$MANIFEST")

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
EXEC_ID="exec-$(date +%s)"
SESSION="ws-$(sha first-run)"
INSTANCE=$(curl -s http://localhost:8210/health | python3 -c 'import json, sys; print(json.load(sys.stdin)["instance"])')

python3 -c 'import json, sys; print(json.dumps({
  "skill_id": "hello", "skill_name": "hello", "skill_version": "1.0.0",
  "execution_id": sys.argv[1], "tenant_id": "default", "session_id": sys.argv[4],
  "content_manifest": sys.argv[2],
  "script": {"filename": "hello.py", "language": "PYTHON", "execution_mode": "SANDBOX",
             "script_content": sys.argv[3]}}))' "$EXEC_ID" "$MANIFEST" "$SCRIPT" "$SESSION" > body.json

# The token is bound to this exact body (bdy), its execution, tenant, skill
# and session, and to this runner instance (aud), lives 60 seconds and is good
# for one request.
BODY_HASH=$(openssl dgst -sha256 -r body.json | cut -d' ' -f1)
HEADER=$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)
CLAIMS=$(printf '{"exec":"%s","tnt":"default","skl":"hello","ses":"%s","sha":"%s","bdy":"%s","aud":"%s","exp":%s}' \
  "$EXEC_ID" "$SESSION" "$CONTENT_HASH" "$BODY_HASH" "$INSTANCE" "$(( $(date +%s) + 60 ))" | b64url)
SIGNATURE=$(printf '%s.%s' "$HEADER" "$CLAIMS" | openssl dgst -sha256 -hmac "$BRUTOR_SKILL_RUNNER_JWT_SECRET" -binary | b64url)

curl -s http://localhost:8210/v1/runner/run_script \
  -H "Authorization: Bearer $HEADER.$CLAIMS.$SIGNATURE" \
  -H 'Content-Type: application/json' --data-binary @body.json
```

The answer:

```json
{"success":true,"output":"hello from the skill runner","stderr":"","exit_code":0,"duration_ms":85.7,"workspace_files":[],"content_hash":"…","egress":{"allowed":[],"denied":[],"truncated":false}}
```

A wrong secret, an expired token, a token valid for more than 120 seconds, a
body that is not the one the token's `bdy` names, or an execution, tenant,
skill or session that differs from its claims gets `401` with
`{"error":"unauthorized", …}`; the same token a second time gets `401`
`token_replayed`; a token for another instance (minted before the runner
restarted) gets `421` `token_wrong_instance` with the current `instance`; a
`session_id` that is not a workspace key gets `400` `session_id_invalid`; a token
without `sha` gets `401` `content_hash_missing`; a script that is not the one
in the manifest, or a file whose bytes or length differ from it, gets `422`
`content_file_mismatch`; a manifest of another format (format 1 among them)
gets `422` `content_manifest_invalid`. `language` is one of
`PYTHON`, `JAVASCRIPT`, `TYPESCRIPT`, `BASH`; `execution_mode` is `SANDBOX`,
`TRUSTED` or `DISABLED`. `curl -s http://localhost:8210/metrics` now shows the
run, `skill_runner_sandbox_ready{check}` for each check, and, some seconds after
the start, `skill_runner_scanner_works{scanner}` for each skill scanner.

## 4. Behind a Core Gateway from source

In normal use only the Core Gateway calls the runner. Give the gateway the
runner's address and the same secret, in its environment:

```bash
BRUTOR_SKILL_RUNNER_URL=http://localhost:8210
BRUTOR_SKILL_RUNNER_JWT_SECRET=<the value the runner was started with>
```

The gateway's default for `BRUTOR_SKILL_RUNNER_URL` is `http://skill-runner:8210`,
the address inside the packages' Docker network, so from source it has to be
set. Starting the gateway and the rest of the stack is in
`core-gateway/README.md`. Then create a skill and call it as
<https://docs.brutor.ai/build-demo-system-agent/skill/> describes; the script runs
here, and the runner logs each request.

## 5. Check your change

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

`tests/sandbox_exec.rs` runs scripts in the sandbox and needs Linux with the
packages' confinement. In a container built like the runtime image with Rust
added, run it as uid 10001 with `--cap-drop ALL`, `--security-opt
no-new-privileges:true` and `--security-opt
seccomp=../deploy/compose/skill-runner-seccomp.json`, and set
`BRUTOR_TEST_SANDBOX=required` (and `BRUTOR_TEST_EGRESS_TARGET=<ip>:<port>`,
an HTTP server on the same Docker network, for the allowed-connection test).

On Ubuntu 23.10 and later the host restricts unprivileged user namespaces
through AppArmor for a process AppArmor leaves unconfined: the tests run on
the host, or a container run with `--security-opt apparmor=unconfined`. There,
run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` first, or
the self-test fails and names that setting. Under Docker's default AppArmor
profile the restriction does not apply.

Run on the host, a script's `PATH` is `/usr/local/bin:/usr/bin:/bin`: `node`
and `tsx` must be there (CI links Node 26.13.1 and tsx, installed with `npm ci`
from `tsx/package-lock.json` into `/opt/tsx`, into `/usr/local/bin`).

The gvisor backend has its own suite: with gVisor installed and
registered with Docker (`sudo runsc install`, then restart Docker), build the
image and run

```bash
scripts/gvisor-tests.sh <image>
```

It runs `tests/sandbox_exec.rs` inside the image under runsc with
`BRUTOR_TEST_SANDBOX_BACKEND=gvisor`, then checks the image's self-test under
runsc, and that each backend on the other runtime fails closed. Without
runsc it fails.
