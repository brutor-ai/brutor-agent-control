#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# Start smoke of a built Skill Runner image, hardened as the packages run it.
#
#     scripts/image-smoke.sh <image>
#
# The container runs as the packages run it (deploy/compose): read-only root
# file system, /tmp the only place to write, every capability dropped,
# no-new-privileges, and the packages' seccomp profile
# (deploy/compose/skill-runner-seccomp.json: Docker's default plus what the
# script sandbox needs, less the set-id calls and memfd_create, ioctl only by
# request). Its /health answers (the sandbox self-test passed), and one skill of four scripts, one
# per language, runs in SANDBOX mode and reports the runtime it ran on:
#
#   JAVASCRIPT  process.version   exactly the Node the platform pins
#                                 (admin-console/.nvmrc)
#   TYPESCRIPT  process.version   the same Node, through tsx
#   PYTHON      sys.version_info  the Control Plane's Python line
#                                 (control-plane/.python-version)
#   BASH        BASH_VERSION      bash runs
#
# Then the skill scanner (POST /v1/runner/scan, src/scan.rs), signed as the
# Control Plane signs it: the fixtures' harmless samples
# (tests/fixtures/cisco-skill-scanner-2.3.2/samples) scan clean and with
# findings, no finding carries anything of the content, a bundle that plants
# a module the scanner would import does not change the result (the
# interpreter runs isolated), and a scan token is refused on /execute. Then
# SkillSpector 2.13.7 over tests/fixtures/skillspector-2.13.7/samples: clean,
# findings, and declared dependencies incomplete (never clean: its OSV.dev
# lookup is off), with nothing of the content in any finding.
#
# Needs docker, curl and python3 (the token is signed with the standard
# library). Exit code 0: the image behaves as stated.
# =============================================================================
set -euo pipefail

image="${1:-}"
if [ -z "$image" ]; then
  echo "usage: $0 <image>" >&2
  exit 2
fi

here="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$here/.." && pwd)"
node_pin="$(tr -d '[:space:]' < "$repo/admin-console/.nvmrc")"
python_pin="$(tr -d '[:space:]' < "$repo/control-plane/.python-version")"
seccomp="$repo/deploy/compose/skill-runner-seccomp.json"

secret="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
name="skill-runner-smoke-$$"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$name" -p 127.0.0.1::8210 \
  --read-only --tmpfs /tmp:size=256m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --security-opt seccomp="$seccomp" \
  -e BRUTOR_SKILL_RUNNER_LISTEN_ADDR=0.0.0.0:8210 \
  -e BRUTOR_SKILL_RUNNER_JWT_SECRET="$secret" \
  "$image" >/dev/null
port="$(docker port "$name" 8210/tcp | head -1 | sed 's/.*://')"
url="http://127.0.0.1:${port}"

for _ in $(seq 1 30); do
  curl -fs "$url/health" >/dev/null 2>&1 && break
  sleep 1
done
if ! curl -fs "$url/health" | grep -q '"status":"ok"'; then
  echo "FAIL: /health did not answer" >&2
  docker logs "$name" >&2 || true
  exit 1
fi
echo "OK: /health answers"

# The request and its token, as the Core Gateway builds them: the version's
# content manifest (its SHA-256 is the signed content hash), and a token
# bound to the exact body bytes, its execution, tenant and skill, to this
# runner instance (its /health names it), valid for 60 s and good for this
# one request.
instance="$(curl -fs "$url/health" | python3 -c 'import json, sys; print(json.load(sys.stdin)["instance"])')"
smoke_dir="$(mktemp -d)"
trap 'cleanup; rm -rf "$smoke_dir"' EXIT
SECRET="$secret" OUT="$smoke_dir" INSTANCE="$instance" python3 - <<'EOF'
import base64, hashlib, hmac, json, os, time
sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
scripts = {
    "version.js": ("JAVASCRIPT", "console.log(process.version)"),
    "version.ts": ("TYPESCRIPT", "const v: string = process.version; console.log(v)"),
    "version.py": ("PYTHON", "import sys; print('%d.%d' % sys.version_info[:2])"),
    "version.sh": ("BASH", "echo \"bash $BASH_VERSION\""),
}
skill_md = "# smoke\n\n" + "\n".join(f"[run]({f})" for f in scripts) + "\n"
description = "the runtimes the image gives scripts"
# Manifest format 2 (the Control Plane's app/services/agent_skill_identity.py).
dl = lambda text: f"{sha(text)} {len(text.encode())}"
fields = {"description": description, "disclosure_mode": "PROGRESSIVE", "gateway_config": "{}",
          "name": "smoke", "skill_md_content": skill_md, "version": "1.0.0"}
order = ["allowed_tools", "compatibility", "description", "disclosure_mode", "gateway_config", "license",
         "metadata", "name", "skill_md_content", "version"]
canonical = f'---\nname: "smoke"\ndescription: "{description}"\n---\n{skill_md}'
attrs = sha('{"args_schema": null, "description": null}')
listing = "brutor-skill-bundle 1\n" + "".join(
    f"{dl(t)} {p}\n" for p, t in sorted([("SKILL.md", canonical)] + [(f, scripts[f][1]) for f in scripts],
                                        key=lambda x: x[0].encode()))
bundle = "sha256:" + sha(listing)
sidecar = 'format: brutor.skill/1\nversion: "1.0.0"\ndisclosure_mode: progressive\n' + f'bundle_digest: "{bundle}"\n'
manifest = "brutor-skill-manifest 2\n" + "".join(
    f"field {c} {dl(fields[c])}\n" if c in fields else f"field {c} absent\n" for c in order)
manifest += "risk_classes undeclared\n" + f"skill_md {dl(canonical)}\n" + f"sidecar {dl(sidecar)}\n"
for f in sorted(scripts, key=lambda p: p.encode()):
    lang, src = scripts[f]
    manifest += f"script {dl(src)} {lang} SANDBOX {attrs} {f}\n"
manifest += f"bundle {bundle}\n"
request = json.dumps({
    "skill_id": "smoke", "skill_name": "smoke", "skill_version": "1.0.0",
    "skill_description": description,
    "execution_id": "smoke-1", "tenant_id": "smoke",
    "skill_md_content": skill_md,
    "content_manifest": manifest,
    "input_params": {},
    "scripts": [{"filename": f, "language": lang, "execution_mode": "SANDBOX", "script_content": src}
                for f, (lang, src) in scripts.items()],
    "assets": [], "resources": [],
}).encode()
def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
claims = b64(json.dumps({
    "exec": "smoke-1", "tnt": "smoke", "skl": "smoke",
    "sha": hashlib.sha256(manifest.encode()).hexdigest(),
    "bdy": hashlib.sha256(request).hexdigest(),
    "aud": os.environ["INSTANCE"],
    "exp": int(time.time()) + 60,
}).encode())
sig = hmac.new(os.environ["SECRET"].encode(), f"{head}.{claims}".encode(), hashlib.sha256).digest()
with open(os.path.join(os.environ["OUT"], "request.json"), "wb") as f:
    f.write(request)
with open(os.path.join(os.environ["OUT"], "token"), "w") as f:
    f.write(f"{head}.{claims}.{b64(sig)}")
EOF

response="$(curl -fsS -X POST "$url/v1/runner/execute" \
  -H "Authorization: Bearer $(cat "$smoke_dir/token")" -H 'Content-Type: application/json' \
  --data-binary "@$smoke_dir/request.json")"

# The same token again is refused: each is good for one request.
replay="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$url/v1/runner/execute" \
  -H "Authorization: Bearer $(cat "$smoke_dir/token")" -H 'Content-Type: application/json' \
  --data-binary "@$smoke_dir/request.json")"
if [ "$replay" != "401" ]; then
  echo "FAIL: a replayed execution token answered $replay, not 401" >&2
  exit 1
fi
echo "OK: a replayed execution token is refused"

# A token for another runner instance (another replica, or this runner
# before a restart) is refused 421 before anything runs.
SECRET="$secret" OUT="$smoke_dir" python3 - <<'EOF'
import base64, hashlib, hmac, json, os
token = open(os.path.join(os.environ["OUT"], "token")).read()
head, claims, _ = token.split(".")
c = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))
c["aud"] = "ri-" + "0" * 32
b64 = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
claims = b64(json.dumps(c).encode())
sig = hmac.new(os.environ["SECRET"].encode(), f"{head}.{claims}".encode(), hashlib.sha256).digest()
with open(os.path.join(os.environ["OUT"], "other-token"), "w") as f:
    f.write(f"{head}.{claims}.{b64(sig)}")
EOF
misdirected="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$url/v1/runner/execute" \
  -H "Authorization: Bearer $(cat "$smoke_dir/other-token")" -H 'Content-Type: application/json' \
  --data-binary "@$smoke_dir/request.json")"
if [ "$misdirected" != "421" ]; then
  echo "FAIL: a token for another runner instance answered $misdirected, not 421" >&2
  exit 1
fi
echo "OK: a token for another runner instance is refused"

# The container's own profile, outside any sandbox: no set-id call (not
# even to the runner's own ids), no memfd_create, no ioctl off its list.
if ! docker exec "$name" python3 -I -c '
import ctypes, errno, fcntl, os, struct, termios
libc = ctypes.CDLL(None, use_errno=True)
refused = []
if libc.setuid(os.getuid()) != 0 and ctypes.get_errno() == errno.EPERM:
    refused.append("setuid")
if libc.setgroups(0, None) != 0 and ctypes.get_errno() == errno.EPERM:
    refused.append("setgroups")
try:
    os.memfd_create("smoke")
except PermissionError:
    refused.append("memfd_create")
r, w = os.pipe()
try:
    fcntl.ioctl(r, termios.FIOASYNC, struct.pack("i", 0))
except PermissionError:
    refused.append("FIOASYNC")
fcntl.ioctl(r, termios.FIONREAD, struct.pack("i", 0))
assert refused == ["setuid", "setgroups", "memfd_create", "FIOASYNC"], refused
'; then
  echo "FAIL: the container's seccomp profile let a set-id call, memfd_create or an unlisted ioctl through" >&2
  exit 1
fi
echo "OK: the container's profile refuses set-id calls, memfd_create and unlisted ioctls"

RESPONSE="$response" NODE_PIN="$node_pin" PYTHON_PIN="$python_pin" python3 - <<'EOF'
import json, os, sys
results = json.loads(os.environ["RESPONSE"])["script_results"]
want = {
    "version.js": "v" + os.environ["NODE_PIN"],
    "version.ts": "v" + os.environ["NODE_PIN"],
    "version.py": os.environ["PYTHON_PIN"],
}
failed = False
for name in ("version.js", "version.ts", "version.py", "version.sh"):
    r = results.get(name)
    out = (r or {}).get("stdout", "").strip()
    if not r or r.get("exit_code") != 0:
        print(f"FAIL: {name} did not run: {r}", file=sys.stderr)
        failed = True
    elif name in want and out != want[name]:
        print(f"FAIL: {name} reports {out!r}, not {want[name]!r}", file=sys.stderr)
        failed = True
    elif name == "version.sh" and not out.startswith("bash 5."):
        print(f"FAIL: {name} reports {out!r}", file=sys.stderr)
        failed = True
    else:
        print(f"OK: {name} ran on {out}")
sys.exit(1 if failed else 0)
EOF

# The scanner. Each request as the Core Gateway's scan worker sends it: the
# sample's files as a version (the content manifest the Control Plane's
# database writes), signed with the runner credential (the one secret) for
# the scan audience at this runner instance (`ins`).
samples="$here/tests/fixtures/cisco-skill-scanner-2.3.2/samples"
scan() { # <sample dir> <scan id> [<path>=<content> of one more file] [<scanner>] [<ins>]
  SECRET="$secret" INS="${5-$instance}" SAMPLE="$1" SCAN_ID="$2" EXTRA="${3:-}" SCANNER="${4:-cisco-skill-scanner}" OUT="$smoke_dir" python3 - <<'EOF'
import base64, hashlib, hmac, json, os, pathlib, time
sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
root = pathlib.Path(os.environ["SAMPLE"])
skill_md = (root / "SKILL.md").read_text()
description = "a harmless sample"
files = {p.relative_to(root).as_posix(): p.read_text() for p in sorted(root.rglob("*"))
         if p.is_file() and p.name not in ("SKILL.md", "NOTICE")}
if os.environ["EXTRA"]:
    path, content = os.environ["EXTRA"].split("=", 1)
    files[path] = content
lang = lambda p: "BASH" if p.endswith(".sh") else "PYTHON"
scripts = {p: c for p, c in files.items() if p.startswith("scripts/")}
resources = {p: c for p, c in files.items() if p not in scripts}
# Manifest format 2 (the Control Plane's app/services/agent_skill_identity.py):
# the sample's SKILL.md is the version's canonical one (the scanner reads it),
# its body the skill_md_content field.
body = skill_md.split("\n---\n", 1)[1] if skill_md.startswith("---\n") else skill_md
dl = lambda text: f"{sha(text)} {len(text.encode())}"
fields = {"description": description, "disclosure_mode": "PROGRESSIVE", "gateway_config": "{}",
          "name": root.name, "skill_md_content": body, "version": "1.0.0"}
order = ["allowed_tools", "compatibility", "description", "disclosure_mode", "gateway_config", "license",
         "metadata", "name", "skill_md_content", "version"]
script_attrs = sha('{"args_schema": null, "description": null}')
resource_attrs = sha('{"mime_type": null, "resource_type": "REFERENCE"}')
listing = "brutor-skill-bundle 1\n" + "".join(
    f"{dl(t)} {p}\n" for p, t in sorted([("SKILL.md", skill_md)] + list(files.items()), key=lambda x: x[0].encode()))
bundle = "sha256:" + sha(listing)
sidecar = 'format: brutor.skill/1\nversion: "1.0.0"\ndisclosure_mode: progressive\n' + f'bundle_digest: "{bundle}"\n'
manifest = "brutor-skill-manifest 2\n" + "".join(
    f"field {c} {dl(fields[c])}\n" if c in fields else f"field {c} absent\n" for c in order)
manifest += "risk_classes undeclared\n" + f"skill_md {dl(skill_md)}\n" + f"sidecar {dl(sidecar)}\n"
for p in sorted(scripts, key=lambda p: p.encode()):
    manifest += f"script {dl(scripts[p])} {lang(p)} SANDBOX {script_attrs} {p}\n"
for p in sorted(resources, key=lambda p: p.encode()):
    manifest += f"resource {dl(resources[p])} {resource_attrs} {p}\n"
manifest += f"bundle {bundle}\n"
scan_id = os.environ["SCAN_ID"]
request = json.dumps({
    "scan_id": scan_id, "tenant_id": "smoke", "skill_id": "smoke-scan",
    "skill_name": root.name, "skill_version": "1.0.0", "skill_description": description,
    "skill_md_content": body, "skill_md": skill_md, "content_manifest": manifest,
    "scanner": os.environ["SCANNER"],
    "scripts": [{"filename": p, "language": lang(p), "execution_mode": "SANDBOX", "script_content": c}
                for p, c in scripts.items()],
    "resources": [{"filename": p, "content": c} for p, c in resources.items()], "assets": [],
}).encode()
def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
token_claims = {
    "exec": scan_id, "tnt": "smoke", "skl": "smoke-scan", "aud": "brutor-skill-runner/scan",
    "sha": hashlib.sha256(manifest.encode()).hexdigest(),
    "bdy": hashlib.sha256(request).hexdigest(), "exp": int(time.time()) + 60,
}
if os.environ["INS"]:
    token_claims["ins"] = os.environ["INS"]
claims = b64(json.dumps(token_claims).encode())
sig = hmac.new(os.environ["SECRET"].encode(), f"{head}.{claims}".encode(), hashlib.sha256).digest()
(pathlib.Path(os.environ["OUT"]) / "scan.json").write_bytes(request)
(pathlib.Path(os.environ["OUT"]) / "scan.token").write_text(f"{head}.{claims}.{b64(sig)}")
EOF
  curl -sS -X POST "$url/v1/runner/scan" \
    -H "Authorization: Bearer $(cat "$smoke_dir/scan.token")" -H 'Content-Type: application/json' \
    --data-binary "@$smoke_dir/scan.json"
}

# The runner tries each scanner by itself after its start and says on
# /health whether it works here (src/scanner_check.rs).
for _ in $(seq 1 60); do
  checked="$(curl -fs "$url/health")"
  case "$checked" in *'"state":"not_checked"'*) sleep 2 ;; *) break ;; esac
done
CHECKED="$checked" python3 - <<'EOF'
import json, os, sys
scanners = json.loads(os.environ["CHECKED"]).get("scanners", [])
bad = [s for s in scanners if s["state"] != "works"]
if bad or {s["id"] for s in scanners} != {"cisco-skill-scanner", "skillspector"}:
    print(f"FAIL: /health does not say that both scanners work: {scanners}", file=sys.stderr)
    sys.exit(1)
print("OK: /health says that both scanners work")
EOF

clean="$(scan "$samples/clean-greeter" scan-clean)"
risky="$(scan "$samples/risky-installer" scan-risky)"
planted="$(scan "$samples/clean-greeter" scan-planted 'json.py=raise SystemExit(99)')"
on_execute="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$url/v1/runner/execute" \
  -H "Authorization: Bearer $(cat "$smoke_dir/scan.token")" -H 'Content-Type: application/json' \
  --data-binary "@$smoke_dir/scan.json")"
if [ "$on_execute" != "401" ]; then
  echo "FAIL: a scan token on /execute answered $on_execute, not 401" >&2
  exit 1
fi
echo "OK: a scan token is refused on /execute"
elsewhere="$(scan "$samples/clean-greeter" scan-elsewhere '' cisco-skill-scanner ri-00000000000000000000000000000002)"
INSTANCE="$instance" ELSEWHERE="$elsewhere" python3 - <<'EOF'
import json, os, sys
r = json.loads(os.environ["ELSEWHERE"])
if r.get("error") != "token_wrong_instance" or r.get("instance") != os.environ["INSTANCE"]:
    print(f"FAIL: a scan token for another runner instance was not refused naming this one ({r})", file=sys.stderr)
    sys.exit(1)
print("OK: a scan token is good at one runner instance (421 names this one)")
EOF

CLEAN="$clean" RISKY="$risky" PLANTED="$planted" SAMPLES="$samples" python3 - <<'EOF'
import json, os, pathlib, sys
failed = False
def check(ok, what):
    global failed
    print(("OK: " if ok else "FAIL: ") + what, file=sys.stdout if ok else sys.stderr)
    failed |= not ok
clean, risky, planted = (json.loads(os.environ[k]) for k in ("CLEAN", "RISKY", "PLANTED"))
for r in (clean, risky, planted):
    s = r.get("scanner") or {}
    check(s.get("id") == "cisco-skill-scanner" and s.get("version") == "2.3.2",
          f"the scan {r.get('scan_id')} names cisco-skill-scanner 2.3.2 ({r})")
check(clean.get("status") == "clean" and clean.get("findings_count") == 0,
      f"the clean sample scans clean ({clean.get('status')}, {clean.get('error')})")
check(risky.get("status") == "findings" and risky.get("max_severity") in ("high", "critical"),
      f"the risky sample has findings ({risky.get('status')}, {risky.get('max_severity')}, {risky.get('error')})")
check(planted.get("status") == "clean",
      f"a planted json.py does not reach the scanner ({planted.get('status')}, {planted.get('error')})")
text = json.dumps(risky)
quoted = [line.strip() for p in pathlib.Path(os.environ["SAMPLES"], "risky-installer").rglob("*") if p.is_file()
          for line in p.read_text().splitlines() if len(line.strip()) > 12]
leaked = [s for s in quoted if s in text]
check(not leaked, f"no finding carries the content ({len(quoted)} lines checked; leaked: {leaked})")
keys = {k for f in risky.get("findings", []) for k in f}
check(keys <= {"rule_id", "category", "severity", "analyzer", "file_path", "line"},
      f"findings keep only their rule and location ({sorted(keys)})")
sys.exit(1 if failed else 0)
EOF

# SkillSpector 2.13.7 (src/scan_skillspector.rs) over its own fixtures'
# samples: clean, findings, and a skill that declares dependencies, which
# scans incomplete (the OSV.dev lookup is given no time, and the sandbox has
# no network), never clean.
spector="$here/tests/fixtures/skillspector-2.13.7/samples"
s_clean="$(scan "$spector/clean-greeter" spe-clean '' skillspector)"
s_risky="$(scan "$spector/risky-installer" spe-risky '' skillspector)"
s_deps="$(scan "$spector/with-dependencies" spe-deps '' skillspector)"
s_planted="$(scan "$spector/clean-greeter" spe-planted 'yaml.py=raise SystemExit(99)' skillspector)"
CLEAN="$s_clean" RISKY="$s_risky" DEPS="$s_deps" PLANTED="$s_planted" SAMPLES="$spector" python3 - <<'EOF'
import json, os, pathlib, sys
failed = False
def check(ok, what):
    global failed
    print(("OK: " if ok else "FAIL: ") + what, file=sys.stdout if ok else sys.stderr)
    failed |= not ok
clean, risky, deps, planted = (json.loads(os.environ[k]) for k in ("CLEAN", "RISKY", "DEPS", "PLANTED"))
for r in (clean, risky, deps, planted):
    s = r.get("scanner") or {}
    check(s.get("id") == "skillspector" and s.get("version") == "2.13.7",
          f"the scan {r.get('scan_id')} names skillspector 2.13.7 ({r.get('status')}, {r.get('error')})")
check(clean.get("status") == "clean" and clean.get("findings_count") == 0,
      f"SkillSpector: the clean sample scans clean ({clean.get('status')}, {clean.get('error')})")
check(risky.get("status") == "findings" and risky.get("max_severity") in ("high", "critical"),
      f"SkillSpector: the risky sample has findings ({risky.get('status')}, {risky.get('max_severity')})")
check(deps.get("status") == "incomplete" and bool(deps.get("incomplete_reasons")),
      f"SkillSpector: declared dependencies scan incomplete, never clean ({deps.get('status')}, "
      f"{deps.get('incomplete_reasons')})")
check(planted.get("status") == "clean",
      f"SkillSpector: a planted yaml.py does not reach the scanner ({planted.get('status')}, {planted.get('error')})")
for name, r in (("risky-installer", risky), ("with-dependencies", deps)):
    text = json.dumps(r)
    quoted = [line.strip() for p in pathlib.Path(os.environ["SAMPLES"], name).rglob("*") if p.is_file()
              for line in p.read_text().splitlines() if len(line.strip()) > 12]
    leaked = [q for q in quoted if q in text]
    check(not leaked, f"SkillSpector: no finding of {name} carries the content (leaked: {leaked})")
    keys = {k for f in r.get("findings", []) for k in f}
    check(keys <= {"rule_id", "category", "severity", "analyzer", "file_path", "line"},
          f"SkillSpector: findings keep only their rule and location ({sorted(keys)})")
sys.exit(1 if failed else 0)
EOF
