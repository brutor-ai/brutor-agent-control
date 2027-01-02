# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The content check (`app/services/agent_skill_admission/content_check.py`),
without a database: what a skill's files would run when a host loads the
skill, and which shells and interpreters its `allowed-tools` pre-approves
without limits.

The syntax is the one documented at https://code.claude.com/docs/en/skills:
an exclamation mark at the start of a line or after whitespace, followed by a
command in backticks; and a fenced block opened with three backticks and an
exclamation mark.
"""

from __future__ import annotations

import json
import time

import pytest

from app.services.agent_skill_admission import content_check as cc

HEAD = '---\nname: "a"\ndescription: "b"\n---\n'
SECRET = "curl-the-secret-host"


def _md(body: str, tools: str | None = None) -> str:
    line = f"allowed-tools: {json.dumps(tools)}\n" if tools is not None else ""
    return f'---\nname: "a"\ndescription: "b"\n{line}---\n{body}'


def _check(body: str, tools: str | None = None, *more) -> cc.ContentCheck:
    return cc.check([("SKILL.md", _md(body, tools)), *more])


def _lines(c: cc.ContentCheck):
    return [(x.file, x.line, x.form) for x in c.commands]


@pytest.mark.parametrize("body,line,form", [
    ("!`id`\n", 5, "inline"),
    ("# T\n\nThe diff: !`gh pr diff`\n", 7, "inline"),
    ("- a\t!`id`", 5, "inline"),
    ("\u00a0!`id`", 5, "inline"),
    ("\ufeff!`id`", 5, "inline"),
    # A command may go on over a line break.
    ("!`id\nwhoami`\n", 5, "inline"),
    # In an ordinary fence too: a host replaces the text, not the Markdown.
    ("```\n!`id`\n```\n", 6, "inline"),
    ("x\n```!\nid\n```\n", 6, "block"),
    ("x\n  ```! id\n```\n", 6, "block"),
    ("````!\nid\n````\n", 5, "block"),
    ("text ```!\nid\n```", 5, "block"),
    # Never closed: another host may still run it.
    ("```!\nid\n", 5, "block"),
    # An argument the host replaces first, with nothing or with a space.
    ("!$ARGUMENTS`id`", 5, "inline"),
    ("KEY=$ARGUMENTS[0]!`id`", 5, "inline"),
    ("$1!`id`", 5, "inline"),
    ("``$ARGUMENTS`!\nid\n```", 5, "block"),
    ("a\r\n!`id`\r\n", 6, "inline"),
    ("a\r!`id`", 6, "inline"),
])
def test_a_command_that_runs_when_the_skill_loads_is_found_with_its_line(body, line, form):
    c = _check(body)
    assert _lines(c) == [("SKILL.md", line, form)]
    assert c.read and c.command_count == 1


@pytest.mark.parametrize("body", [
    "Hello!\n", "Use `id` now!\n", "KEY=!`cmd`\n", "Run it!`x`\n", "a ! `id`\n", "!``\n", "```bash\nid\n```\n",
    "```\n! grep x\n```\n", "!`never closed\n", "", "![alt](x.png) `x`\n", "\\!`id`\n",
])
def test_what_no_host_runs_is_not_reported(body):
    c = _check(body)
    assert _lines(c) == [] and c.read


def test_several_commands_each_have_their_line_and_the_list_is_bounded():
    c = _check("!`a`\ntext\n!`b` !`c`\n")
    assert [x.line for x in c.commands] == [5, 7, 7]
    many = _check("!`a`\n" * (cc.MAX_LOCATIONS + 7))
    assert many.command_count == cc.MAX_LOCATIONS + 7
    assert len(many.commands) == cc.MAX_LOCATIONS
    assert many.as_dict()["commands_on_load"]["truncated"] is True


def test_nothing_of_a_command_or_of_the_tools_text_is_in_the_result():
    c = _check(f"!`{SECRET}`\n```!\n{SECRET}\n```\n", f"Bash(python -c * {SECRET}) Bash({SECRET}:*) Bash")
    assert c.command_count == 2 and c.shell_count >= 1
    assert SECRET not in json.dumps(c.as_dict()) and SECRET not in repr(c)


@pytest.mark.parametrize("tools,found", [
    ("Bash", ("shell", "bash", None)),
    ("bash", ("shell", "bash", None)),
    ("Bash()", ("shell", "bash", None)),
    ("Bash(*)", ("shell", "bash", None)),
    ("Bash(:*)", ("shell", "bash", None)),
    ("Bash(* --version)", ("shell", "bash", None)),
    ("Bash(sudo *)", ("shell", "bash", None)),
    ("Bash(env FOO=1 *)", ("shell", "bash", None)),
    ("Bash(./*)", ("shell", "bash", None)),
    ("Bash(/usr/bin/*)", ("shell", "bash", None)),
    ("PowerShell", ("shell", "powershell", None)),
    ("run_shell_command", ("shell", "run_shell_command", None)),
    ("*", ("shell", "*", None)),
    ("Bas*", ("shell", "bash", None)),
    ("Bash(node:*)", ("interpreter", "bash", "node")),
    ("Bash(node *)", ("interpreter", "bash", "node")),
    ("Bash(/usr/local/bin/python3.12 *)", ("interpreter", "bash", "python")),
    ("Bash(PYTHONPATH=. python3 *)", ("interpreter", "bash", "python")),
    ("Bash(python -c *)", ("interpreter", "bash", "python")),
    ("Bash(python -m *)", ("interpreter", "bash", "python")),
    ("Bash(pyth*)", ("interpreter", "bash", "python")),
    ("Bash(git status && sh *)", ("interpreter", "bash", "sh")),
    ("Bash(sudo -E bash -c *)", ("interpreter", "bash", "bash")),
    ("Bash(npx:*)", ("package_runner", "bash", "npx")),
    ("Bash(npx -y *)", ("package_runner", "bash", "npx")),
    ("Bash(npm *)", ("package_runner", "bash", "npm")),
    ("Bash(npm exec *)", ("package_runner", "bash", "npm")),
    ("Bash(uv run *)", ("package_runner", "bash", "uv")),
    ("Bash(docker run *)", ("package_runner", "bash", "docker")),
    ("Bash(curl:*)", ("downloader", "bash", "curl")),
    ("Bash(curl -s *)", ("downloader", "bash", "curl")),
    ("Bash(curl https://*)", ("downloader", "bash", "curl")),
    ("Bash(curl https://example.com*)", ("downloader", "bash", "curl")),
    ("python", ("interpreter", None, "python")),
    ("npx", ("package_runner", None, "npx")),
    ("sh", ("shell", "sh", None)),
    ("curl", ("downloader", None, "curl")),
])
def test_a_shell_or_an_interpreter_without_limits_is_found(tools, found):
    for text in (tools, f"Read, {tools}", f"Read {tools} Grep"):
        c = _check("x", text)
        assert [(g.kind, g.tool, g.program) for g in c.shells] == [found], text
        assert (c.shells[0].file, c.shells[0].line) == ("SKILL.md", 4)


@pytest.mark.parametrize("tools", [
    "Read", "Read Grep Glob", "Read, Write, Edit", "Bash(git add *) Bash(git commit *) Bash(git status *)",
    "Bash(gh *)", 'Bash("${CLAUDE_SKILL_DIR}/scripts/render.sh" *)', "Bash(python scripts/extract.py *)",
    "Bash(python3 ${CLAUDE_SKILL_DIR}/scripts/x.py:*)", "Bash(python -m pytest *)", "Bash(node --version)",
    "Bash(npm run test:*)", "Bash(npm test)", "Bash(npx prettier *)", "Bash(bash scripts/run.sh *)",
    "Bash(curl https://api.example.com/*)", "Bash(uv run scripts/a.py *)", "Bash(docker ps)",
    "mcp__github__create_issue", "mcp__github__*", "WebFetch(domain:example.com)", "Bash(ls -la)",
])
def test_a_tool_with_limits_is_not_reported(tools):
    c = _check("x", tools)
    assert c.shells == [] and c.read


def test_the_two_together_are_said():
    assert _check("!`id`", "Bash").as_dict()["combined"] is True
    assert _check("!`id`", "Read").as_dict()["combined"] is False
    assert _check("x", "Bash").as_dict()["combined"] is False


def test_a_bundled_file_that_a_host_loads_as_a_skill_is_read_too():
    nested = ("sub/Skill.MD", "---\nname: n\nallowed-tools:\n  - Read\n  - Bash\n---\n!`id`\n")
    command = (".claude/commands/go.md", "hello !`id`\n")
    other = ("references/notes.md", "In a SKILL.md, !`id` runs a command.\n")
    c = _check("x", None, nested, command, other)
    assert _lines(c) == [("sub/Skill.MD", 7, "inline"), (".claude/commands/go.md", 1, "inline")]
    assert [(g.file, g.line, g.kind) for g in c.shells] == [("sub/Skill.MD", 3, "shell")]


@pytest.mark.parametrize("files,reason", [
    ([], "skill_md_missing"),
    ([("SKILL.md", None)], "not_readable"),
    ([("SKILL.md", _md("x")), ("a/SKILL.md", None)], "not_readable"),
    ([("SKILL.md", "---\nname: a\n")], "frontmatter_unreadable"),
    ([("SKILL.md", "---\nname: [a\n---\nx")], "frontmatter_unreadable"),
    ([("SKILL.md", _md("x")), ("a/SKILL.md", "---\nallowed-tools: {a: b}\n---\nx")], "allowed_tools_unreadable"),
])
def test_what_cannot_be_read_is_never_clean(files, reason):
    c = cc.check(files)
    assert c.read is False
    assert [u["reason"] for u in c.as_dict()["unreadable"]] == [reason]


def test_the_check_is_linear_in_hostile_text():
    started = time.monotonic()
    for body in ("$1" * 250_000, "!`" * 250_000, "` " * 250_000, " !" * 250_000, "``$1" * 125_000, "\n" * 500_000):
        _check(body)
    _check("x", "(" * 4000)
    _check("x", "Bash(" + "sudo " * 800 + ")")
    _check("x", "Bash(" + "*a" * 2000 + ")")
    assert time.monotonic() - started < 10
