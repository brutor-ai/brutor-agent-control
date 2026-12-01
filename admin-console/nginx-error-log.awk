# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# nginx's error log as JSON lines, for BRUTOR_LOG_JSON_ENABLED=true.
#
# nginx writes its error log only as text:
#   2026/11/23 14:02:11 [warn] 7#7: *3 a client request body is buffered ..., client: 10.0.0.1
# docker-entrypoint.sh points the error log at a pipe this program reads, and
# each line comes out on stderr as one object with the keys the other Brutor
# components' JSON lines use:
#   {"timestamp":"2026-11-23T14:02:11Z","level":"WARNING","logger":"admin-console.nginx","message":"..."}
# nginx also writes what it logs while it starts as "nginx: [warn] message" on
# stderr, which this program reads too: such a line repeating the message just
# written is dropped, and one on its own (written before the error log was
# open) is kept with its level. Any other line is passed whole as the message
# at level INFO. POSIX awk only: busybox awk in the image, any awk in tests.

BEGIN {
    # Every control character as its JSON escape.
    for (i = 1; i < 32; i++) ctl[sprintf("%c", i)] = sprintf("\\u%04x", i)
    ctl["\b"] = "\\b"; ctl["\f"] = "\\f"; ctl["\n"] = "\\n"; ctl["\r"] = "\\r"; ctl["\t"] = "\\t"
    lvl["debug"] = "DEBUG"; lvl["info"] = "INFO"; lvl["notice"] = "INFO"
    lvl["warn"] = "WARNING"; lvl["error"] = "ERROR"
    lvl["crit"] = "CRITICAL"; lvl["alert"] = "CRITICAL"; lvl["emerg"] = "CRITICAL"
}

function json_string(s,    out, i, c) {
    out = ""
    for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\\") out = out "\\\\"
        else if (c == "\"") out = out "\\\""
        else if (c in ctl) out = out ctl[c]
        else out = out c
    }
    return "\"" out "\""
}

{
    line = $0
    ts = ""
    level = "INFO"
    msg = line
    if (match(line, /^nginx: \[[a-z]+\] /)) {
        name = substr(line, 9, RLENGTH - 10)
        msg = substr(line, RLENGTH + 1)
        if (msg == last) next
        if (name in lvl) level = lvl[name]
        emit("", level, msg)
        next
    }
    if (match(line, /^[0-9][0-9][0-9][0-9]\/[0-9][0-9]\/[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9] \[[a-z]+\] /)) {
        head = substr(line, 1, RLENGTH)
        msg = substr(line, RLENGTH + 1)
        ts = substr(head, 1, 4) "-" substr(head, 6, 2) "-" substr(head, 9, 2) "T" substr(head, 12, 8) "Z"
        name = substr(head, 22, length(head) - 23)
        if (name in lvl) level = lvl[name]
        # The process ids ("7#7: ") are nginx's own, not the message.
        sub(/^[0-9]+#[0-9]+: /, "", msg)
    }
    emit(ts, level, msg)
}

function emit(ts, level, msg,    out) {
    last = msg
    out = "{"
    if (ts != "") out = out "\"timestamp\":" json_string(ts) ","
    out = out "\"level\":" json_string(level) ",\"logger\":\"admin-console.nginx\",\"message\":" json_string(msg) "}"
    print out > "/dev/stderr"
    fflush("/dev/stderr")
}
