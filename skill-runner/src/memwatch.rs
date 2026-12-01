// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The memory a script uses, summed over every process of its sandbox, and
//! the watch that stops it past its limit.
//!
//! A script's memory limit bounds what it *uses*: the memory of its own
//! (anonymous and shared-memory pages, resident or swapped) of every process
//! its sandbox holds at once, summed. Address space a process only reserves
//! does not count, so an interpreter that reserves a large range up front
//! (V8, the engine of `node` and `tsx`) runs, and a script cannot pass its
//! limit by spreading its memory over several processes, nor by mapping it
//! shared (`MAP_SHARED`).
//!
//! The runner reads the sandbox's processes from `/proc` (its own: a
//! sandbox's processes are the runner's descendants, visible from its PID
//! namespace) every [`INTERVAL`]. The cheap reading, each process's resident
//! pages of its own (`status`), counts a page a forked child still shares
//! with its parent once in each; only when that sum passes the limit does
//! the runner read each process's proportional share (`smaps_rollup`: a
//! shared page divided among the processes that share it), and it ends the
//! sandbox when that sum passes the limit too. A forked worker pool is so
//! held to what it really uses. Under gVisor, whose `status` has no split
//! and counts every page of the files a process maps, the cheap reading is
//! each process's `smaps` instead (its anonymous and shared pages), and
//! there is no proportional one: gVisor reports no sharing, so a page a
//! forked child still shares with its parent counts in each.
//!
//! With a delegated cgroup v2 subtree (`memcap`, native backend) the kernel
//! caps a sandbox's processes together and this watch does not stop runs.
//! Without one it is what sums them: between two readings a script can
//! pass its limit by what it touches in [`INTERVAL`], up to the per-process
//! `RLIMIT_DATA` cap (`confine.rs`, the limit plus
//! [`RESERVATION_ALLOWANCE`]; native only, gVisor does not apply it to
//! `mmap`) and the container's own memory limit.

use std::time::Duration;

/// How often the runner reads a running script's memory.
pub const INTERVAL: Duration = Duration::from_millis(20);

const MIB: u64 = 1024 * 1024;

/// The code range V8 maps for each isolate, read-write-execute and private,
/// before a script starts (Node 26): 256 MiB on aarch64, 512 MiB on x86_64
/// (and taken as that elsewhere). `RLIMIT_DATA` counts all of it, though
/// little of it is ever used. Each `Worker` is an isolate of its own, with
/// a code range of its own.
pub const V8_CODE_RANGE: u64 = if cfg!(target_arch = "aarch64") {
    256 * MIB
} else {
    512 * MIB
};

/// The V8 isolates one process of a script may start within the
/// allowance: Node's own, the worker thread tsx runs its module loader in
/// (every TypeScript script has it), and two `Worker`s of the script's own.
pub const V8_ISOLATES: u64 = 4;

/// What a process reserves beyond its isolates' code ranges and never uses
/// (Node 26: about 110 MiB with tsx's loader; Python 3.14: 6 MiB and 8 MiB
/// per thread stack).
pub const OTHER_RESERVATIONS: u64 = 256 * MIB;

/// Address space a process may reserve beyond its script's memory limit
/// (the per-process `RLIMIT_DATA` backstop is the limit plus this):
/// [`V8_ISOLATES`] code ranges and [`OTHER_RESERVATIONS`]. 2304 MiB on
/// x86_64, 1280 MiB on aarch64. With less, a TypeScript script on x86_64
/// (two isolates, about 1135 MiB reserved at its first line) could not
/// allocate a 100 MiB buffer under a 256 MiB limit. It bounds one process's
/// burst between two readings without a delegated cgroup; the memory limit
/// itself is the cgroup's or the readings'.
pub const RESERVATION_ALLOWANCE: u64 = V8_ISOLATES * V8_CODE_RANGE + OTHER_RESERVATIONS;

/// [`RESERVATION_ALLOWANCE`] in MiB, as messages and the docs give it.
pub const RESERVATION_ALLOWANCE_MIB: u64 = RESERVATION_ALLOWANCE / MIB;

/// The bytes of memory a process holds of its own, from its
/// `/proc/<pid>/status`: its anonymous and shared-memory pages, resident
/// (`RssAnon` + `RssShmem`) or swapped (`VmSwap`), or its whole resident set
/// (`VmRSS`, and `VmSwap`) where the
/// kernel reports no split (gVisor). Pages of files (the interpreter's
/// binary and libraries) are not the script's own and do not count, except
/// in `VmRSS`. `None`: no memory fields (a process that has ended, or a
/// kernel thread).
pub fn usage_from_status(status: &str) -> Option<u64> {
    let swap = kib_field(status, "VmSwap").unwrap_or(0);
    let own = match kib_field(status, "RssAnon") {
        Some(anon) => anon.saturating_add(kib_field(status, "RssShmem").unwrap_or(0)),
        None => kib_field(status, "VmRSS")?,
    };
    Some(own.saturating_add(swap))
}

/// Whether a `/proc/<pid>/status` tells a process's own pages from its
/// files' (`RssAnon`: Linux). gVisor's does not.
pub fn has_split(status: &str) -> bool {
    kib_field(status, "RssAnon").is_some()
}

/// The bytes of memory a process holds of its own, from its
/// `/proc/<pid>/smaps`, for a kernel whose `status` has no split (gVisor,
/// whose `VmRSS` also holds every page of the files a process maps: it
/// faults a file mapping in whole). Each private mapping counts its
/// anonymous pages (`Anonymous`: the heap, the stacks, the pages written of
/// a file mapped privately); each shared one every resident page (`Rss`:
/// shared anonymous memory, `memfd`, a mapped file), as Linux counts them
/// in `RssShmem`; and swap. Pages of a file a process maps privately and
/// only reads (the interpreter's binary and libraries) do not count. `None`:
/// no mapping read.
pub fn usage_from_smaps(smaps: &str) -> Option<u64> {
    let mut total: Option<u64> = None;
    let mut shared = false;
    for line in smaps.lines() {
        if let Some(perms) = mapping_perms(line) {
            shared = perms.as_bytes().get(3) == Some(&b's');
            total.get_or_insert(0);
            continue;
        }
        let Some(sum) = total.as_mut() else { continue };
        let counted = if shared { "Rss" } else { "Anonymous" };
        for name in [counted, "Swap"] {
            if let Some(bytes) = kib_field(line, name) {
                *sum = sum.saturating_add(bytes);
            }
        }
    }
    total
}

/// The permissions of a mapping's header line in `smaps`
/// (`start-end perms offset dev inode [path]`), `None` for any other line.
fn mapping_perms(line: &str) -> Option<&str> {
    let mut fields = line.split_whitespace();
    let (start, end) = fields.next()?.split_once('-')?;
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    let perms = fields.next()?;
    (hex(start) && hex(end) && perms.len() == 4).then_some(perms)
}

/// The bytes of memory a process holds of its own, its proportional share
/// of every page it shares with another process, from its
/// `/proc/<pid>/smaps_rollup`: `Pss_Anon` + `Pss_Shmem` + `SwapPss` (Linux
/// 5.8 and later), or `Pss` + `SwapPss` where the kernel reports no split
/// (which then counts its share of file pages too). Never more than
/// [`usage_from_status`] says of the same process.
pub fn usage_from_rollup(rollup: &str) -> Option<u64> {
    let swap = kib_field(rollup, "SwapPss").unwrap_or(0);
    let own = match kib_field(rollup, "Pss_Anon") {
        Some(anon) => anon.saturating_add(kib_field(rollup, "Pss_Shmem").unwrap_or(0)),
        None => kib_field(rollup, "Pss")?,
    };
    Some(own.saturating_add(swap))
}

/// A `Name:   123 kB` field, in bytes.
fn kib_field(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let rest = l.strip_prefix(name)?.strip_prefix(':')?;
        let kib = rest.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?;
        Some(kib.saturating_mul(1024))
    })
}

/// `(pid, parent pid)` from a `/proc/<pid>/stat` line. The command name (in
/// parentheses, second) may hold spaces and parentheses itself: the fields
/// after it start after the last `)`.
pub fn parent_from_stat(stat: &str) -> Option<(u32, u32)> {
    let pid = stat.split_whitespace().next()?.parse().ok()?;
    let after = &stat[stat.rfind(')')? + 1..];
    let ppid = after.split_whitespace().nth(1)?.parse().ok()?;
    Some((pid, ppid))
}

/// `root` and every one of its descendants among `parents` (`(pid, parent)`
/// pairs).
pub fn tree(root: u32, parents: &[(u32, u32)]) -> Vec<u32> {
    let mut out = vec![root];
    let mut i = 0;
    while i < out.len() {
        let p = out[i];
        for &(pid, ppid) in parents {
            if ppid == p && pid != root && !out.contains(&pid) {
                out.push(pid);
            }
        }
        i += 1;
    }
    out
}

/// The memory `root` and its descendants use, summed: the cheap reading,
/// and the proportional one only when the cheap one passes `limit`
/// (see the module's documentation). `Err` when `/proc` cannot tell (not
/// mounted, or `root`'s own entry unreadable).
#[cfg(target_os = "linux")]
pub fn tree_usage(root: u32, limit: u64) -> Result<u64, String> {
    let read = |pid: u32, file: &str| std::fs::read_to_string(format!("/proc/{pid}/{file}"));
    let own = read(root, "status").map_err(|e| format!("/proc/{root}/status: {e}"))?;
    usage_from_status(&own).ok_or_else(|| format!("/proc/{root}/status: no memory"))?;
    let pids = tree_pids(root)?;
    let sum = |measure: &dyn Fn(u32) -> Option<u64>| {
        pids.iter()
            .filter_map(|&pid| measure(pid))
            .fold(0u64, u64::saturating_add)
    };
    // A process's own memory: its status's split (Linux), else its mappings
    // (gVisor), else its whole resident set.
    let own = |pid: u32| {
        let status = read(pid, "status").ok()?;
        if has_split(&status) {
            return usage_from_status(&status);
        }
        read(pid, "smaps")
            .ok()
            .and_then(|s| usage_from_smaps(&s))
            .or_else(|| usage_from_status(&status))
    };
    let cheap = sum(&own);
    if cheap <= limit {
        return Ok(cheap);
    }
    // A process whose share cannot be read counts in full.
    Ok(sum(&|pid| {
        read(pid, "smaps_rollup")
            .ok()
            .and_then(|r| usage_from_rollup(&r))
            .or_else(|| own(pid))
    }))
}

/// `root` and every one of its live descendants, from `/proc`.
#[cfg(target_os = "linux")]
pub fn tree_pids(root: u32) -> Result<Vec<u32>, String> {
    let read = |pid: u32, file: &str| std::fs::read_to_string(format!("/proc/{pid}/{file}"));
    let mut parents = Vec::new();
    for entry in std::fs::read_dir("/proc").map_err(|e| format!("/proc: {e}"))? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        // A process that ended meanwhile is simply not counted.
        if let Ok(stat) = read(pid, "stat")
            && let Some(pair) = parent_from_stat(&stat)
        {
            parents.push(pair);
        }
    }
    Ok(tree(root, &parents))
}

#[cfg(not(target_os = "linux"))]
pub fn tree_usage(_root: u32, _limit: u64) -> Result<u64, String> {
    Err("the sandbox needs Linux".to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn tree_pids(root: u32) -> Result<Vec<u32>, String> {
    Ok(vec![root])
}

/// Resolves, with the memory it read, once `root` and its descendants use
/// more than `limit` bytes; never while they stay within it (nor for a
/// process `/proc` cannot read, which the self-test rules out for the
/// sandbox's own processes).
pub async fn exceeded(root: Option<u32>, limit: u64) -> u64 {
    let Some(root) = root else {
        return std::future::pending().await;
    };
    let mut tick = tokio::time::interval(INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let used = tokio::task::spawn_blocking(move || tree_usage(root, limit))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0);
        if used > limit {
            return used;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The allowance holds Node with tsx's loader and two `Worker`s on the
    /// architectures the image is built for (V8's code range is twice as
    /// large on x86_64).
    #[test]
    fn the_reservation_allowance_holds_four_isolates_and_the_rest() {
        if cfg!(target_arch = "x86_64") {
            assert_eq!(RESERVATION_ALLOWANCE_MIB, 2304);
        }
        if cfg!(target_arch = "aarch64") {
            assert_eq!(RESERVATION_ALLOWANCE_MIB, 1280);
        }
        assert_eq!(
            RESERVATION_ALLOWANCE,
            V8_ISOLATES * V8_CODE_RANGE + OTHER_RESERVATIONS
        );
    }

    #[test]
    fn own_memory_is_anonymous_and_shared_pages_not_files() {
        let linux = "Name:\tnode\nVmPeak:\t 1000000 kB\nVmData:\t  400000 kB\n\
                     VmRSS:\t   90000 kB\nRssAnon:\t   30000 kB\nRssFile:\t   59000 kB\n\
                     RssShmem:\t    1000 kB\n";
        assert_eq!(usage_from_status(linux), Some(31000 * 1024));
        let swapped = format!("{linux}VmSwap:\t    2000 kB\n");
        assert_eq!(usage_from_status(&swapped), Some(33000 * 1024));
        // gVisor reports no split: the whole resident set counts.
        let gvisor = "Name:\tnode\nVmSize:\t1000000 kB\nVmHWM:\t95000 kB\nVmRSS:\t90000 kB\n\
                      VmData:\t400000 kB\n";
        assert_eq!(usage_from_status(gvisor), Some(90000 * 1024));
        // Reserved address space (VmData, VmSize) never counts.
        assert_eq!(usage_from_status("Name:\tkthreadd\nState:\tS\n"), None);
        assert_eq!(usage_from_status("VmRSSX:\t5 kB\n"), None);
    }

    #[test]
    fn a_shared_page_counts_as_a_share_of_it() {
        let rollup = "55d0-7ffe ---p 00000000 00:00 0  [rollup]\nRss:\t   90000 kB\n\
                      Pss:\t   60000 kB\nPss_Dirty:\t 9000 kB\nPss_Anon:\t   12000 kB\n\
                      Pss_File:\t   47000 kB\nPss_Shmem:\t    1000 kB\nSwapPss:\t 500 kB\n";
        assert_eq!(usage_from_rollup(rollup), Some(13500 * 1024));
        // An older kernel: no split, the whole share counts.
        let old = "Rss:\t90000 kB\nPss:\t60000 kB\n";
        assert_eq!(usage_from_rollup(old), Some(60000 * 1024));
        assert_eq!(usage_from_rollup("Rss:\t1 kB\n"), None);
    }

    /// gVisor's `status` has no split and its `VmRSS` holds every page of
    /// the files a process maps (gVisor faults a file mapping in whole: the
    /// `node` binary alone is about 110 MiB of it), so a Node or TypeScript
    /// script of a few MiB would pass a 256 MiB limit. Its `smaps` tells the
    /// pages apart (measured under runsc 20261102.0; the lines below are
    /// its, trimmed).
    #[test]
    fn under_gvisor_own_memory_is_read_from_each_mapping() {
        let smaps = "\
00400000-0081e000 r--p 00000000 00:24 15950931                           /usr/local/bin/node\n\
Rss:                4216 kB\nPss:                4216 kB\nPrivate_Clean:      4216 kB\nAnonymous:             0 kB\n\
03200000-070dd000 r--p 02e00000 00:24 15950931                           /usr/local/bin/node\n\
Rss:               64372 kB\nPss:               64372 kB\nAnonymous:             0 kB\n\
070ee000-07120000 r--p 06cde000 00:24 15950931                           /usr/local/bin/node\n\
Rss:                 200 kB\nAnonymous:           200 kB\n\
ab926418a000-ab926574e000 rw-p 00000000 00:00 0                          [heap]\n\
Rss:               22288 kB\nAnonymous:         22288 kB\n\
fdc073e00000-fdc074800000 rw-s 00000000 00:1b 3                          /tmp/w/f\n\
Rss:               10240 kB\nAnonymous:             0 kB\n\
fdc074800000-fdc075c00000 rw-s 00000000 00:05 3                          /memfd:m (deleted)\n\
Rss:               20480 kB\nAnonymous:             0 kB\n\
fdc077bf0000-fdc07adf0000 rw-s 00000000 00:05 2                          /dev/zero (deleted)\n\
Rss:               51200 kB\nAnonymous:             0 kB\n\
fdffda597000-fdffdad97000 rw-p 00000000 00:00 0                          [stack]\n\
Rss:                1628 kB\nAnonymous:          1628 kB\nSwap:                 10 kB\n";
        // Private mappings: their anonymous pages (the heap, the stack, the
        // page of the binary it wrote). Shared ones: every resident page
        // (a mapped file of the workspace, memfd, shared anonymous memory),
        // as Linux counts them in RssShmem. Swap too. Not the 68 MiB of the
        // binary it only reads.
        let own = 200 + 22288 + 10240 + 20480 + 51200 + 1628 + 10;
        assert_eq!(usage_from_smaps(smaps), Some(own * 1024));
        // Nothing read: no answer (the caller counts the status's VmRSS).
        assert_eq!(usage_from_smaps(""), None);
        assert_eq!(usage_from_smaps("Rss: 5 kB\n"), None);
        // A kernel that splits its status (Linux) is read from the status.
        assert!(has_split("Name:\tpython3\nVmRSS:\t9 kB\nRssAnon:\t5 kB\n"));
        assert!(!has_split(
            "Name:\tnode\nVmSize:\t1029828 kB\nVmRSS:\t138260 kB\n"
        ));
    }

    #[test]
    fn the_parent_follows_the_last_parenthesis_of_the_name() {
        assert_eq!(
            parent_from_stat("42 (node) S 7 42 42 0 -1 4194560"),
            Some((42, 7))
        );
        assert_eq!(
            parent_from_stat("43 (a) b (c)) R 42 43 1 0"),
            Some((43, 42))
        );
        assert_eq!(parent_from_stat("garbage"), None);
    }

    #[test]
    fn the_tree_is_the_root_and_every_descendant_only() {
        let parents = [
            (10, 1),
            (11, 10),
            (12, 11),
            (13, 12),
            (14, 11),
            (20, 1),
            (21, 20),
            (10, 1),
        ];
        let mut t = tree(10, &parents);
        t.sort();
        assert_eq!(t, vec![10, 11, 12, 13, 14]);
        assert_eq!(tree(99, &parents), vec![99]);
        // A cycle (pids reused while scanning) cannot loop forever.
        assert_eq!(tree(5, &[(6, 5), (5, 6)]).len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_and_its_children_are_read() {
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let alone = usage_from_status(&std::fs::read_to_string("/proc/self/status").unwrap());
        let cheap = tree_usage(std::process::id(), u64::MAX).unwrap();
        let shared = tree_usage(std::process::id(), 0).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(cheap >= alone.unwrap() / 2, "{cheap}");
        assert!(shared > 0, "{shared} {cheap}");
    }
}
