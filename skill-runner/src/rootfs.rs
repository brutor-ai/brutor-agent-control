// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The sandbox's private root: the file-system confinement of both backends.
//!
//! `init` (in its new user and mount namespaces, where it holds every
//! capability over them and nothing outside) builds, for every run, wherever
//! the container lets it make mounts in its own namespaces:
//!
//! * an empty, memory-backed root;
//! * the interpreter and library paths (`READ_EXEC_PATHS` that exist), bound
//!   read-only with every mount below them, `nosuid` and `nodev`; a path that
//!   is a symbolic link (`/bin -> usr/bin`) is the same link;
//! * the device files (`/dev/null`, ...) bound read-write, `nosuid`,
//!   `noexec`;
//! * the processor's description (`CPU_FACTS`), as read-only copies: nothing
//!   of the runner's /proc or /sys is mounted;
//! * the run's code (its own copy of the version's files) bound read-only,
//!   `nosuid`, `nodev`, `noexec`, at its own path;
//! * the script's data directory, TMPDIR and HOME bound read-write,
//!   `nosuid`, `nodev`, `noexec`, at their own paths;
//! * then the root itself read-only.
//!
//! On the `native` backend Landlock, where the kernel has it, is a second
//! layer over the same paths (`confine.rs`), and holds the file system alone
//! (from ABI 3) where the container refuses the mounts: a seccomp profile
//! without `mount`, `umount2` and `pivot_root`, or AppArmor's or SELinux's
//! container policy. gVisor implements no Landlock: there the root is
//! required.
//! The script's seccomp filter refuses `mount`, `umount2`, `pivot_root`,
//! `chroot`, `setns` and new namespaces, so the root it starts in is the
//! root it ends in.
//!
//! Nothing else of the runner's filesystem exists in it: not the other
//! sessions' workspaces, not the runner's binary, not /proc or /sys (but
//! for those copies), not /tmp. The
//! runner's own view is untouched (the mounts are in the sandbox's mount
//! namespace). The technique is bubblewrap's: a tmpfs over a directory that
//! certainly exists (the workspace), `pivot_root` into it so the old root is
//! reachable as `/oldroot`, the binds from `/oldroot/<path>` to
//! `/newroot/<path>`, the old root detached, and `pivot_root` into
//! `/newroot`.
//!
//! A bind keeps the flags the kernel locked on its source (a mount made in a
//! more privileged namespace cannot lose `nosuid`, `noexec`, `ro`, ... in a
//! less privileged one): each remount adds the source's flags to the ones
//! asked for.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::sandbox::InitSpec;

const OLD: &str = "/oldroot";
const NEW: &str = "/newroot";

fn c(path: &Path) -> Result<CString, String> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| format!("{}: NUL", path.display()))
}

fn err(what: &str, path: &Path) -> String {
    format!(
        "{what} {}: {}",
        path.display(),
        std::io::Error::last_os_error()
    )
}

fn mount(
    source: Option<&Path>,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<(), String> {
    let source = source.map(c).transpose()?;
    let target_c = c(target)?;
    let fstype = fstype.map(|f| CString::new(f).expect("literal"));
    let data = data.map(|d| CString::new(d).expect("literal"));
    // SAFETY: every pointer is a NUL-terminated string this function owns,
    // or null.
    let rc = unsafe {
        libc::mount(
            source.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            target_c.as_ptr(),
            fstype.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            flags,
            data.as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>()),
        )
    };
    if rc != 0 {
        return Err(err("mount", target));
    }
    Ok(())
}

fn pivot_root(new_root: &Path, put_old: &Path) -> Result<(), String> {
    let (n, o) = (c(new_root)?, c(put_old)?);
    // SAFETY: two NUL-terminated paths this function owns.
    if unsafe { libc::syscall(libc::SYS_pivot_root, n.as_ptr(), o.as_ptr()) } != 0 {
        return Err(err("pivot_root", new_root));
    }
    Ok(())
}

fn detach(target: &Path) -> Result<(), String> {
    let t = c(target)?;
    // SAFETY: a NUL-terminated path this function owns.
    if unsafe { libc::umount2(t.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(err("umount", target));
    }
    Ok(())
}

fn chdir(path: &Path) -> Result<(), String> {
    rustix::process::chdir(path).map_err(|e| format!("chdir {}: {e}", path.display()))
}

/// The mount flags the kernel reports for the mount `path` is on, as the
/// `MS_*` flags a remount must keep.
fn locked_flags(path: &Path) -> Result<libc::c_ulong, String> {
    let p = c(path)?;
    // SAFETY: statvfs writes into the struct this function owns.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(p.as_ptr(), &mut st) } != 0 {
        return Err(err("statvfs", path));
    }
    let f = st.f_flag;
    let mut out: libc::c_ulong = 0;
    for (st_flag, ms_flag) in [
        (libc::ST_RDONLY, libc::MS_RDONLY),
        (libc::ST_NOSUID, libc::MS_NOSUID),
        (libc::ST_NODEV, libc::MS_NODEV),
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
        (libc::ST_NOATIME, libc::MS_NOATIME),
        (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
        (libc::ST_RELATIME, libc::MS_RELATIME),
    ] {
        if f & st_flag != 0 {
            out |= ms_flag;
        }
    }
    Ok(out)
}

/// Remount the bind at `target` with `flags` and whatever its source locked.
fn remount(target: &Path, flags: libc::c_ulong) -> Result<(), String> {
    let all = flags | locked_flags(target)? | libc::MS_REMOUNT | libc::MS_BIND;
    mount(None, target, None, all, None)
}

/// The mount points at or under `under` (from the old root's view of this
/// process's mounts), deepest last.
fn mounts_under(under: &Path) -> Result<Vec<PathBuf>, String> {
    let info = std::fs::read_to_string(format!("{OLD}/proc/self/mountinfo"))
        .map_err(|e| format!("mountinfo: {e}"))?;
    let mut out: Vec<PathBuf> = info
        .lines()
        .filter_map(|line| line.split(' ').nth(4))
        .map(|p| PathBuf::from(unescape_mountinfo(p)))
        .filter(|p| p.starts_with(under))
        .collect();
    out.sort_by_key(|p| p.components().count());
    out.dedup();
    Ok(out)
}

/// mountinfo writes a space, tab, newline and backslash as `\NNN` (octal).
pub fn unescape_mountinfo(field: &str) -> String {
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|d| (b'0'..=b'7').contains(d))
        {
            let v = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// How a path is bound into the new root.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bind {
    /// Interpreter and library paths: read-only, every mount below them too.
    ReadOnly,
    /// Device files: read-write, no execute, no set-id.
    Device,
    /// The data directory, TMPDIR and HOME: read-write, no execute, no
    /// device, no set-id.
    Workspace,
    /// The run's code: read-only, no execute, no device, no set-id.
    Code,
}

fn inside(root: &str, path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    let rel = path.strip_prefix("/").expect("absolute");
    if rel
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(format!("{} is not in normal form", path.display()));
    }
    Ok(Path::new(root).join(rel))
}

fn bind(path: &Path, how: Bind) -> Result<(), String> {
    let source = inside(OLD, path)?;
    let target = inside(NEW, path)?;
    let meta =
        std::fs::symlink_metadata(&source).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    if meta.file_type().is_symlink() {
        // /bin -> usr/bin: the same link, resolved inside the new root.
        let to = std::fs::read_link(&source).map_err(|e| format!("{}: {e}", path.display()))?;
        return std::os::unix::fs::symlink(&to, &target)
            .map_err(|e| format!("{}: {e}", target.display()));
    }
    if meta.is_dir() {
        std::fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
    } else {
        std::fs::File::create(&target).map_err(|e| format!("{}: {e}", target.display()))?;
    }
    mount(
        Some(&source),
        &target,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    )?;
    match how {
        Bind::ReadOnly => {
            // The bind is recursive: every mount below it is made read-only
            // too (Docker's /etc/hosts, /etc/resolv.conf, ...).
            for m in mounts_under(&target)? {
                remount(&m, libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV)?;
            }
            Ok(())
        }
        Bind::Device => remount(&target, libc::MS_NOSUID | libc::MS_NOEXEC),
        Bind::Workspace => remount(&target, libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC),
        Bind::Code => remount(
            &target,
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        ),
    }
}

/// The most a copied fact may be: `/proc/cpuinfo` has about 1.5 KB for each
/// processor.
const MAX_FACT_BYTES: u64 = 2 * 1024 * 1024;

/// Copy a file the kernel makes up as it is read into the new root, where
/// it is read-only once the root is. One that cannot be read, or is larger
/// than any such file is, stays absent: a script then finds what it found
/// before there were copies.
fn copy_fact(path: &Path) -> Result<(), String> {
    use std::io::Read as _;
    let source = inside(OLD, path)?;
    let target = inside(NEW, path)?;
    let mut content = Vec::new();
    let read = std::fs::File::open(&source)
        .and_then(|f| f.take(MAX_FACT_BYTES + 1).read_to_end(&mut content));
    if read.is_err() || content.len() as u64 > MAX_FACT_BYTES {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(&target, content).map_err(|e| format!("{}: {e}", target.display()))
}

/// Why the private root was not built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootFailure {
    /// The container refused the first mount, before anything the process
    /// sees changed: the run may go on under Landlock alone.
    Refused(String),
    /// A later step failed, with the process's view part made: nothing runs.
    Broken(String),
}

/// Give the calling process (init, in its new user and mount namespaces) a
/// root that holds only what `spec` names. Its working directory is the
/// run's code afterwards.
pub fn isolate(spec: &InitSpec) -> Result<(), RootFailure> {
    check_layout(spec).map_err(RootFailure::Broken)?;
    // Nothing done here propagates back to the runner's mount namespace.
    // Refused here (a seccomp profile, AppArmor, SELinux), nothing changed.
    mount(
        None,
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    )
    .map_err(RootFailure::Refused)?;
    // A tmpfs over the workspace (it exists, it is ours): it becomes the
    // root, the old root is /oldroot, and the workspace's own content is
    // reachable again as /oldroot/<workspace>. Refused here, still nothing
    // the process sees has changed.
    let base = &spec.workspace;
    mount(
        Some(Path::new("tmpfs")),
        base,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755"),
    )
    .map_err(RootFailure::Refused)?;
    build(spec).map_err(RootFailure::Broken)
}

/// The rest of [`isolate`], from the tmpfs over the workspace on.
fn build(spec: &InitSpec) -> Result<(), String> {
    let base = &spec.workspace;
    chdir(base)?;
    for d in ["newroot", "oldroot"] {
        std::fs::create_dir(d).map_err(|e| format!("{d}: {e}"))?;
    }
    pivot_root(Path::new("."), Path::new("oldroot"))?;
    chdir(Path::new("/"))?;
    mount(
        Some(Path::new("tmpfs")),
        Path::new(NEW),
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755"),
    )?;

    for p in &spec.read_exec {
        bind(p, Bind::ReadOnly)?;
    }
    for d in &spec.devices {
        bind(d, Bind::Device)?;
    }
    for f in &spec.facts {
        copy_fact(f)?;
    }
    bind(&spec.code, Bind::Code)?;
    bind(&spec.workspace, Bind::Workspace)?;
    for own in spec.scratch.iter().chain(spec.home.iter()) {
        bind(own, Bind::Workspace)?;
    }

    // The old root goes; the new one is entered and made read-only.
    detach(Path::new(OLD))?;
    chdir(Path::new(NEW))?;
    pivot_root(Path::new("."), Path::new("."))?;
    detach(Path::new("."))?;
    chdir(Path::new("/"))?;
    mount(
        None,
        Path::new("/"),
        None,
        libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        None,
    )?;
    chdir(&spec.code)
}

/// The run's folders are bound in order, so none may lie inside another: a
/// writable folder bound over the code's parent would hide its read-only
/// bind, and the code bound inside a writable folder would make a read-only
/// window in it. (The runner makes them side by side; this refuses any
/// other layout before a mount is made.)
fn check_layout(spec: &InitSpec) -> Result<(), String> {
    let own: Vec<&Path> = std::iter::once(spec.code.as_path())
        .chain(std::iter::once(spec.workspace.as_path()))
        .chain(spec.scratch.iter().map(PathBuf::as_path))
        .chain(spec.home.iter().map(PathBuf::as_path))
        .collect();
    for (i, a) in own.iter().enumerate() {
        for b in own.iter().skip(i + 1) {
            if a.starts_with(b) || b.starts_with(a) {
                return Err(format!(
                    "the run's folders {} and {} overlap",
                    a.display(),
                    b.display()
                ));
            }
        }
        if spec.read_exec.iter().any(|r| a.starts_with(r)) {
            return Err(format!("{} lies in a read-only system path", a.display()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_escapes_are_read() {
        assert_eq!(unescape_mountinfo("/etc/hosts"), "/etc/hosts");
        assert_eq!(unescape_mountinfo("/a\\040b"), "/a b");
        assert_eq!(unescape_mountinfo("/a\\134b"), "/a\\b");
        assert_eq!(unescape_mountinfo("/end\\04"), "/end\\04");
    }

    fn spec(code: &str, workspace: &str, scratch: &str, home: &str) -> InitSpec {
        InitSpec {
            code: code.into(),
            workspace: workspace.into(),
            scratch: Some(scratch.into()),
            home: Some(home.into()),
            uid: 10001,
            gid: 10001,
            read_exec: vec!["/usr".into(), "/etc".into()],
            devices: vec!["/dev/null".into()],
            facts: Vec::new(),
            backend: crate::sandbox::Backend::Native,
            mode: crate::sandbox::Mode::ProcessProbe,
            limits: crate::sandbox::ScriptLimits::DEFAULT,
        }
    }

    #[test]
    fn the_runs_folders_must_lie_side_by_side_outside_the_system_paths() {
        let ok = spec(
            "/tmp/w/.run/a/code",
            "/tmp/w/.run/a/data",
            "/tmp/w/.tmp/b",
            "/tmp/w/.tmp/c",
        );
        assert_eq!(check_layout(&ok), Ok(()));
        for (bad, why) in [
            (
                spec(
                    "/tmp/w/.run/a/data/code",
                    "/tmp/w/.run/a/data",
                    "/tmp/w/.tmp/b",
                    "/tmp/w/.tmp/c",
                ),
                "overlap",
            ),
            (
                spec(
                    "/tmp/w/.run/a/code",
                    "/tmp/w/.run/a",
                    "/tmp/w/.tmp/b",
                    "/tmp/w/.tmp/c",
                ),
                "overlap",
            ),
            (
                spec(
                    "/tmp/w/.run/a/code",
                    "/tmp/w/.run/a/data",
                    "/tmp/w/.tmp/b",
                    "/tmp/w/.tmp/b",
                ),
                "overlap",
            ),
            (
                spec(
                    "/usr/lib/x",
                    "/tmp/w/.run/a/data",
                    "/tmp/w/.tmp/b",
                    "/tmp/w/.tmp/c",
                ),
                "read-only system path",
            ),
        ] {
            let e = check_layout(&bad).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn only_absolute_normal_paths_are_bound() {
        assert_eq!(
            inside(NEW, Path::new("/usr/lib")).unwrap(),
            PathBuf::from("/newroot/usr/lib")
        );
        for bad in ["usr", "/usr/../etc", "../usr"] {
            assert!(inside(NEW, Path::new(bad)).is_err(), "{bad}");
        }
    }
}
