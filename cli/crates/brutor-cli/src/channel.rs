// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The credential channel of an external subcommand, for a credential that
//! came from the environment (`BRUTOR_TOKEN`, `BRUTOR_API_KEY`).
//!
//! An external subcommand never gets a credential variable: `brutor` removes
//! every one from its environment, and the child asks the pipe-only helpers
//! (`brutor auth admin-token`, `brutor auth runtime-key`). A helper serves the
//! credential from the source the parent resolved it from. From the keychain
//! (or the insecure file) the helper reads it again itself. From the
//! environment it cannot (the variable is gone), and re-exporting the
//! variable would hand it to every process the child starts. So the parent
//! opens this channel for the child alone:
//!
//! * **Unix (Linux, macOS): an inherited descriptor.** Before it starts the
//!   child, the parent makes an anonymous `AF_UNIX` datagram socket pair. Its
//!   own end is close-on-exec; the other is inherited by the child (and by
//!   the processes the child starts, which is how a helper the child runs
//!   reaches it), its number in [`VAR`]. The parent drops its copy of the
//!   child's end once the child runs. A process that did not inherit the
//!   descriptor has nothing to connect to: the socket has no name, and a
//!   number in the variable names nothing in another process.
//! * **One request, one reply socket.** A helper makes a socket pair of its
//!   own, sends one datagram (`brutor-credential/1`, the kind, the profile)
//!   with one end attached (`SCM_RIGHTS`), and reads the answer from the end
//!   it kept: `ok` and the credential, or `none` (this channel does not serve
//!   that kind or profile: the helper reads the store). Each request has its
//!   own reply socket, so helpers may run one after another or at once.
//! * **Closed when the child exits.** The parent serves until the child ends,
//!   then closes its end: a process the child left behind asks a socket no
//!   one reads, and fails.
//! * **Only what came from the environment**, for the parent's profile. A
//!   kind the parent read from the keychain is answered `none`.
//!
//! * **Windows: a named pipe for the processes of one job object.** Windows
//!   has no descriptor passing that a helper's own child would inherit
//!   whatever started it, so the parent serves a named pipe instead, named
//!   in [`VAR`]: `\\.\pipe\brutor-credential-<parent pid>-<128 random
//!   bits>`. Its security descriptor admits only its owner (the user
//!   `brutor` runs as) and it refuses remote clients; the first instance is
//!   created as the first (`FILE_FLAG_FIRST_PIPE_INSTANCE`), so no one holds
//!   the name before it. A name is not a secret from processes of the same
//!   user, so a name is never what admits a caller: before it starts the
//!   child, the parent puts itself in a job object of its own, which the
//!   child and every process it starts then belong to (a job's descendants
//!   cannot leave it), and the pipe answers a client only when the
//!   process id the pipe reports for it (`GetNamedPipeClientProcessId`) is
//!   in that job. Any other process is answered `refused`. A helper speaks
//!   only to a pipe of that grammar whose server is the process the name
//!   names, so a pipe another process opens under such a name never gets a
//!   request. Each connection is one request and one answer, served in a
//!   thread of its own, so helpers may run one after another or at once.
//!   An inherited anonymous pipe was not chosen: its two ends are one byte
//!   stream shared by every helper, with no reply channel of each request's
//!   own, and a process the child starts inherits it only when the child
//!   lets its handles be inherited.

use std::ffi::OsString;

use crate::credentials::{CredentialKind, Secret};

/// The variable naming the channel: the inherited descriptor's number.
#[cfg(not(windows))]
pub const VAR: &str = "BRUTOR_CREDENTIAL_FD";
/// The variable naming the channel: the pipe's name.
#[cfg(windows)]
pub const VAR: &str = "BRUTOR_CREDENTIAL_PIPE";

/// The first line of a request.
const PROTOCOL: &str = "brutor-credential/1";

/// The most bytes of a request or an answer.
const MAX_MESSAGE: usize = 16 * 1024;

/// What the parent serves: the credentials it read from the environment,
/// for its profile.
#[derive(Debug, Clone)]
pub struct Served {
    /// The parent's profile.
    pub profile: String,
    /// The admin credential, when it came from `BRUTOR_TOKEN`.
    pub admin: Option<Secret>,
    /// The runtime key, when it came from `BRUTOR_API_KEY`.
    pub runtime: Option<Secret>,
}

impl Served {
    /// Whether there is anything to serve.
    pub fn is_empty(&self) -> bool {
        self.admin.is_none() && self.runtime.is_none()
    }

    fn answer(&self, request: &[u8]) -> Vec<u8> {
        let Some((kind, profile)) = parse_request(request) else {
            return b"refused\nnot a request of this channel".to_vec();
        };
        let secret = match kind {
            CredentialKind::Admin => self.admin.as_ref(),
            CredentialKind::Runtime => self.runtime.as_ref(),
        };
        match secret {
            Some(s) if profile == self.profile => {
                let mut out = b"ok\n".to_vec();
                out.extend_from_slice(s.expose().as_bytes());
                out
            }
            _ => b"none\n".to_vec(),
        }
    }
}

fn kind_name(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::Admin => "admin",
        CredentialKind::Runtime => "runtime",
    }
}

fn request_text(kind: CredentialKind, profile: &str) -> String {
    format!("{PROTOCOL}\n{}\n{profile}\n", kind_name(kind))
}

fn parse_request(raw: &[u8]) -> Option<(CredentialKind, &str)> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut lines = text.strip_suffix('\n')?.split('\n');
    if lines.next()? != PROTOCOL {
        return None;
    }
    let kind = match lines.next()? {
        "admin" => CredentialKind::Admin,
        "runtime" => CredentialKind::Runtime,
        _ => return None,
    };
    let profile = lines.next()?;
    lines.next().is_none().then_some((kind, profile))
}

/// What a helper got from the channel.
#[derive(Debug)]
pub enum Answer {
    /// The parent's credential.
    Credential(Secret),
    /// The channel does not serve this kind or profile: read the store.
    NotServed,
}

/// Why the channel could not be asked.
#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    /// The variable does not name a descriptor of this process's channel.
    #[error("{VAR} does not name the credential channel of a parent brutor: {0}")]
    NotAChannel(String),
    /// The parent no longer serves (its child ended), or did not answer.
    #[error("the parent brutor's credential channel is closed: {0}")]
    Closed(String),
    /// The answer is not one of the channel's.
    #[error("the parent brutor's credential channel answered {0}")]
    BadAnswer(String),
    /// This platform has no credential channel.
    #[error("this platform has no credential channel")]
    Unsupported,
}

/// Where the channel is, when this process was given one ([`VAR`]).
pub fn inherited(var: Option<OsString>) -> Option<Result<Endpoint, ChannelError>> {
    let raw = var?;
    Some(raw.to_str().and_then(endpoint).ok_or_else(|| {
        ChannelError::NotAChannel(format!("{:?} is not {ENDPOINT}", raw.to_string_lossy()))
    }))
}

/// The channel's place on Unix: the inherited descriptor's number.
#[cfg(not(windows))]
pub type Endpoint = i32;

#[cfg(not(windows))]
const ENDPOINT: &str = "a descriptor number above 2";

#[cfg(not(windows))]
fn endpoint(raw: &str) -> Option<Endpoint> {
    raw.parse::<i32>().ok().filter(|n| *n > 2)
}

fn parse_answer(raw: &[u8]) -> Result<Answer, ChannelError> {
    if raw == b"none\n" {
        return Ok(Answer::NotServed);
    }
    if let Some(value) = raw.strip_prefix(b"ok\n") {
        let text = std::str::from_utf8(value)
            .map_err(|_| ChannelError::BadAnswer("a credential that is not text".into()))?;
        return Secret::new(text)
            .map(Answer::Credential)
            .map_err(|e| ChannelError::BadAnswer(format!("a credential that is not valid: {e}")));
    }
    if raw.starts_with(b"refused\n") {
        return Err(ChannelError::BadAnswer("a refusal of the request".into()));
    }
    Err(ChannelError::BadAnswer(
        "something that is not an answer".into(),
    ))
}

#[cfg(unix)]
pub use unix::{Channel, ask};

#[cfg(unix)]
mod unix {
    use std::io::{IoSlice, IoSliceMut, Read};
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::process::{Child, Command};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use nix::errno::Errno;
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    use nix::sys::socket::{
        AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, UnixAddr,
        getsockname, recvmsg, send, sendmsg, socketpair,
    };

    use super::{Answer, ChannelError, MAX_MESSAGE, Served, parse_answer, request_text};
    use crate::credentials::CredentialKind;

    /// How long the server waits between looks at whether to stop.
    const POLL: Duration = Duration::from_millis(50);
    /// How long a helper waits for its answer.
    const ANSWER_WITHIN: Duration = Duration::from_secs(10);

    fn pair(ty: SockType) -> std::io::Result<(OwnedFd, OwnedFd)> {
        socketpair(AddressFamily::Unix, ty, None, SockFlag::empty()).map_err(std::io::Error::from)
    }

    fn set_cloexec(fd: &OwnedFd, on: bool) -> std::io::Result<()> {
        let flags = if on {
            FdFlag::FD_CLOEXEC
        } else {
            FdFlag::empty()
        };
        fcntl(fd, FcntlArg::F_SETFD(flags))
            .map(drop)
            .map_err(std::io::Error::from)
    }

    /// The parent's side: open while its child runs.
    #[derive(Debug)]
    pub struct Channel {
        child_end: Option<OwnedFd>,
        stop: Arc<AtomicBool>,
        server: Option<JoinHandle<()>>,
    }

    impl Channel {
        /// Open the channel and start serving `served`.
        pub fn open(served: Served) -> std::io::Result<Self> {
            let (mine, theirs) = pair(SockType::Datagram)?;
            // Only the child's end crosses exec.
            set_cloexec(&mine, true)?;
            set_cloexec(&theirs, false)?;
            let socket = UnixDatagram::from(mine);
            socket.set_read_timeout(Some(POLL))?;
            let stop = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stop);
            let server = std::thread::Builder::new()
                .name("brutor-credential-channel".into())
                .spawn(move || serve(&socket, &served, &flag))?;
            Ok(Self {
                child_end: Some(theirs),
                stop,
                server: Some(server),
            })
        }

        /// The number the child's end has (the same in the child).
        pub fn child_fd(&self) -> Option<RawFd> {
            self.child_end.as_ref().map(AsRawFd::as_raw_fd)
        }

        /// The value of [`super::VAR`] for the child.
        pub fn variable(&self) -> Option<String> {
            self.child_fd().map(|fd| fd.to_string())
        }

        /// Start the child, which inherits its end; then drop the parent's
        /// copy of it.
        pub fn spawn(&mut self, cmd: &mut Command) -> std::io::Result<Child> {
            let child = cmd.spawn()?;
            self.started();
            Ok(child)
        }

        /// A copy of the child's end, as a process the child left behind holds one.
        #[cfg(test)]
        pub(crate) fn copy_of_child_end(&self) -> Option<OwnedFd> {
            self.child_end.as_ref().and_then(|f| f.try_clone().ok())
        }

        /// The child runs: the parent drops its copy of the child's end, so
        /// only the child's processes hold one.
        pub fn started(&mut self) {
            self.child_end = None;
        }

        /// The child ended: stop serving and close the parent's end.
        pub fn close(mut self) {
            self.shut();
        }

        fn shut(&mut self) {
            self.child_end = None;
            self.stop.store(true, Ordering::SeqCst);
            if let Some(t) = self.server.take() {
                let _ = t.join();
            }
        }
    }

    impl Drop for Channel {
        fn drop(&mut self) {
            self.shut();
        }
    }

    fn serve(socket: &UnixDatagram, served: &Served, stop: &AtomicBool) {
        let fd = socket.as_raw_fd();
        let mut buf = vec![0u8; MAX_MESSAGE];
        let mut space = nix::cmsg_space!([RawFd; 4]);
        while !stop.load(Ordering::SeqCst) {
            let mut iov = [IoSliceMut::new(&mut buf)];
            let Ok(msg) = recvmsg::<()>(fd, &mut iov, Some(&mut space), MsgFlags::empty()) else {
                // The timeout (look at the flag again), or an interruption.
                continue;
            };
            let len = msg.bytes;
            let truncated = msg
                .flags
                .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC);
            let mut replies: Vec<RawFd> = Vec::new();
            if let Ok(cmsgs) = msg.cmsgs() {
                for c in cmsgs {
                    if let ControlMessageOwned::ScmRights(fds) = c {
                        replies.extend(fds);
                    }
                }
            }
            // One reply socket, or nothing is answered; every received
            // descriptor is closed.
            if let [reply] = replies.as_slice()
                && !truncated
            {
                let answer = served.answer(&buf[..len]);
                let _ = send(*reply, &answer, MsgFlags::empty());
            }
            for r in replies {
                let _ = nix::unistd::close(r);
            }
        }
    }

    /// A helper's side: ask the channel `fd` for the credential of `kind` of `profile`.
    pub fn ask(fd: i32, kind: CredentialKind, profile: &str) -> Result<Answer, ChannelError> {
        // Only an unnamed AF_UNIX socket is the channel: a descriptor of any
        // other kind (a file, a terminal, a named socket) is never written to.
        let addr: UnixAddr =
            getsockname(fd).map_err(|e| ChannelError::NotAChannel(e.to_string()))?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let unnamed = addr.is_unnamed();
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        // macOS answers an unnamed socket with a path of NUL bytes.
        let unnamed = addr.path().is_none_or(|p| {
            use std::os::unix::ffi::OsStrExt;
            p.as_os_str().as_bytes().iter().all(|b| *b == 0)
        });
        if !unnamed {
            return Err(ChannelError::NotAChannel("a named socket".into()));
        }
        let (keep, give) =
            pair(SockType::Stream).map_err(|e| ChannelError::Closed(e.to_string()))?;
        set_cloexec(&keep, true).map_err(|e| ChannelError::Closed(e.to_string()))?;
        // The timeout is set before the request goes: macOS refuses it
        // (EINVAL) on a socket whose peer has already answered and closed.
        let mut stream = UnixStream::from(keep);
        stream
            .set_read_timeout(Some(ANSWER_WITHIN))
            .map_err(|e| ChannelError::Closed(e.to_string()))?;
        let request = request_text(kind, profile);
        let fds = [give.as_raw_fd()];
        // A datagram socket refuses a send while the parent's receive queue
        // is full (macOS: ENOBUFS, at once, rather than blocking), which many
        // helpers at once reach. That is back-pressure, not a closed
        // channel: the request is sent again until the parent takes it.
        let deadline = Instant::now() + ANSWER_WITHIN;
        let mut pause = Duration::from_millis(1);
        loop {
            match sendmsg::<()>(
                fd,
                &[IoSlice::new(request.as_bytes())],
                &[ControlMessage::ScmRights(&fds)],
                MsgFlags::empty(),
                None,
            ) {
                Ok(_) => break,
                Err(Errno::ENOBUFS | Errno::EAGAIN | Errno::EINTR) if Instant::now() < deadline => {
                    std::thread::sleep(pause);
                    pause = (pause * 2).min(Duration::from_millis(50));
                }
                Err(e) => return Err(ChannelError::Closed(e.to_string())),
            }
        }
        // The parent holds its copy now; ours is closed, so the answer ends
        // when the parent closes its copy.
        drop(give);
        let mut answer = Vec::new();
        stream
            .by_ref()
            .take(MAX_MESSAGE as u64 + 1)
            .read_to_end(&mut answer)
            .map_err(|e| ChannelError::Closed(format!("no answer: {e}")))?;
        if answer.is_empty() {
            return Err(ChannelError::Closed("no answer".into()));
        }
        let parsed = parse_answer(&answer);
        zeroize::Zeroize::zeroize(&mut answer);
        parsed
    }
}

#[cfg(windows)]
pub use windows::{Channel, Endpoint, ask};
#[cfg(windows)]
use windows::{ENDPOINT, endpoint};

#[cfg(windows)]
mod windows;

#[cfg(not(any(unix, windows)))]
pub use other::{Channel, ask};

/// A platform with neither: no channel (the helper reads the store).
#[cfg(not(any(unix, windows)))]
mod other {
    use std::process::{Child, Command};

    use super::{Answer, ChannelError, Endpoint, Served};
    use crate::credentials::CredentialKind;

    /// No channel here.
    #[derive(Debug)]
    pub struct Channel;

    impl Channel {
        /// This platform has no channel.
        pub fn open(_served: Served) -> std::io::Result<Self> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                ChannelError::Unsupported.to_string(),
            ))
        }
        /// Never reached.
        pub fn variable(&self) -> Option<String> {
            None
        }
        /// Never reached.
        pub fn spawn(&mut self, cmd: &mut Command) -> std::io::Result<Child> {
            cmd.spawn()
        }
        /// Never reached.
        pub fn close(self) {}
    }

    /// This platform has no channel.
    pub fn ask(
        _at: Endpoint,
        _kind: CredentialKind,
        _profile: &str,
    ) -> Result<Answer, ChannelError> {
        Err(ChannelError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn served() -> Served {
        Served {
            profile: "ci".into(),
            admin: Some(Secret::new("bst_admin-Secret-1").unwrap()),
            runtime: None,
        }
    }

    #[test]
    fn the_request_grammar() {
        assert_eq!(
            parse_request(request_text(CredentialKind::Admin, "ci").as_bytes()),
            Some((CredentialKind::Admin, "ci"))
        );
        for bad in [
            "",
            "brutor-credential/1\nadmin\nci",
            "brutor-credential/2\nadmin\nci\n",
            "brutor-credential/1\nroot\nci\n",
            "brutor-credential/1\nadmin\nci\nmore\n",
        ] {
            assert_eq!(parse_request(bad.as_bytes()), None, "{bad:?}");
        }
    }

    #[test]
    fn only_a_served_kind_of_the_parents_profile_is_answered() {
        let s = served();
        let ok = s.answer(request_text(CredentialKind::Admin, "ci").as_bytes());
        assert_eq!(ok, b"ok\nbst_admin-Secret-1");
        assert_eq!(
            s.answer(request_text(CredentialKind::Runtime, "ci").as_bytes()),
            b"none\n"
        );
        assert_eq!(
            s.answer(request_text(CredentialKind::Admin, "prod").as_bytes()),
            b"none\n"
        );
        assert!(s.answer(b"GET / HTTP/1.1\r\n").starts_with(b"refused\n"));
    }

    #[test]
    fn answers_parse_and_nothing_else_does() {
        assert!(matches!(
            parse_answer(b"ok\nbst_x-1"),
            Ok(Answer::Credential(_))
        ));
        assert!(matches!(parse_answer(b"none\n"), Ok(Answer::NotServed)));
        assert!(parse_answer(b"ok\nwith space").is_err());
        assert!(parse_answer(b"refused\nx").is_err());
        assert!(parse_answer(b"hello").is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn the_variable_names_a_descriptor_above_the_standard_streams() {
        assert!(inherited(None).is_none());
        assert!(matches!(inherited(Some("7".into())), Some(Ok(7))));
        for bad in ["0", "2", "-1", "x", ""] {
            assert!(matches!(inherited(Some(bad.into())), Some(Err(_))), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_gets_the_credential_repeatedly_and_at_once_until_the_channel_closes() {
        use std::os::fd::AsRawFd;

        let mut channel = Channel::open(served()).unwrap();
        let fd = channel.child_fd().unwrap();
        for _ in 0..3 {
            match ask(fd, CredentialKind::Admin, "ci").unwrap() {
                Answer::Credential(s) => assert_eq!(s.expose(), "bst_admin-Secret-1"),
                Answer::NotServed => panic!("not served"),
            }
        }
        let at_once: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(move || ask(fd, CredentialKind::Admin, "ci")))
            .collect();
        for t in at_once {
            assert!(matches!(t.join().unwrap(), Ok(Answer::Credential(_))));
        }
        assert!(matches!(
            ask(fd, CredentialKind::Runtime, "ci"),
            Ok(Answer::NotServed)
        ));
        // Keep a copy of the child's end, as a process the child left behind would.
        let left_behind = channel.copy_of_child_end().unwrap();
        channel.started();
        channel.close();
        assert!(ask(left_behind.as_raw_fd(), CredentialKind::Admin, "ci").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn many_helpers_at_once_each_get_the_credential_or_a_clear_error_never_an_empty_one() {
        let mut channel = Channel::open(served()).unwrap();
        let fd = channel.child_fd().unwrap();
        for _round in 0..20 {
            let at_once: Vec<_> = (0..64)
                .map(|_| std::thread::spawn(move || ask(fd, CredentialKind::Admin, "ci")))
                .collect();
            for t in at_once {
                match t.join().unwrap() {
                    Ok(Answer::Credential(s)) => assert_eq!(s.expose(), "bst_admin-Secret-1"),
                    other => panic!("a helper among many at once got {other:?}"),
                }
            }
        }
        channel.started();
        channel.close();
    }

    #[cfg(unix)]
    #[test]
    fn a_descriptor_that_is_not_the_channel_is_never_written_to() {
        use std::os::fd::AsRawFd;

        let file = tempfile::tempfile().unwrap();
        assert!(matches!(
            ask(file.as_raw_fd(), CredentialKind::Admin, "ci"),
            Err(ChannelError::NotAChannel(_))
        ));
        assert_eq!(file.metadata().unwrap().len(), 0);
        let dir = tempfile::tempdir().unwrap();
        let named = std::os::unix::net::UnixDatagram::bind(dir.path().join("s")).unwrap();
        assert!(matches!(
            ask(named.as_raw_fd(), CredentialKind::Admin, "ci"),
            Err(ChannelError::NotAChannel(_))
        ));
        // A number that names nothing.
        assert!(ask(1_000_000, CredentialKind::Admin, "ci").is_err());
    }
}
