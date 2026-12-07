// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The credential channel on Windows: a named pipe the parent serves to the
//! processes of one job object (see the parent module for the design).

use std::convert::Infallible;
use std::io::{Read, Write};
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::Duration;

use interprocess::ConnectWaitMode;
use interprocess::os::windows::named_pipe::{
    PipeListener, PipeListenerOptions, PipeMode, PipeStream, pipe_mode,
};
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use widestring::U16CString;
use win32job::Job;

use super::{Answer, ChannelError, MAX_MESSAGE, Served, parse_answer, request_text};
use crate::credentials::CredentialKind;

type Stream = PipeStream<pipe_mode::Bytes, pipe_mode::Bytes>;
type Listener = PipeListener<pipe_mode::Bytes, pipe_mode::Bytes>;

/// Every channel's name starts so; the parent's process id and 32 lowercase
/// hexadecimal digits (128 random bits) follow, joined by `-`.
const PREFIX: &str = r"\\.\pipe\brutor-credential-";

/// The pipe's security descriptor: a protected DACL of one entry, full
/// access for the owner (`OW`, the user the parent runs as). No one else,
/// not even read access for Everyone (a named pipe's default).
const SDDL: &str = "D:P(A;;GA;;;OW)";

/// How long a helper waits for a pipe instance and for its answer.
const ANSWER_WITHIN: Duration = Duration::from_secs(10);
/// How long closing the channel waits to wake its server.
const WAKE_WITHIN: Duration = Duration::from_secs(2);
/// The most connections served at once; more are dropped unanswered.
const AT_ONCE: usize = 64;

pub(super) const ENDPOINT: &str = "the name of a brutor credential pipe";

/// The channel's place: the pipe's name and the process that serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    path: String,
    server: u32,
}

/// The channel named by `raw`, when it has the grammar of one.
pub(super) fn endpoint(raw: &str) -> Option<Endpoint> {
    let rest = raw.strip_prefix(PREFIX)?;
    let (pid, nonce) = rest.split_once('-')?;
    let server = pid
        .parse::<u32>()
        .ok()
        .filter(|p| *p != 0 && pid == p.to_string())?;
    let random = nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    random.then(|| Endpoint {
        path: raw.to_owned(),
        server,
    })
}

fn other(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// The parent's side: open while its child runs.
pub struct Channel {
    endpoint: Endpoint,
    job: Arc<Job>,
    stop: Arc<AtomicBool>,
    server: Option<Server>,
}

/// The thread that serves the pipe, and word of its end: nothing is ever
/// sent on `ended`; it disconnects when the thread ends, however it ends.
struct Server {
    thread: JoinHandle<()>,
    ended: Receiver<Infallible>,
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("endpoint", &self.endpoint)
            .field("serving", &self.server.is_some())
            .finish_non_exhaustive()
    }
}

impl Channel {
    /// Open the channel and start serving `served`.
    pub fn open(served: Served) -> std::io::Result<Self> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(other)?;
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let path = format!("{PREFIX}{}-{hex}", std::process::id());
        let endpoint = endpoint(&path).ok_or_else(|| other("a pipe name out of grammar"))?;
        let sddl = U16CString::from_str(SDDL).map_err(other)?;
        let size = u32::try_from(MAX_MESSAGE).map_err(other)?;
        // The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE:
        // if the name exists already, this fails rather than join it.
        let listener: Listener = PipeListenerOptions::new()
            .path(path.as_str())
            .mode(PipeMode::Bytes)
            .accept_remote(false)
            .inheritable(false)
            .security_descriptor(Some(SecurityDescriptor::deserialize(&sddl)?))
            .input_buffer_size_hint(size)
            .output_buffer_size_hint(size)
            .create_duplex::<pipe_mode::Bytes>()?;
        let job = Arc::new(Job::create().map_err(other)?);
        let stop = Arc::new(AtomicBool::new(false));
        let (j, flag, served) = (Arc::clone(&job), Arc::clone(&stop), Arc::new(served));
        let (alive, ended) = std::sync::mpsc::channel::<Infallible>();
        let thread = std::thread::Builder::new()
            .name("brutor-credential-channel".into())
            .spawn(move || {
                let _alive = alive;
                accept(&listener, &served, &j, &flag);
            })?;
        Ok(Self {
            endpoint,
            job,
            stop,
            server: Some(Server { thread, ended }),
        })
    }

    /// The value of [`super::VAR`] for the child.
    pub fn variable(&self) -> Option<String> {
        Some(self.endpoint.path.clone())
    }

    /// Start the child in the channel's job object. This process joins the
    /// job first, so the child is in it from its first instruction, and so
    /// is every process it starts: none can be started outside it.
    pub fn spawn(&mut self, cmd: &mut Command) -> std::io::Result<Child> {
        self.job.assign_current_process().map_err(|e| {
            other(format!(
                "cannot run the external subcommand in a job object of its own: {e}"
            ))
        })?;
        cmd.spawn()
    }

    /// Admit this process (a test plays the child).
    #[cfg(test)]
    pub(crate) fn admit_this_process(&self) {
        let _ = self.job.assign_current_process();
    }

    /// The pipe's name (a test plays a process that knows it).
    #[cfg(test)]
    pub(crate) fn endpoint(&self) -> Endpoint {
        self.endpoint.clone()
    }

    /// The child ended: stop serving and close the pipe.
    pub fn close(mut self) {
        let _ = self.shut();
    }

    /// Close, and say whether the server ended (a test checks a close).
    #[cfg(test)]
    fn close_and_end(mut self) -> bool {
        self.shut()
    }

    /// Stop serving; whether the server has ended.
    fn shut(&mut self) -> bool {
        self.stop.store(true, Ordering::SeqCst);
        let Some(server) = self.server.take() else {
            return true;
        };
        // The server waits in ConnectNamedPipe: a connection of ours wakes
        // it, it sees the flag and ends, closing the listener. The
        // connection is held open until then. One closed at once can be
        // gone before the server looks at its instance (the server is
        // still starting, or between two connections), and the listener
        // discards such a connection unseen and waits for the next one
        // (interprocess's `accept`, on ERROR_NO_DATA): the server would
        // never wake, and a join would never return.
        let wake = Stream::connect_by_path_with_wait_mode(
            self.endpoint.path.as_str(),
            ConnectWaitMode::Timeout(WAKE_WITHIN),
        );
        if wake.is_ok() {
            // Bounded: `Disconnected` when the thread has ended.
            let _ = server.ended.recv_timeout(WAKE_WITHIN);
        }
        // Joined only once it has ended, so this never blocks. Otherwise it
        // is left to end with this process; it answers no one now that the
        // flag is set.
        let ended = matches!(server.ended.try_recv(), Err(TryRecvError::Disconnected));
        if ended {
            let _ = server.thread.join();
        }
        drop(wake);
        ended
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let _ = self.shut();
    }
}

fn accept(listener: &Listener, served: &Arc<Served>, job: &Arc<Job>, stop: &Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        // An instance that cannot be made: stop serving (helpers fail as
        // on a closed channel, never with another credential).
        let Ok(conn) = conn else { break };
        if active.fetch_add(1, Ordering::SeqCst) >= AT_ONCE {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (s, j, f, a) = (
            Arc::clone(served),
            Arc::clone(job),
            Arc::clone(stop),
            Arc::clone(&active),
        );
        let spawned = std::thread::Builder::new()
            .name("brutor-credential-answer".into())
            .spawn(move || {
                serve_one(conn, &s, &j, &f);
                a.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Whether the process at the other end of `conn` is in `job`.
fn member(conn: &Stream, job: &Job) -> bool {
    let Ok(pid) = conn.client_process_id() else {
        return false;
    };
    let Ok(pid) = usize::try_from(pid) else {
        return false;
    };
    job.query_process_id_list()
        .is_ok_and(|ids| ids.contains(&pid))
}

fn serve_one(mut conn: Stream, served: &Served, job: &Job, stop: &AtomicBool) {
    if stop.load(Ordering::SeqCst) {
        return;
    }
    let mut answer = if !member(&conn, job) {
        b"refused\nnot a process of this external subcommand".to_vec()
    } else {
        match read_request(&mut conn) {
            Some(request) => served.answer(&request),
            None => b"refused\nnot a request of this channel".to_vec(),
        }
    };
    // The flush waits for the helper to read the answer: the instance is
    // closed only after it has.
    let _ = conn.write_all(&answer).and_then(|()| conn.flush());
    zeroize::Zeroize::zeroize(&mut answer);
}

/// The request: three lines, at most [`MAX_MESSAGE`] bytes.
fn read_request(conn: &mut Stream) -> Option<Vec<u8>> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while request.iter().filter(|b| **b == b'\n').count() < 3 {
        let n = conn.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        request.extend_from_slice(chunk.get(..n)?);
        if request.len() > MAX_MESSAGE {
            return None;
        }
    }
    Some(request)
}

/// A helper's side: ask the channel at `at` for the credential of `kind` of `profile`.
pub fn ask(at: Endpoint, kind: CredentialKind, profile: &str) -> Result<Answer, ChannelError> {
    let request = request_text(kind, profile);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("brutor-credential-ask".into())
        .spawn(move || {
            let _ = tx.send(exchange(&at, request.as_bytes()));
        })
        .map_err(|e| ChannelError::Closed(e.to_string()))?;
    rx.recv_timeout(ANSWER_WITHIN)
        .unwrap_or_else(|_| Err(ChannelError::Closed("no answer".into())))
}

fn exchange(at: &Endpoint, request: &[u8]) -> Result<Answer, ChannelError> {
    let mut conn = Stream::connect_by_path_with_wait_mode(
        at.path.as_str(),
        ConnectWaitMode::Timeout(ANSWER_WITHIN),
    )
    .map_err(|e| ChannelError::Closed(e.to_string()))?;
    // Only the parent brutor's pipe gets the request: one another process
    // serves under such a name is left at once.
    let server = conn
        .server_process_id()
        .map_err(|e| ChannelError::Closed(e.to_string()))?;
    if server != at.server {
        return Err(ChannelError::NotAChannel(format!(
            "the pipe is served by process {server}, not by the brutor that named it ({})",
            at.server
        )));
    }
    // Not flushed: the parent may answer (a refusal) without reading it.
    conn.write_all(request)
        .map_err(|e| ChannelError::Closed(e.to_string()))?;
    let mut answer = Vec::new();
    let read = Read::by_ref(&mut conn)
        .take(MAX_MESSAGE as u64 + 1)
        .read_to_end(&mut answer);
    conn.assume_flushed();
    match read {
        Ok(_) => {}
        // The parent closed its instance after the answer.
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe && !answer.is_empty() => {}
        Err(e) => return Err(ChannelError::Closed(format!("no answer: {e}"))),
    }
    if answer.is_empty() {
        return Err(ChannelError::Closed("no answer".into()));
    }
    let parsed = parse_answer(&answer);
    zeroize::Zeroize::zeroize(&mut answer);
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::Secret;

    fn served() -> Served {
        Served {
            profile: "ci".into(),
            admin: Some(Secret::new("bst_admin-Secret-1").unwrap()),
            runtime: None,
        }
    }

    #[test]
    fn the_variable_names_a_pipe_of_the_grammar() {
        let ok = format!(r"{PREFIX}4242-{}", "0a".repeat(16));
        assert_eq!(endpoint(&ok).unwrap().server, 4242);
        for bad in [
            String::new(),
            "3".into(),
            r"C:\Users\ci\decoy".into(),
            r"\\.\pipe\other".into(),
            format!(r"{PREFIX}0-{}", "0a".repeat(16)),
            format!(r"{PREFIX}042-{}", "0a".repeat(16)),
            format!(r"{PREFIX}42-{}", "0A".repeat(16)),
            format!(r"{PREFIX}42-{}", "0a".repeat(15)),
            format!(r"\\server\pipe\brutor-credential-42-{}", "0a".repeat(16)),
        ] {
            assert!(endpoint(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_member_gets_the_credential_repeatedly_and_at_once_until_the_channel_closes() {
        let channel = Channel::open(served()).unwrap();
        channel.admit_this_process();
        let at = channel.endpoint();
        for _ in 0..3 {
            match ask(at.clone(), CredentialKind::Admin, "ci").unwrap() {
                Answer::Credential(s) => assert_eq!(s.expose(), "bst_admin-Secret-1"),
                Answer::NotServed => panic!("not served"),
            }
        }
        for _round in 0..5 {
            let at_once: Vec<_> = (0..32)
                .map(|_| {
                    let at = at.clone();
                    std::thread::spawn(move || ask(at, CredentialKind::Admin, "ci"))
                })
                .collect();
            for t in at_once {
                match t.join().unwrap() {
                    Ok(Answer::Credential(s)) => assert_eq!(s.expose(), "bst_admin-Secret-1"),
                    other => panic!("a helper among many at once got {other:?}"),
                }
            }
        }
        assert!(matches!(
            ask(at.clone(), CredentialKind::Runtime, "ci"),
            Ok(Answer::NotServed)
        ));
        channel.close();
        assert!(matches!(
            ask(at, CredentialKind::Admin, "ci"),
            Err(ChannelError::Closed(_))
        ));
    }

    #[test]
    fn a_process_outside_the_job_is_refused() {
        // Never admitted: this process is not in the channel's job.
        let channel = Channel::open(served()).unwrap();
        assert!(matches!(
            ask(channel.endpoint(), CredentialKind::Admin, "ci"),
            Err(ChannelError::BadAnswer(_))
        ));
    }

    /// `channel` closed on a thread of its own: a close that does not end
    /// fails the test instead of hanging it. Whether the server ended.
    fn close_within(channel: Channel, round: usize) -> bool {
        let within = WAKE_WITHIN * 4;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(channel.close_and_end());
        });
        rx.recv_timeout(within).unwrap_or_else(|_| {
            panic!("round {round}: closing the channel did not end within {within:?}")
        })
    }

    #[test]
    fn a_close_ends_the_server_even_at_once_or_after_a_connection_that_came_and_went() {
        for round in 0..40 {
            let channel = Channel::open(served()).unwrap();
            if round % 2 == 1 {
                // A process that connects and leaves at once: a listener
                // that has not looked yet discards its connection unseen.
                let gone = Stream::connect_by_path_with_wait_mode(
                    channel.endpoint().path.as_str(),
                    ConnectWaitMode::Timeout(ANSWER_WITHIN),
                );
                drop(gone.unwrap());
            }
            // Closed at once: the server may not have looked at its
            // instance yet, as when the child exits straight away.
            assert!(
                close_within(channel, round),
                "round {round}: the server did not end"
            );
        }
    }

    #[test]
    fn the_name_cannot_be_taken_twice_and_a_pipe_another_process_serves_gets_no_request() {
        let channel = Channel::open(served()).unwrap();
        let taken = PipeListenerOptions::new()
            .path(channel.endpoint().path.as_str())
            .mode(PipeMode::Bytes)
            .create_duplex::<pipe_mode::Bytes>();
        assert!(taken.is_err(), "a second first instance of the name");
        // A pipe of the grammar that names another server process (this
        // process serves it, not process 4). Its nonce is random, as a
        // channel's is: never a name another test run holds.
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let path = format!(r"{PREFIX}4-{hex}");
        let decoy: Listener = PipeListenerOptions::new()
            .path(path.as_str())
            .mode(PipeMode::Bytes)
            .create_duplex::<pipe_mode::Bytes>()
            .unwrap();
        assert!(matches!(
            ask(endpoint(&path).unwrap(), CredentialKind::Admin, "ci"),
            Err(ChannelError::NotAChannel(_))
        ));
        // The helper has connected to the decoy's instance and left. What
        // it left there is read on that instance itself, not through
        // `accept`: a connection gone before `accept` looks at it is
        // discarded unseen, and `accept` waits for another that never
        // comes. The read is bounded all the same.
        let instance: std::os::windows::io::OwnedHandle = decoy.into();
        let mut conn = Stream::try_from(instance).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            let read = conn.read_to_end(&mut seen).map_err(|e| e.to_string());
            let _ = tx.send((read, seen));
        });
        let (read, seen) = rx
            .recv_timeout(ANSWER_WITHIN)
            .expect("reading what the helper left on the decoy did not end");
        // NotAChannel above is only said after a connection, so the
        // helper did reach the decoy; it left nothing there.
        assert!(seen.is_empty(), "the decoy got the request ({read:?})");
    }
}
