//! Helpers shared by the Broker and vault integration tests.

#![allow(dead_code, reason = "each test file uses a different subset")]

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use kiskadee::broker::client::Client;
use kiskadee::broker::protocol::Pong;
use kiskadee_core::ledger::{Body, Entry, Ledger, Status};
use kiskadee_platform::ipc::Endpoint;
use kiskadee_platform::lock::FileLock;

/// A data directory for one test, and every Broker it started, killed on
/// drop so a failed test leaves nothing running.
pub struct Home {
    dir: tempfile::TempDir,
    pub started: Mutex<Vec<u32>>,
}

impl Home {
    pub fn new() -> Home {
        Home {
            dir: tempfile::tempdir().unwrap(),
            started: Mutex::new(Vec::new()),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn endpoint(&self) -> Endpoint {
        Endpoint::for_home(self.path())
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kiskadee"));
        command
            .args(args)
            .env("KISKADEE_HOME", self.path())
            .env_remove("KISKADEE_TOKEN")
            .env_remove("KISKADEE_TEST_PASSPHRASE");
        command
    }

    /// Runs `kiskadee ping`, which starts a Broker if none answers. Reads
    /// only its one line of output and waits for the process, never for
    /// end of file, which an inherited handle could hold open.
    pub fn ping(&self) -> Pong {
        let mut child = self
            .command(&["ping"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let status = wait(&mut child, Duration::from_secs(10)).expect("ping must finish");
        assert!(status.success(), "ping failed: {line}");
        let pong: Pong = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
        self.started.lock().unwrap().push(pong.pid);
        pong
    }

    /// `kiskadee broker --idle-timeout <secs>` in the foreground.
    pub fn broker(&self, idle_secs: u64) -> Child {
        let child = self
            .command(&["broker", "--idle-timeout", &idle_secs.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.started.lock().unwrap().push(child.id());
        child
    }

    /// Runs `kiskadee <args>` to the end with `stdin` piped in (so never a
    /// terminal) and `passphrase`, if any, as the test passphrase. Output
    /// goes to files, not pipes: a Broker the command starts inherits
    /// nothing that would hold a pipe open.
    pub fn run(&self, args: &[&str], passphrase: Option<&str>, stdin: &str) -> Output {
        let mut command = self.command(args);
        if let Some(passphrase) = passphrase {
            command.env("KISKADEE_TEST_PASSPHRASE", passphrase);
        }
        // One pair of files per run, so runs can overlap.
        static RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let out = self.path().join(format!("cmd{n}.out"));
        let err = self.path().join(format!("cmd{n}.err"));
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(std::fs::File::create(&out).unwrap())
            .stderr(std::fs::File::create(&err).unwrap())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let status = wait(&mut child, Duration::from_secs(30)).expect("command must finish");
        Output {
            status,
            stdout: std::fs::read(out).unwrap(),
            stderr: std::fs::read(err).unwrap(),
        }
    }

    /// Whether no Broker holds this home's lock. On Unix the lock lives in
    /// a runtime directory that only exists once a Broker has started, so
    /// a missing directory means no Broker.
    pub fn broker_lock_is_free(&self) -> bool {
        match FileLock::try_exclusive(&self.endpoint().broker_lock()) {
            Ok(lock) => lock.is_some(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => panic!("broker lock: {e}"),
        }
    }

    /// The Ledger's entries, or none if nothing has created `ledger.db`.
    pub fn entries_or_empty(&self) -> Vec<Entry> {
        if self.path().join("ledger.db").exists() {
            self.entries()
        } else {
            Vec::new()
        }
    }

    pub fn entries(&self) -> Vec<Entry> {
        Ledger::open_read_only(&self.path().join("ledger.db"))
            .unwrap()
            .since(0)
            .unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        // Whatever Broker serves this home now, including one a command
        // auto-started: an Unlocked Broker never idles out on its own.
        if let Ok(mut client) = Client::connect(&self.endpoint())
            && let Ok(pong) = client.ping()
        {
            kill(pong.pid);
        }
        for pid in self.started.lock().unwrap().drain(..) {
            kill(pid);
        }
    }
}

pub fn kill(pid: u32) {
    let pid = pid.to_string();
    let mut command = if cfg!(windows) {
        let mut command = Command::new("taskkill");
        command.args(["/F", "/PID", &pid]);
        command
    } else {
        let mut command = Command::new("kill");
        command.args(["-9", &pid]);
        command
    };
    let _ = command.stdout(Stdio::null()).stderr(Stdio::null()).status();
}

pub fn wait(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        thread::sleep(Duration::from_millis(20));
    }
    None
}

/// Connects to a Broker that's starting up.
pub fn connect(endpoint: &Endpoint) -> Client {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match Client::connect(endpoint) {
            Ok(client) => return client,
            Err(e) if Instant::now() > deadline => panic!("no Broker answered: {e}"),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// The caller's pid, the status and the detail of the first `verb` call in
/// `entries`.
pub fn begin_and_outcome(entries: &[Entry], verb: &str) -> (Option<u32>, Status, Option<String>) {
    let all = calls(entries, verb);
    all.into_iter()
        .next()
        .unwrap_or_else(|| panic!("no {verb} begin in {entries:?}"))
}

/// One logged call: the caller's pid, the status and the detail.
pub type Logged = (Option<u32>, Status, Option<String>);

/// Every `verb` call in `entries`, in order.
pub fn calls(entries: &[Entry], verb: &str) -> Vec<Logged> {
    completed_calls(entries, verb).unwrap_or_else(|seq| panic!("no outcome for #{seq}"))
}

/// Every `verb` call in `entries`, or `Err(seq)` of the first one whose
/// outcome isn't written yet: a Broker writes the begin and the outcome
/// separately, so a reader polling it can land in between.
pub fn completed_calls(entries: &[Entry], verb: &str) -> Result<Vec<Logged>, i64> {
    entries
        .iter()
        .filter_map(|begin| match &begin.body {
            Body::Begin(call) if call.verb == verb => Some((begin.seq, call.peer_pid)),
            _ => None,
        })
        .map(|(seq, pid)| {
            entries
                .iter()
                .find_map(|entry| match &entry.body {
                    Body::Outcome {
                        begin_seq,
                        status,
                        detail,
                    } if *begin_seq == seq => Some((pid, *status, detail.clone())),
                    _ => None,
                })
                .ok_or(seq)
        })
        .collect()
}

/// The verbs in `entries`' begin rows, in Ledger order.
pub fn verbs(entries: &[Entry]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| match &entry.body {
            Body::Begin(call) => Some(call.verb.clone()),
            _ => None,
        })
        .collect()
}
