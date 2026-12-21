use async_channel::{Receiver, Sender, TrySendError};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use polling::{Event, Events, Poller};
use socket2::{Domain, Socket, Type};
use ssh2::{BlockDirections, Channel, HashType, Session};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
pub type Secret = Zeroizing<String>;
pub struct Login {
    pub addr: String,
    pub user: String,
    pub key: Option<Secret>,
    pub secret: Secret,
    pub known: Option<String>,
}
pub enum Update {
    Stage(&'static str),
    Verify(String),
    Ready,
    Writable,
    Data(Vec<u8>),
    Closed(String),
    AuthFailed,
    Changed(String, String),
}
pub enum Command {
    Accept,
    Input(Secret),
    Resize(u32, u32),
}
#[derive(Debug, PartialEq)]
pub enum SendError {
    Full,
    Closed,
}

#[derive(Default)]
struct Signal {
    dirty: AtomicBool,
    paused: AtomicBool,
    resize: Mutex<Option<(u32, u32)>>,
    buffers: Mutex<Vec<Vec<u8>>>,
}
pub struct Client {
    tx: Sender<Command>,
    signal: Arc<Signal>,
    poll: Arc<Poller>,
}
impl Client {
    fn wake(&self) {
        self.signal.dirty.store(true, Ordering::Release);
        let _ = self.poll.notify();
    }
    pub fn send(&self, c: Command) -> Result<(), SendError> {
        if self.tx.is_closed() {
            return Err(SendError::Closed);
        }
        if let Command::Resize(w, h) = c {
            *self.signal.resize.lock().unwrap() = Some((w, h));
        } else {
            if self.signal.paused.load(Ordering::Acquire) {
                return Err(SendError::Full);
            }
            self.tx.try_send(c).map_err(|e| match e {
                TrySendError::Full(_) => {
                    self.signal.paused.store(true, Ordering::Release);
                    self.wake();
                    SendError::Full
                }
                TrySendError::Closed(_) => SendError::Closed,
            })?;
        }
        self.wake();
        Ok(())
    }
    pub fn recycle(&self, mut data: Vec<u8>) {
        use zeroize::Zeroize;
        data.zeroize();
        self.signal.buffers.lock().unwrap().push(data);
        self.wake();
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.tx.close();
        self.wake()
    }
}

pub struct Reactor {
    tx: Sender<Job>,
    stopped: Receiver<()>,
    poll: Arc<Poller>,
}
struct Job {
    login: Option<Login>,
    rx: Receiver<Command>,
    out: Sender<Update>,
    signal: Arc<Signal>,
    addresses: Receiver<Vec<SocketAddr>>,
}
impl Reactor {
    pub fn new() -> io::Result<Self> {
        let poll = Arc::new(Poller::new()?);
        let (tx, rx) = async_channel::bounded(64);
        let worker = poll.clone();
        let (done, stopped) = async_channel::bounded(1);
        std::thread::Builder::new()
            .name("ssh".into())
            .spawn(move || {
                run(worker, rx);
                let _ = done.try_send(());
            })?;
        Ok(Self { tx, poll, stopped })
    }
    // Dropping the reactor wakes the worker. Wait asynchronously until all
    // sessions, queued logins and pending input have been dropped.
    pub fn shutdown(self) -> Receiver<()> {
        self.stopped.clone()
    }
    pub fn start(&self, login: Login) -> io::Result<(Client, Receiver<Update>)> {
        let (tx, rx) = async_channel::bounded(256);
        let (out, updates) = async_channel::bounded(17);
        let signal = Arc::new(Signal::default());
        let client = Client {
            tx,
            signal: signal.clone(),
            poll: self.poll.clone(),
        };
        let (resolved, addresses) = async_channel::bounded(1);
        if let Ok(addr) = login.addr.parse() {
            let _ = resolved.try_send(vec![addr]);
        } else {
            let name = login.addr.clone();
            let poll = self.poll.clone();
            let wake = signal.clone();
            std::thread::Builder::new()
                .name("dns".into())
                .spawn(move || {
                    let result = name
                        .to_socket_addrs()
                        .map(|a| a.take(16).collect())
                        .unwrap_or_default();
                    let _ = resolved.try_send(result);
                    wake.dirty.store(true, Ordering::Release);
                    let _ = poll.notify();
                })?;
        }
        self.tx
            .try_send(Job {
                login: Some(login),
                rx,
                out,
                signal,
                addresses,
            })
            .map_err(|_| io::Error::other("SSH unavailable"))?;
        client.wake();
        Ok((client, updates))
    }
}
impl Drop for Reactor {
    fn drop(&mut self) {
        self.tx.close();
        let _ = self.poll.notify();
    }
}

const NET: &str = "SSH network error";
const CONNECT: &str = "Could not connect. Check the host and port.";
const TIMEOUT: Duration = Duration::from_secs(15);
#[derive(PartialEq, Clone, Copy)]
enum Phase {
    Resolve,
    Connect,
    Handshake,
    Trust,
    Auth,
    Channel,
    Pty,
    Shell,
    Live,
}
struct Peer {
    job: Job,
    id: usize,
    phase: Phase,
    deadline: Option<Instant>,
    remaining: Vec<SocketAddr>,
    tcp: Option<TcpStream>,
    session: Option<Session>,
    channel: Option<Channel>,
    pending: Option<Command>,
    offset: usize,
    buffer: Vec<u8>,
}
type Step = Result<(), Update>;
fn closed(s: &str) -> Update {
    Update::Closed(s.into())
}
fn net<T>(_: T) -> Update {
    closed(NET)
}
fn check_host(known: Option<&str>, fp: &str) -> Result<bool, Update> {
    match known {
        Some(old) if old != fp => Err(Update::Changed(old.into(), fp.into())),
        Some(_) => Ok(true),
        None => Ok(false),
    }
}
fn run(poll: Arc<Poller>, jobs: Receiver<Job>) {
    let mut peers = Vec::new();
    let mut events = Events::new();
    let mut next = 0;
    let mut ready_ids = Vec::new();
    loop {
        while let Ok(job) = jobs.try_recv() {
            next += 1;
            peers.push(Peer {
                job,
                id: next,
                phase: Phase::Resolve,
                deadline: Some(Instant::now() + TIMEOUT),
                remaining: Vec::new(),
                tcp: None,
                session: None,
                channel: None,
                pending: None,
                offset: 0,
                buffer: Vec::new(),
            });
        }
        let mut deadline = None;
        let mut immediate = false;
        ready_ids.clear();
        ready_ids.extend(events.iter().map(|event| event.key));
        ready_ids.sort_unstable();
        peers.retain_mut(|p| {
            let ready = ready_ids.binary_search(&p.id).is_ok();
            let dirty = p.job.signal.dirty.swap(false, Ordering::AcqRel);
            let result = if p.job.rx.is_closed() || jobs.is_closed() {
                Err(closed("Canceled"))
            } else if p.deadline.is_some_and(|t| t <= Instant::now()) {
                Err(closed("Connection timed out."))
            } else if ready || dirty {
                p.advance(&poll, &mut immediate)
            } else {
                Ok(())
            };
            if let Err(end) = result {
                p.detach(&poll);
                let _ = p.job.out.try_send(end);
                return false;
            }
            if let Some(t) = p.deadline {
                deadline = Some(deadline.map_or(t, |d: Instant| d.min(t)))
            }
            true
        });
        if jobs.is_closed() {
            for p in &mut peers {
                p.detach(&poll)
            }
            break;
        }
        events.clear();
        let timeout = if immediate {
            Some(Duration::ZERO)
        } else {
            deadline.map(|t| t.saturating_duration_since(Instant::now()))
        };
        if poll.wait(&mut events, timeout).is_err() {
            for p in &mut peers {
                p.detach(&poll);
                let _ = p.job.out.try_send(closed(NET));
            }
            break;
        }
    }
}
impl Peer {
    fn detach(&mut self, poll: &Poller) {
        if let Some(tcp) = self.tcp.take() {
            let _ = poll.delete(&tcp);
            let _ = tcp.shutdown(std::net::Shutdown::Both);
        }
    }
    fn connect(&mut self, poll: &Poller) -> Step {
        while let Some(addr) = self.remaining.pop() {
            let sock = Socket::new(Domain::for_address(addr), Type::STREAM, None).map_err(net)?;
            sock.set_nonblocking(true).map_err(net)?;
            if let Err(e) = sock.connect(&addr.into())
                && e.kind() != ErrorKind::WouldBlock
                && e.raw_os_error() != Some(115)
            {
                continue;
            }
            let tcp = TcpStream::from(sock);
            // SAFETY: detach removes the registration before dropping the socket.
            unsafe { poll.add(&tcp, Event::all(self.id)) }.map_err(net)?;
            self.tcp = Some(tcp);
            self.phase = Phase::Connect;
            return Ok(());
        }
        Err(closed(CONNECT))
    }
    fn advance(&mut self, poll: &Poller, immediate: &mut bool) -> Step {
        use Phase::*;
        let j = &mut self.job;
        let send = |u| j.out.try_send(u).map_err(net);
        if self.phase == Resolve {
            let Ok(mut addresses) = j.addresses.try_recv() else {
                return Ok(());
            };
            if addresses.is_empty() {
                return Err(closed("Could not resolve host name."));
            }
            addresses.reverse();
            self.remaining = addresses;
            return self.connect(poll);
        }
        let tcp = self.tcp.as_ref().unwrap();
        if self.phase == Connect {
            if tcp.take_error().map_err(net)?.is_some() {
                self.detach(poll);
                return self.connect(poll);
            }
            if tcp.peer_addr().is_err() {
                return poll.modify(tcp, Event::all(self.id)).map_err(net);
            }
            tcp.set_nodelay(true).map_err(net)?;
            let mut s = Session::new().map_err(net)?;
            s.set_tcp_stream(tcp.try_clone().map_err(net)?);
            s.set_blocking(false);
            self.session = Some(s);
            self.phase = Handshake;
            send(Update::Stage("Checking host key…"))?;
        }
        let s = self.session.as_mut().unwrap();
        let arm = |write| {
            poll.modify(
                tcp,
                if write {
                    Event::all(self.id)
                } else {
                    Event::readable(self.id)
                },
            )
            .map_err(net)
        };
        macro_rules! attempt {
            ($op:expr,$err:expr) => {
                match $op {
                    Ok(v) => v,
                    Err(e) if blocked(&e) => return arm(needs_write(s)),
                    Err(_) => return Err($err),
                }
            };
        }
        while self.phase != Live {
            if j.rx.is_closed() {
                return Err(closed("Canceled"));
            }
            self.phase = match self.phase {
                Handshake => {
                    attempt!(s.handshake(), closed("SSH handshake failed."));
                    let fp = STANDARD_NO_PAD.encode(
                        s.host_key_hash(HashType::Sha256)
                            .ok_or_else(|| closed("Host key unavailable."))?,
                    );
                    if check_host(j.login.as_ref().unwrap().known.as_deref(), &fp)? {
                        send(Update::Stage("Signing in…"))?;
                        Auth
                    } else {
                        send(Update::Verify(fp))?;
                        self.deadline = None;
                        Trust
                    }
                }
                Trust => {
                    if !matches!(j.rx.try_recv(), Ok(Command::Accept)) {
                        return Ok(());
                    }
                    self.deadline = Some(Instant::now() + TIMEOUT);
                    send(Update::Stage("Signing in…"))?;
                    Auth
                }
                Auth => {
                    let l = j.login.as_ref().unwrap();
                    let auth = if let Some(key) = &l.key {
                        s.userauth_pubkey_memory(
                            &l.user,
                            None,
                            key,
                            (!l.secret.is_empty()).then_some(l.secret.as_str()),
                        )
                    } else {
                        s.userauth_password(&l.user, &l.secret)
                    };
                    attempt!(auth, Update::AuthFailed);
                    j.login.take();
                    Channel
                }
                Channel => {
                    self.channel = Some(attempt!(s.channel_session(), closed(NET)));
                    Pty
                }
                Pty => {
                    attempt!(
                        self.channel.as_mut().unwrap().request_pty(
                            "xterm-256color",
                            None,
                            Some((80, 24, 0, 0))
                        ),
                        closed("Terminal request denied.")
                    );
                    Shell
                }
                Shell => {
                    attempt!(
                        self.channel.as_mut().unwrap().shell(),
                        closed("Could not start shell.")
                    );
                    self.deadline = None;
                    send(Update::Ready)?;
                    Live
                }
                _ => unreachable!(),
            }
        }
        let ch = self.channel.as_mut().unwrap();
        let mut write = false;
        let mut stalled = false;
        for _ in 0..32 {
            if self.pending.is_none() {
                self.pending = j
                    .signal
                    .resize
                    .lock()
                    .unwrap()
                    .take()
                    .map(|(w, h)| Command::Resize(w, h))
                    .or_else(|| j.rx.try_recv().ok());
            }
            let Some(cmd) = self.pending.as_ref() else {
                break;
            };
            match cmd {
                Command::Input(data) if !data.is_empty() => {
                    match ch.write(&data.as_bytes()[self.offset..]) {
                        Ok(0) => return Err(closed(NET)),
                        Ok(n) => {
                            self.offset += n;
                            if self.offset < data.len() {
                                continue;
                            }
                            self.offset = 0;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            write = needs_write(s);
                            stalled = true;
                            break;
                        }
                        Err(_) => return Err(closed(NET)),
                    }
                }
                Command::Resize(w, h) => match ch.request_pty_size(*w, *h, None, None) {
                    Ok(()) => {}
                    Err(e) if blocked(&e) => {
                        write = needs_write(s);
                        stalled = true;
                        break;
                    }
                    Err(_) => return Err(closed("Resize failed.")),
                },
                _ => {}
            }
            self.pending = None;
        }
        if j.rx.len() < 128 && j.out.len() < 16 && j.signal.paused.swap(false, Ordering::AcqRel) {
            send(Update::Writable)?;
        }
        // Reserve one update slot for a final status, even on a slow UI.
        let mut again = !stalled && (self.pending.is_some() || !j.rx.is_empty());
        if j.out.len() < 16 {
            if self.buffer.is_empty() {
                self.buffer = j.signal.buffers.lock().unwrap().pop().unwrap_or_default();
                self.buffer.resize(16384, 0);
            }
            match ch.read(&mut self.buffer) {
                Ok(0) => return Err(closed("Session ended")),
                Ok(n) => {
                    self.buffer.truncate(n);
                    send(Update::Data(std::mem::take(&mut self.buffer)))?;
                    again = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => write |= needs_write(s),
                Err(_) => return Err(closed(NET)),
            }
        }
        if again {
            j.signal.dirty.store(true, Ordering::Release);
            *immediate = true;
            Ok(())
        } else if j.out.len() >= 16 && !write {
            Ok(())
        } else {
            arm(write)
        }
    }
}
fn blocked(e: &ssh2::Error) -> bool {
    e.code() == ssh2::ErrorCode::Session(-37)
}
fn needs_write(s: &Session) -> bool {
    matches!(
        s.block_directions(),
        BlockDirections::Outbound | BlockDirections::Both
    )
}

#[test]
fn host_trust_is_explicit() {
    assert!(matches!(check_host(None, "a"), Ok(false)));
    assert!(matches!(check_host(Some("a"), "a"), Ok(true)));
    assert!(matches!(
        check_host(Some("a"), "b"),
        Err(Update::Changed(..))
    ));
}
#[cfg(test)]
pub(crate) mod tests;
