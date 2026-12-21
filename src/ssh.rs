use async_channel::{Receiver, Sender};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use polling::{Event, Events, Poller};
use ssh2::{BlockDirections, HashType, Session};
use std::{
    io::{ErrorKind, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

pub type Secret = Zeroizing<String>;
pub struct Login {
    pub addr: SocketAddr,
    pub user: String,
    pub key: Option<PathBuf>,
    pub secret: Secret,
    pub known: Option<String>,
}
pub enum Update {
    Verify(String),
    Ready,
    Data(Vec<u8>),
    Closed(&'static str),
}
pub enum Command {
    Accept,
    Input(Secret),
    Resize(u32, u32),
}
pub struct Client {
    tx: Sender<Command>,
    poll: Arc<Poller>,
    socket: Arc<Mutex<Option<TcpStream>>>,
}
impl Client {
    pub fn start(login: Login) -> std::io::Result<(Self, Receiver<Update>)> {
        let poll = Arc::new(Poller::new()?);
        let socket = Arc::new(Mutex::new(None));
        let (tx, rx) = async_channel::bounded(256);
        let (out, updates) = async_channel::bounded(32);
        let client = Self {
            tx,
            poll: poll.clone(),
            socket: socket.clone(),
        };
        std::thread::Builder::new()
            .name("ssh".into())
            .spawn(move || {
                let msg = run(login, rx, &out, poll, socket)
                    .err()
                    .unwrap_or("Session ended");
                let _ = out.send_blocking(Update::Closed(msg));
            })?;
        Ok((client, updates))
    }
    pub fn send(&self, c: Command) -> bool {
        self.tx.try_send(c).is_ok() && self.poll.notify().is_ok()
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.tx.close();
        if let Some(t) = self.socket.lock().unwrap().take() {
            let _ = t.shutdown(Shutdown::Both);
        }
        let _ = self.poll.notify();
    }
}

fn check_host(known: Option<&str>, fp: &str) -> Result<bool, &'static str> {
    match known {
        Some(old) if old != fp => Err("The server's host key has changed. Sign-in blocked."),
        Some(_) => Ok(true),
        None => Ok(false),
    }
}

fn run(
    login: Login,
    rx: Receiver<Command>,
    out: &Sender<Update>,
    poll: Arc<Poller>,
    socket: Arc<Mutex<Option<TcpStream>>>,
) -> Result<(), &'static str> {
    let send = |u| out.send_blocking(u).map_err(|_| "Canceled");
    let net = "SSH network error";
    let tcp = TcpStream::connect_timeout(&login.addr, Duration::from_secs(10))
        .map_err(|_| "Could not connect. Check the IP address and port.")?;
    tcp.set_nodelay(true).map_err(|_| net)?;
    *socket.lock().unwrap() = Some(tcp.try_clone().map_err(|_| net)?);
    if rx.is_closed() {
        return Ok(());
    }
    let mut s = Session::new().map_err(|_| net)?;
    s.set_tcp_stream(tcp.try_clone().map_err(|_| net)?);
    s.set_timeout(15000);
    s.handshake()
        .map_err(|_| "Could not establish an SSH connection.")?;
    let fp = STANDARD_NO_PAD.encode(
        s.host_key_hash(HashType::Sha256)
            .ok_or("Host key fingerprint unavailable.")?,
    );
    if !check_host(login.known.as_deref(), &fp)? {
        send(Update::Verify(fp))?;
        if !matches!(rx.recv_blocking(), Ok(Command::Accept)) {
            return Ok(());
        }
    }
    if let Some(path) = &login.key {
        let mut key = Secret::default();
        std::fs::File::open(path)
            .and_then(|file| file.take(1024 * 1024 + 1).read_to_string(&mut key))
            .map_err(|_| "Could not read the private key.")?;
        if key.len() > 1024 * 1024 {
            return Err("The key file is too large.");
        }
        s.userauth_pubkey_memory(
            &login.user,
            None,
            &key,
            (!login.secret.is_empty()).then_some(login.secret.as_str()),
        )
        .map_err(|_| "Check your username, private key, and passphrase.")?;
    } else {
        s.userauth_password(&login.user, &login.secret)
            .map_err(|_| "The server rejected password authentication.")?;
    }
    drop(login);
    let mut ch = s.channel_session().map_err(|_| net)?;
    ch.request_pty("xterm-256color", None, Some((80, 24, 0, 0)))
        .map_err(|_| "The server denied the terminal request.")?;
    ch.shell()
        .map_err(|_| "Could not start the remote shell.")?;
    s.set_blocking(false);
    tcp.set_nonblocking(true).map_err(|_| net)?;
    send(Update::Ready)?;
    // The registered socket stays alive until the poller has been detached.
    unsafe { poll.add(&tcp, Event::readable(1)) }.map_err(|_| net)?;
    let result = (|| {
        let mut events = Events::new();
        let mut buf = [0; 16384];
        let mut pending = None;
        let mut offset = 0;
        while !rx.is_closed() {
            let mut writable = false;
            for _ in 0..32 {
                if pending.is_none() {
                    pending = rx.try_recv().ok();
                }
                let Some(cmd) = pending.as_mut() else { break };
                match cmd {
                    Command::Input(data) => match ch.write(&data.as_bytes()[offset..]) {
                        Ok(n) if offset + n == data.len() => offset = 0,
                        Ok(n) if n > 0 => {
                            offset += n;
                            continue;
                        }
                        Err(e) if e.kind() != ErrorKind::WouldBlock => return Err(net),
                        _ => {
                            writable = needs_write(&s);
                            break;
                        }
                    },
                    Command::Resize(w, h) => match ch.request_pty_size(*w, *h, None, None) {
                        Ok(()) => {}
                        Err(e) if e.code() == ssh2::ErrorCode::Session(-37) => {
                            writable = needs_write(&s);
                            break;
                        }
                        Err(_) => return Err("Could not resize the remote terminal."),
                    },
                    Command::Accept => {}
                }
                pending = None;
            }
            match ch.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    send(Update::Data(buf[..n].to_vec()))?;
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => writable |= needs_write(&s),
                Err(_) => return Err(net),
            }
            if pending.is_none() && !rx.is_empty() {
                continue;
            }
            poll.modify(
                &tcp,
                if writable {
                    Event::all(1)
                } else {
                    Event::readable(1)
                },
            )
            .map_err(|_| net)?;
            events.clear();
            poll.wait(&mut events, None).map_err(|_| net)?;
        }
        Ok(())
    })();
    let _ = poll.delete(&tcp);
    result
}
fn needs_write(s: &Session) -> bool {
    matches!(
        s.block_directions(),
        BlockDirections::Outbound | BlockDirections::Both
    )
}

#[test]
fn host_trust_is_explicit() {
    assert_eq!(check_host(None, "a"), Ok(false));
    assert_eq!(check_host(Some("a"), "a"), Ok(true));
    assert!(check_host(Some("a"), "b").is_err());
}
