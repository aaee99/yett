use super::*;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command as Process, Stdio};
struct Server {
    child: Child,
    addr: String,
    secret: Secret,
    key: Secret,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Server {
    fn new() -> Self {
        let mut child = Process::new("node")
            .arg("src/ssh/server.cjs")
            .stdout(Stdio::piped())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = Secret::default();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let mut parts = line.split_whitespace();
        let addr = format!(
            "127.0.0.1:{}",
            parts.next().expect("Check fixture installation")
        );
        let secret = Secret::new(parts.next().unwrap().into());
        let key = Secret::new(
            String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(parts.next().unwrap())
                    .unwrap(),
            )
            .unwrap(),
        );
        Self {
            child,
            addr,
            secret,
            key,
        }
    }
    fn login(&self, known: Option<String>, key: bool) -> Login {
        Login {
            addr: self.addr.clone(),
            user: "tester".into(),
            key: key.then(|| self.key.clone()),
            secret: if key {
                Secret::default()
            } else {
                self.secret.clone()
            },
            known,
        }
    }
}
fn recv(rx: &Receiver<Update>) -> Update {
    let start = Instant::now();
    loop {
        match rx.try_recv() {
            Ok(Update::Stage(_)) => continue,
            Ok(Update::Closed(s)) => panic!("SSH closed: {s}"),
            Ok(u) => return u,
            Err(async_channel::TryRecvError::Empty) if start.elapsed() < TIMEOUT => {
                std::thread::sleep(Duration::from_millis(1))
            }
            _ => panic!("SSH timeout or missing update"),
        }
    }
}
fn input(c: &Client, text: &str) {
    c.send(Command::Input(Secret::new(text.to_string())))
        .unwrap()
}
fn read(c: &Client, rx: &Receiver<Update>) -> String {
    let Update::Data(data) = recv(rx) else {
        panic!("expected data")
    };
    let s = String::from_utf8_lossy(&data).into_owned();
    c.recycle(data);
    s
}
fn ready(rx: &Receiver<Update>) {
    match recv(rx) {
        Update::Ready => {}
        Update::AuthFailed => panic!("auth failed"),
        _ => panic!("expected ready"),
    }
}
fn wait_closed(rx: &Receiver<Update>) {
    let start = Instant::now();
    while !rx.is_closed() {
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(1))
    }
}
#[test]
fn bounded_input_and_latest_resize() {
    let (tx, rx) = async_channel::bounded(2);
    let c = Client {
        tx,
        poll: Arc::new(Poller::new().unwrap()),
        signal: Default::default(),
    };
    input(&c, "a");
    input(&c, "b");
    assert_eq!(
        c.send(Command::Input(Secret::default())),
        Err(SendError::Full)
    );
    for w in 1..=1000 {
        c.send(Command::Resize(w, 24)).unwrap()
    }
    assert_eq!(*c.signal.resize.lock().unwrap(), Some((1000, 24)));
    for expected in ["a", "b"] {
        let Command::Input(s) = rx.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(&**s, expected);
    }
    drop(rx);
    assert_eq!(c.send(Command::Resize(1, 1)), Err(SendError::Closed));
}
#[test]
#[ignore = "requires local Node fixture dependencies"]
fn loopback() {
    let server = Server::new();
    let reactor = Reactor::new().unwrap();
    let start = |fp, key| reactor.start(server.login(fp, key)).unwrap();
    let (aborted, updates) = start(None, false);
    drop(aborted);
    wait_closed(&updates);
    let mut dns = server.login(None, false);
    dns.addr = dns.addr.replace("127.0.0.1", "localhost");
    let (c, rx) = reactor.start(dns).unwrap();
    let Update::Verify(fp) = recv(&rx) else {
        panic!("no trust prompt")
    };
    c.send(Command::Accept).unwrap();
    ready(&rx);
    let (pending, waiting) = start(None, false);
    assert!(matches!(recv(&waiting), Update::Verify(_)));
    input(&c, "echo");
    assert_eq!(read(&c, &rx), "echo");
    drop(pending);
    wait_closed(&waiting);
    input(&c, "auths");
    let count = read(&c, &rx);
    let (_bad, changed) = start(Some("changed".into()), false);
    assert!(matches!(recv(&changed), Update::Changed(..)));
    input(&c, "auths");
    assert_eq!(read(&c, &rx), count);
    let (key, krx) = start(Some(fp.clone()), true);
    ready(&krx);
    drop(key);
    wait_closed(&krx);
    let mut login = server.login(Some(fp.clone()), false);
    login.secret = Secret::new("wrong".into());
    let (_bad, auth) = reactor.start(login).unwrap();
    assert!(matches!(recv(&auth), Update::AuthFailed));
    let mut login = server.login(Some(fp.clone()), false);
    login.user = "delay".into();
    let (delay, d) = reactor.start(login).unwrap();
    loop {
        match d.recv_blocking().unwrap() {
            Update::Stage("Signing in…") => break,
            Update::Stage(_) => continue,
            _ => panic!("expected a delayed authentication"),
        }
    }
    input(&c, "live");
    assert_eq!(read(&c, &rx), "live");
    drop(delay);
    wait_closed(&d);
    c.send(Command::Resize(97, 31)).unwrap();
    input(&c, "size");
    assert_eq!(read(&c, &rx), "31 97");
    // A receiver that stops draining output must not stall other sessions.
    let (slow, slow_rx) = start(Some(fp), false);
    ready(&slow_rx);
    input(&slow, "load");
    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(slow_rx.len(), 16);
    input(&c, "still live");
    assert_eq!(read(&c, &rx), "still live");
    drop(slow);
    wait_closed(&slow_rx);
    input(&c, "load");
    let _ = read(&c, &rx);
    drop(c);
    wait_closed(&rx);
}
#[test]
#[ignore = "requires Git for Windows and ConPTY"]
fn vim() {
    let server = Server::new();
    let reactor = Reactor::new().unwrap();
    let (c, rx) = reactor.start(server.login(None, false)).unwrap();
    assert!(matches!(recv(&rx), Update::Verify(_)));
    c.send(Command::Accept).unwrap();
    ready(&rx);
    c.send(Command::Resize(97, 31)).unwrap();
    let mut term = crate::terminal::Terminal::new();
    term.resize(crate::terminal::Grid(97, 31));
    let mut until = |needle: &str| {
        let mut text = String::new();
        let start = Instant::now();
        while !text.contains(needle) {
            let chunk = read(&c, &rx);
            for s in term.feed(chunk.as_bytes()) {
                input(&c, &s)
            }
            text.push_str(&chunk);
            assert!(start.elapsed() < TIMEOUT);
        }
        text
    };
    input(&c, "stty");
    let stty = until("DONE-");
    assert!(stty.contains("31 97"), "{stty:?}");
    input(&c, "vim");
    until("VIM");
    input(&c, "iYett");
    until("Yett");
    input(&c, "\x1b:q!\r");
    until("DONE-0");
    assert!(!term.alternate());
    input(&c, "after Vim");
    assert_eq!(read(&c, &rx), "after Vim");
}

#[cfg(windows)]
pub(crate) mod bench;

#[test]
#[ignore = "uses a visible GPUI window and an isolated vault, run alone"]
fn desktop_flow() {
    use crate::{Control::*, Page, Request, Vault};
    use gpui::{KeyDownEvent, Keystroke};
    let server = Server::new();
    let dir = std::env::temp_dir().join(format!("yett-ui-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let db = dir.join("vault.db");
    let path = db.clone();
    crate::launch(move |a, cx| {
        a.vault = Vault::at(Some(path));
        a.request(Request::Inspect, cx);
        cx.spawn(async move |this, cx| {
            macro_rules! wait_for {
                ($pred:expr) => {{
                    let start = Instant::now();
                    loop {
                        cx.background_executor()
                            .timer(Duration::from_millis(45))
                            .await;
                        if this.update(cx, |a, _| !a.busy && ($pred)(a)).unwrap() {
                            break;
                        }
                        assert!(
                            start.elapsed() < TIMEOUT,
                            "timeout waiting for {}",
                            stringify!($pred)
                        );
                    }
                }};
            }
            let key = |key: &str| KeyDownEvent {
                keystroke: Keystroke {
                    key: key.into(),
                    key_char: (key.len() == 1).then(|| key.into()),
                    ..Default::default()
                },
                is_held: false,
                prefer_character_input: false,
            };
            wait_for!(|a: &crate::Yett| a.create);
            this.update(cx, |a, cx| {
                for k in ["x", "tab", "y", "enter"] {
                    a.key(&key(k), cx)
                }
                assert_eq!(a.invalid, Some(Input(2)));
                let mut back = key("tab");
                back.keystroke.modifiers.shift = true;
                a.key(&back, cx);
                a.key(&key("y"), cx);
                assert!(a.invalid.is_none());
                a.key(&key("enter"), cx);
            })
            .unwrap();
            wait_for!(|a: &crate::Yett| a.page == Page::Home);
            this.update(cx, |a, cx| {
                a.key(&key("enter"), cx);
            })
            .unwrap();
            wait_for!(|a: &crate::Yett| a.page == Page::Form);
            this.update(cx, |a, cx| {
                a.form(&server.addr, "tester", "fixture", false, None);
                a.fields[3] = Secret::new("invalid".into());
                a.key(&key("enter"), cx);
            })
            .unwrap();
            wait_for!(|a: &crate::Yett| a.page == Page::Trust);
            this.update(cx, |a, cx| {
                assert_eq!(a.control, Cancel);
                assert!(a.profiles.is_empty());
                a.activate(Trust, cx);
                cx.notify();
            })
            .unwrap();
            wait_for!(|a: &crate::Yett| a.page == Page::Form);
            this.update(cx, |a, cx| {
                assert_eq!(a.control, Input(3));
                assert!(a.fields[3].is_empty());
                assert_eq!(a.fields[0].as_str(), "127.0.0.1");
                a.fields[3] = server.secret.clone();
                a.activate(Save, cx);
                cx.notify();
            })
            .unwrap();
            wait_for!(|a: &crate::Yett| a.page == Page::Home);
            for n in 1..=2 {
                this.update(cx, |a, cx| {
                    assert_eq!(a.profiles.len(), 1);
                    a.activate(Load(a.profiles[0].id), cx);
                    cx.notify()
                })
                .unwrap();
                wait_for!(
                    |a: &crate::Yett| a.page == Page::Live && a.tab().unwrap().client.is_some()
                );
                this.update(cx, |a, cx| {
                    assert_eq!(a.tabs.len(), n);
                    if n == 1 {
                        a.activate(Servers, cx);
                        cx.notify()
                    }
                })
                .unwrap();
            }
            this.update(cx, |a, cx| {
                a.activate(Disconnect, cx);
                assert_eq!(a.tabs.len(), 1);
                a.switch(a.tabs[0].id);
                let mut copy = key("c");
                copy.keystroke.modifiers.control = true;
                copy.keystroke.modifiers.shift = true;
                assert!(
                    a.current()
                        .unwrap()
                        .term
                        .input(&copy.keystroke, cx)
                        .is_none()
                );
                copy.keystroke.modifiers.shift = false;
                assert_eq!(
                    a.current()
                        .unwrap()
                        .term
                        .input(&copy.keystroke, cx)
                        .as_deref(),
                    Some("\x03")
                );
                input(a.tab().unwrap().client.as_ref().unwrap(), "load");
                a.activate(Servers, cx);
                a.activate(Load(a.profiles[0].id), cx);
                a.activate(Lock, cx);
                cx.notify();
            })
            .unwrap();
            wait_for!(|a: &crate::Yett| a.page == Page::Locked);
            cx.background_executor()
                .timer(Duration::from_millis(200))
                .await;
            this.update(cx, |a, cx| {
                assert!(a.tabs.is_empty() && a.profiles.is_empty() && a.page == Page::Locked);
                assert!(a.fields[3].is_empty());
                cx.quit()
            })
            .unwrap();
        })
        .detach();
    });
    std::fs::remove_file(db).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
