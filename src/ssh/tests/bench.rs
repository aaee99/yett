//! Run explicitly as a single ignored test, with a visible GPUI window.
use super::*;
use crate::{Page, Yett};
use gpui::{Context, KeyDownEvent, Keystroke};
use std::cell::Cell;
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
        Threading::{GetCurrentProcess, GetProcessTimes},
    },
};

thread_local! {
 static BYTES:Cell<usize>=const{Cell::new(0)};
 static ECHO:Cell<bool>=const{Cell::new(false)};
 static PAINT:Cell<Option<Instant>>=const{Cell::new(None)};
}
pub(crate) fn received(bytes: &[u8]) {
    BYTES.set(BYTES.get() + bytes.len());
    // Background traffic contains only hex digits and line breaks.
    if bytes.contains(&b'z') {
        ECHO.set(true)
    }
}
pub(crate) fn painted() {
    if ECHO.replace(false) {
        PAINT.set(Some(Instant::now()))
    }
}

fn counters() -> (usize, f64) {
    let mut mem = PROCESS_MEMORY_COUNTERS_EX::default();
    let size = std::mem::size_of_val(&mem) as u32;
    mem.cb = size;
    let mut created = FILETIME::default();
    let mut exited = created;
    let mut kernel = created;
    let mut user = created;
    // SAFETY: all output pointers reference live Windows structs of the given size.
    unsafe {
        let process = GetCurrentProcess();
        assert_ne!(
            K32GetProcessMemoryInfo(process, (&raw mut mem).cast(), size),
            0
        );
        assert_ne!(
            GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user),
            0
        );
    }
    let ticks = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) + t.dwLowDateTime as u64;
    (mem.PrivateUsage, (ticks(kernel) + ticks(user)) as f64 / 1e7)
}
fn run(server: Server, fp: String, cx: &mut Context<Yett>) {
    let stroke = KeyDownEvent {
        keystroke: Keystroke {
            key: "z".into(),
            key_char: Some("z".into()),
            ..Default::default()
        },
        is_held: false,
        prefer_character_input: false,
    };
    cx.spawn(async move |this, cx| {
        for n in [1, 10, 50] {
            this.update(cx, |a, _| {
                a.tabs.clear();
                a.home()
            })
            .unwrap();

            // Connect in sequence so every tab receives the same viewport.
            for _ in 0..n {
                this.update(cx, |a, cx| {
                    a.start_ssh(server.login(Some(fp.clone()), false), cx);
                    cx.notify()
                })
                .unwrap();
                let start = Instant::now();
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(25))
                        .await;
                    let ready = this
                        .update(cx, |a, _| {
                            a.tab().is_some_and(|t| {
                                t.client.is_some() && t.page == Page::Live && t.term.size.0 != 80
                            })
                        })
                        .unwrap();
                    if ready {
                        break;
                    }
                    assert!(start.elapsed() < TIMEOUT, "session did not become ready");
                }
            }

            cx.background_executor().timer(Duration::from_secs(1)).await;
            let idle = Instant::now();
            let (_, cpu) = counters();
            cx.background_executor().timer(Duration::from_secs(5)).await;
            let (mem, end) = counters();
            let percent = 100. * (end - cpu) / idle.elapsed().as_secs_f64();
            let size = this
                .update(cx, |a, _| {
                    let size = a.tab().unwrap().term.size;
                    assert_eq!(a.tabs.len(), n);
                    for tab in a.tabs.iter().take(if n == 1 { 1 } else { n - 1 }) {
                        assert!(tab.term.size == size);
                        input(tab.client.as_ref().unwrap(), "load");
                    }
                    size
                })
                .unwrap();

            cx.background_executor().timer(Duration::from_secs(1)).await;
            BYTES.set(0);
            let start = Instant::now();
            let mut times = Vec::new();
            for _ in 0..200 {
                cx.background_executor()
                    .timer(Duration::from_millis(20))
                    .await;
                let sent = Instant::now();
                this.update(cx, |a, cx| a.key(&stroke, cx)).unwrap();
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(1))
                        .await;
                    if let Some(t) = PAINT.take() {
                        times.push(t.duration_since(sent).as_secs_f64() * 1000.);
                        break;
                    }
                    assert!(sent.elapsed() < Duration::from_secs(5), "no echo frame");
                }
            }
            times.sort_by(f64::total_cmp);
            let elapsed = start.elapsed().as_secs_f64();
            let bytes = BYTES.get();
            let p99 = times[197];
            let grid = format!("{}x{}", size.0, size.1);
            println!(
                "sessions={n} grid={grid} private={mem} idle_one_core={percent:.3}% \
                 p99_ms={p99:.3} load_s={elapsed:.2} bytes={bytes}"
            );
        }
        this.update(cx, |a, cx| {
            a.tabs.clear();
            cx.quit()
        })
        .unwrap();
    })
    .detach();
}

#[test]
#[ignore = "visible Windows benchmark, run alone with --nocapture"]
fn gpui_latency() {
    let server = Server::new();
    let fp = {
        let reactor = Reactor::new().unwrap();
        let (_client, rx) = reactor.start(server.login(None, false)).unwrap();
        let Update::Verify(fp) = recv(&rx) else {
            panic!()
        };
        fp
    };
    crate::launch(move |_, cx| run(server, fp, cx))
}
