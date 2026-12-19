//! Runs the real `term-cli agent` against the real desktop and reads its frames, as a viewer over SSH would.
//! Needs an unlocked interactive Windows session, so it only runs with `cargo test -p term-cli --test agent -- --ignored`.

#![cfg(windows)]

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use term_remote::codec::Framebuffer;
use term_remote::wire::{Decoder, Message, VERSION};

#[test]
#[ignore = "captures the interactive desktop"]
fn the_agent_streams_the_desktop_and_stops_on_bye() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_term-cli"))
        .arg("agent")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start agent");
    let mut out = child.stdout.take().unwrap();
    let mut stdin = child.stdin.take().unwrap();

    let mut decoder = Decoder::default();
    let mut fb: Option<Framebuffer> = None;
    let mut buf = vec![0u8; 1 << 16];
    let mut rects = 0;
    while rects == 0 {
        let n = out.read(&mut buf).expect("read agent output");
        assert!(n > 0, "agent closed its output before sending a frame");
        for m in decoder.push(&buf[..n]).expect("valid protocol") {
            match m {
                Message::Hello { version, width, height } => {
                    assert_eq!(version, VERSION);
                    assert!(width > 0 && height > 0);
                    fb = Some(Framebuffer::new(width, height));
                }
                Message::Frame { rects: r } => {
                    let fb = fb.as_mut().expect("Hello comes first");
                    r.iter().for_each(|r| fb.apply(r).expect("rect fits the announced screen"));
                    rects += r.len();
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }
    let fb = fb.unwrap();
    assert!(fb.pixels.iter().any(|&b| b != 0), "the first frame is blank");

    stdin.write_all(&Message::Bye.encode()).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success(), "agent should exit cleanly after Bye");
}

/// The agent that stays running on a desktop: a viewer comes and goes and the next one is served as well.
#[test]
#[ignore = "captures the interactive desktop"]
fn a_listening_agent_serves_one_viewer_after_another() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_term-cli"))
        .args(["agent", "--listen", &port.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .expect("start agent");
    let connect = || {
        for _ in 0..50 {
            if let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                return s;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("the agent never listened on {port}");
    };
    for viewer in 0..2 {
        let mut sock = connect();
        let mut decoder = Decoder::default();
        let mut buf = vec![0u8; 1 << 16];
        let mut got_frame = false;
        while !got_frame {
            let n = sock.read(&mut buf).expect("read agent output");
            assert!(n > 0, "viewer {viewer}: agent closed before a frame");
            got_frame = decoder.push(&buf[..n]).expect("valid protocol").iter().any(|m| matches!(m, Message::Frame { .. }));
        }
        sock.write_all(&Message::Bye.encode()).unwrap();
    }
    child.kill().unwrap();
    child.wait().unwrap();
}
