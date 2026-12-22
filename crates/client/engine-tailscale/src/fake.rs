//! 시험용 가짜 보조 프로그램. 프로세스를 띄우지 않고 파이프 두 개로 엔진과 틀을 주고받는다.
//! 시험은 [`FakeHelper`]로 상태·패킷을 엔진에 보내고, 엔진이 보낸 패킷·명령을 받는다.

use crate::frame::{read_frame, write_frame, KIND_JSON, KIND_PACKET, MAX_FRAME};
use crate::{HelperChild, HelperIo, Spawner};
use std::collections::VecDeque;
use std::io::{self, PipeWriter};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Shared {
    spawns: AtomicUsize,
    fail_spawn: AtomicBool,
    /// 지금 떠 있는 가짜의 출력(엔진의 표준 출력).
    out: Mutex<Option<PipeWriter>>,
    got: Mutex<VecDeque<Vec<u8>>>,
    cmds: Mutex<Vec<String>>,
    /// 받은 인증 키들.
    keys: Mutex<Vec<String>>,
    /// 마지막으로 띄울 때 인증 키를 기다리게 했는가.
    expected_key: AtomicBool,
    cv: Condvar,
    /// 마지막으로 띄운 가짜가 표준 입력 끝을 봤다(엔진이 닫았다).
    exited: AtomicBool,
}

/// 엔진에 줄 [`Spawner`]와 시험이 쥘 손잡이를 겸한다.
#[derive(Clone, Default)]
pub struct FakeHelper(Arc<Shared>);

impl FakeHelper {
    pub fn new() -> FakeHelper {
        FakeHelper::default()
    }

    pub fn spawner(&self) -> Arc<dyn Spawner> {
        Arc::new(self.clone())
    }

    pub fn spawns(&self) -> usize {
        self.0.spawns.load(Ordering::SeqCst)
    }

    /// 다음 띄우기를 실패시킨다(실행 파일이 없는 것처럼).
    pub fn fail_spawn(&self, fail: bool) {
        self.0.fail_spawn.store(fail, Ordering::SeqCst);
    }

    fn send(&self, kind: u8, payload: &[u8]) {
        let mut g = self.0.out.lock().unwrap();
        let w = g.as_mut().expect("떠 있는 가짜 보조 프로그램이 없습니다");
        write_frame(w, kind, payload).expect("엔진에 쓰지 못했습니다");
    }

    /// 상태를 보낸다(`helper/main.go`의 `Status` JSON).
    pub fn status(&self, v: serde_json::Value) {
        self.send(KIND_JSON, v.to_string().as_bytes());
    }

    /// tailnet에서 온 패킷을 보낸다.
    pub fn packet(&self, p: &[u8]) {
        self.send(KIND_PACKET, p);
    }

    /// 엔진이 보낸 패킷 하나를 기다려 받는다.
    pub fn take(&self, timeout: Duration) -> Option<Vec<u8>> {
        let until = Instant::now() + timeout;
        let mut g = self.0.got.lock().unwrap();
        loop {
            if let Some(p) = g.pop_front() {
                return Some(p);
            }
            let left = until.checked_duration_since(Instant::now())?;
            g = self.0.cv.wait_timeout(g, left).unwrap().0;
        }
    }

    pub fn commands(&self) -> Vec<String> {
        self.0.cmds.lock().unwrap().clone()
    }

    pub fn auth_keys(&self) -> Vec<String> {
        self.0.keys.lock().unwrap().clone()
    }

    pub fn expected_key(&self) -> bool {
        self.0.expected_key.load(Ordering::SeqCst)
    }

    /// 가짜가 죽은 것처럼 출력을 닫는다.
    pub fn crash(&self) {
        drop(self.0.out.lock().unwrap().take());
    }

    /// 엔진이 표준 입력을 닫았는지(끊기·다시 띄우기).
    pub fn stdin_closed(&self) -> bool {
        self.0.exited.load(Ordering::SeqCst)
    }

    pub fn is_up(&self) -> bool {
        self.0.out.lock().unwrap().is_some()
    }
}

impl Spawner for FakeHelper {
    fn spawn(&self, expect_key: bool) -> io::Result<HelperIo> {
        if self.0.fail_spawn.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::NotFound, "가짜 보조 프로그램이 없습니다"));
        }
        let (to_engine_r, to_engine_w) = io::pipe()?;
        let (from_engine_r, from_engine_w) = io::pipe()?;
        *self.0.out.lock().unwrap() = Some(to_engine_w);
        let exited = Arc::new(AtomicBool::new(false));
        self.0.spawns.fetch_add(1, Ordering::SeqCst);
        self.0.expected_key.store(expect_key, Ordering::SeqCst);
        let shared = self.0.clone();
        let ex = exited.clone();
        std::thread::spawn(move || {
            let mut r = from_engine_r;
            let mut buf = vec![0u8; MAX_FRAME];
            while let Ok((kind, n)) = read_frame(&mut r, &mut buf) {
                match kind {
                    KIND_PACKET => {
                        shared.got.lock().unwrap().push_back(buf[..n].to_vec());
                        shared.cv.notify_all();
                    }
                    KIND_JSON => {
                        let v: serde_json::Value = serde_json::from_slice(&buf[..n]).unwrap_or_default();
                        if let Some(k) = v["key"].as_str() {
                            shared.keys.lock().unwrap().push(k.to_string());
                        }
                        shared.cmds.lock().unwrap().push(v["cmd"].as_str().unwrap_or("").to_string());
                    }
                    _ => {}
                }
            }
            ex.store(true, Ordering::SeqCst);
            shared.exited.store(true, Ordering::SeqCst);
        });
        self.0.exited.store(false, Ordering::SeqCst);
        Ok(HelperIo { stdin: Box::new(from_engine_w), stdout: Box::new(to_engine_r), child: Box::new(FakeChild { exited, shared: self.0.clone() }) })
    }
}

struct FakeChild {
    exited: Arc<AtomicBool>,
    shared: Arc<Shared>,
}

impl HelperChild for FakeChild {
    fn wait_timeout(&mut self, timeout: Duration) -> bool {
        let until = Instant::now() + timeout;
        while !self.exited.load(Ordering::SeqCst) {
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // 진짜 프로세스처럼, 끝나면 출력도 닫힌다.
        drop(self.shared.out.lock().unwrap().take());
        true
    }
    fn kill(&mut self) {
        drop(self.shared.out.lock().unwrap().take());
    }
}
