//! Sumunjang Remote가 원격과 맞추는 이 컴퓨터의 클립보드(글자와 파일).
//!
//! 주고받는 규칙은 `term_remote::agent::ClipSync`가 정하고, 여기서는 OS 클립보드를 읽고 쓰기만 한다.
//! Windows는 원격 에이전트가 쓰는 `WinClipboard`를 그대로 쓰고, macOS는 `NSPasteboard`로 같은 일을 한다.

use term_remote::agent::Clipboard;

/// 이 OS의 클립보드. 지원하지 않는 OS면 아무것도 맞추지 않는다.
pub fn system() -> Box<dyn Clipboard> {
    #[cfg(target_os = "macos")]
    return Box::new(mac::MacClipboard::new());
    #[cfg(windows)]
    return Box::new(term_remote::win::WinClipboard::new());
    #[cfg(not(any(target_os = "macos", windows)))]
    return Box::new(term_remote::agent::NoClipboard);
}


#[cfg(target_os = "macos")]
mod mac {
    use term_remote::agent::Clipboard;
    use term_remote::clip::Content;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyObject, ProtocolObject};
    use objc2::ClassType;
    use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString, NSPasteboardWriting};
    use objc2_foundation::{NSArray, NSString, NSURL};
    use std::io;
    use std::path::PathBuf;

    /// `NSPasteboard.generalPasteboard`. 바뀜은 `changeCount`로 알아챈다(알림이 없다).
    pub struct MacClipboard {
        seen: isize,
    }

    impl MacClipboard {
        pub fn new() -> Self {
            // 처음 한 번은 지금 내용을 보낸다(접속 전에 복사한 글자도 붙여넣을 수 있게).
            Self { seen: -1 }
        }
    }

    fn board() -> Retained<NSPasteboard> {
        NSPasteboard::generalPasteboard()
    }

    fn file_paths(pb: &NSPasteboard) -> Vec<PathBuf> {
        let classes = NSArray::from_slice(&[NSURL::class() as &objc2::runtime::AnyClass]);
        // SAFETY: NSURL 클래스 배열과 빈 옵션으로 읽는다. 돌려받는 것은 NSURL뿐이다.
        let Some(items) = (unsafe { pb.readObjectsForClasses_options(&classes, None) }) else { return Vec::new() };
        let mut out = Vec::new();
        for item in items.iter() {
            let obj: &AnyObject = &item;
            let Some(url) = obj.downcast_ref::<NSURL>() else { continue };
            if !url.isFileURL() {
                continue;
            }
            if let Some(path) = url.path() {
                out.push(PathBuf::from(path.to_string()));
            }
        }
        out
    }

    impl Clipboard for MacClipboard {
        fn poll(&mut self) -> Option<Content> {
            let pb = board();
            let n = pb.changeCount();
            if n == self.seen {
                return None;
            }
            self.seen = n;
            let files = file_paths(&pb);
            if !files.is_empty() {
                return Some(Content::Files(files));
            }
            // SAFETY: 시스템이 정의한 상수다.
            let text = pb.stringForType(unsafe { NSPasteboardTypeString })?;
            Some(Content::Text(text.to_string()))
        }

        fn set(&mut self, content: &Content) -> io::Result<()> {
            let pb = board();
            pb.clearContents();
            let ok = match content {
                // SAFETY: 시스템이 정의한 상수다.
                Content::Text(t) => pb.setString_forType(&NSString::from_str(t), unsafe { NSPasteboardTypeString }),
                Content::Files(paths) => {
                    let urls: Vec<Retained<ProtocolObject<dyn NSPasteboardWriting>>> = paths
                        .iter()
                        .map(|p| ProtocolObject::from_retained(NSURL::fileURLWithPath(&NSString::from_str(&p.to_string_lossy()))))
                        .collect();
                    pb.writeObjects(&NSArray::from_retained_slice(&urls))
                }
            };
            // 방금 쓴 것을 다시 원격으로 보내지 않는다.
            self.seen = pb.changeCount();
            if ok {
                Ok(())
            } else {
                Err(io::Error::other("클립보드에 쓰지 못했습니다"))
            }
        }

        /// 원격에서 받은 파일을 붙여넣을 때까지 두는 곳.
        fn scratch(&self) -> PathBuf {
            std::env::temp_dir().join("sumunjang-clip")
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use term_remote::clip::Content;

    /// 실제 클립보드를 쓴다: `cargo test -p sumunjang-app clipboard -- --ignored`
    #[test]
    #[ignore]
    fn mac_round_trip() {
        let mut b = super::system();
        let _ = b.poll();
        b.set(&Content::Text("sumunjang 시험 글자".into())).unwrap();
        assert_eq!(b.poll(), None, "직접 쓴 것은 다시 알리지 않는다");
        std::process::Command::new("sh").args(["-c", "printf 'pbcopy 글자' | LANG=en_US.UTF-8 pbcopy"]).status().unwrap();
        assert_eq!(b.poll(), Some(Content::Text("pbcopy 글자".into())));
    }
}
