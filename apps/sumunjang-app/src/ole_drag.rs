//! 파일을 이 창 밖(탐색기·바탕화면 등)으로 끌어낸다. Windows의 OLE 끌어놓기를 쓴다.
//!
//! 끌기 모양은 OS가 정하고, 놓은 곳에서 파일을 복사해 간다. 보내는 파일은 이미 이 컴퓨터에 있어야 한다
//! (SFTP 파일은 [`crate::commands`]의 `fs_stage`가 임시 폴더에 받아 둔다).
//! `DoDragDrop`은 마우스를 놓을 때까지 돌아오지 않으므로 창의 메인 스레드에서 부른다.

#[cfg(windows)]
mod imp {
    use std::path::PathBuf;
    use windows::core::{implement, BOOL, HRESULT, PCWSTR};
    use windows::Win32::Foundation::{DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, S_OK};
    use windows::Win32::System::Com::IDataObject;
    use windows::Win32::System::Ole::{DoDragDrop, IDropSource, IDropSource_Impl, DROPEFFECT, DROPEFFECT_COPY};
    use windows::Win32::System::SystemServices::{MK_LBUTTON, MODIFIERKEYS_FLAGS};
    use windows::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows::Win32::UI::Shell::{ILFree, SHCreateDataObject, SHParseDisplayName};

    #[implement(IDropSource)]
    struct Source;

    impl IDropSource_Impl for Source_Impl {
        fn QueryContinueDrag(&self, escape_pressed: BOOL, key_state: MODIFIERKEYS_FLAGS) -> HRESULT {
            if escape_pressed.as_bool() {
                DRAGDROP_S_CANCEL
            } else if key_state.0 & MK_LBUTTON.0 == 0 {
                // 왼쪽 단추를 놓았다: 놓은 곳에 넘긴다.
                DRAGDROP_S_DROP
            } else {
                S_OK
            }
        }

        fn GiveFeedback(&self, _effect: DROPEFFECT) -> HRESULT {
            DRAGDROP_S_USEDEFAULTCURSORS
        }
    }

    /// 파일 목록을 끌기 시작한다. 마우스를 놓거나 취소하면 돌아온다.
    pub fn start(paths: &[PathBuf]) -> Result<(), String> {
        let mut pidls: Vec<*mut ITEMIDLIST> = vec![];
        let result = (|| {
            for p in paths {
                if !p.exists() {
                    return Err(format!("끌어낼 파일이 없습니다: {}", p.display()));
                }
                // 탐색기가 쓰는 경로 형식(\\?\ 없이).
                let text = p.to_string_lossy().trim_start_matches(r"\\?\").to_string();
                let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
                let mut pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                // SAFETY: wide는 널로 끝나는 UTF-16이고 pidl은 이 함수가 쓰는 자리다.
                unsafe { SHParseDisplayName(PCWSTR(wide.as_ptr()), None, &mut pidl, 0, None) }.map_err(|e| format!("경로를 열지 못했습니다: {e}"))?;
                pidls.push(pidl);
            }
            if pidls.is_empty() {
                return Err("끌어낼 파일이 없습니다".into());
            }
            let abs: Vec<*const ITEMIDLIST> = pidls.iter().map(|p| *p as *const ITEMIDLIST).collect();
            // SAFETY: abs의 PIDL은 위에서 만든 것이고, 이 호출이 끝날 때까지 살아 있다.
            let data: IDataObject = unsafe { SHCreateDataObject(None, Some(&abs), None::<&IDataObject>) }.map_err(|e| format!("끌어내기 준비에 실패했습니다: {e}"))?;
            let source: IDropSource = Source.into();
            let mut effect = DROPEFFECT(0);
            // SAFETY: 두 개체는 이 호출 동안 살아 있다.
            let hr = unsafe { DoDragDrop(&data, &source, DROPEFFECT_COPY, &mut effect) };
            if hr.is_err() {
                return Err(format!("끌어놓기에 실패했습니다: {hr:?}"));
            }
            Ok(())
        })();
        for p in pidls {
            // SAFETY: SHParseDisplayName이 준 PIDL을 한 번씩 돌려 준다.
            unsafe { ILFree(Some(p)) };
        }
        result
    }
}

#[cfg(windows)]
pub use imp::start;

#[cfg(not(windows))]
pub fn start(_paths: &[std::path::PathBuf]) -> Result<(), String> {
    Err("이 운영체제에서는 끌어내기를 지원하지 않습니다".into())
}
