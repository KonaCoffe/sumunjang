//! Windows 서비스(SCM) 진입점. 등록은 설치 스크립트(`deploy/windows/install.ps1`)가 `sc.exe`로 하고,
//! 서비스 명령줄은 `sumunjang-server.exe --service --config <파일> --log-file <파일>`이다.
//! SCM의 중지·시스템 종료 요청을 받으면 Linux의 SIGTERM과 같이 연결을 정리하고 끝낸다.

use std::ffi::OsString;
use std::sync::Mutex;
use std::time::Duration;
use sumunjang_server::config::ServerConfig;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

/// 클라이언트 agent 서비스(`Sumunjang`)와 겹치지 않는 이름.
pub const SERVICE_NAME: &str = "SumunjangServer";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

/// SCM 콜백으로는 인자를 넘길 수 없어 여기 잠깐 둔다.
static CONFIG: Mutex<Option<ServerConfig>> = Mutex::new(None);

define_windows_service!(ffi_service_main, service_main);

pub fn run(config: ServerConfig) -> anyhow::Result<()> {
    *CONFIG.lock().unwrap() = Some(config);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| anyhow::anyhow!("서비스 관리자에 연결하지 못했습니다(서비스로 등록해 실행할 때만 --service를 씁니다): {e}"))
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        tracing::error!("서비스 실패: {e:#}");
    }
}

fn status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::from_secs(20),
        process_id: None,
    }
}

fn run_service() -> anyhow::Result<()> {
    let config = CONFIG.lock().unwrap().take().ok_or_else(|| anyhow::anyhow!("설정이 없습니다"))?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let stop_tx = Mutex::new(Some(stop_tx));
    let handler = move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = stop_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let h = service_control_handler::register(SERVICE_NAME, handler)?;
    h.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0))?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = rt.block_on(crate::serve(config, async {
        let _ = stop_rx.await;
    }));
    if let Err(e) = &result {
        tracing::error!("sumunjang-server 실패: {e:#}");
    }
    // 실패하면 0이 아닌 종료 코드를 알려 SCM의 복구 동작(재시작)이 걸리게 한다.
    let code = if result.is_ok() { 0 } else { 1 };
    h.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), code))?;
    result
}
