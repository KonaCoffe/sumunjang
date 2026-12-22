//! Windows 서비스(SCM) 골격: `mesh-agent service`가 서비스 진입점, `install`/`uninstall`이 등록·삭제.
//! 서비스는 LocalSystem으로 돌고 자동 시작한다.

use std::ffi::OsString;
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType,
    ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "Sumunjang";
const DISPLAY_NAME: &str = "Sumunjang Mesh Agent";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;
/// 그 이름의 서비스가 없다(winerror.h).
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;

define_windows_service!(ffi_service_main, service_main);

pub fn run_dispatcher() -> anyhow::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        tracing::error!(error = %e, "서비스 실패");
    }
}

fn status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn run_service() -> anyhow::Result<()> {
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let stop_tx = std::sync::Mutex::new(Some(stop_tx));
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
    let rt = tokio::runtime::Runtime::new()?;
    let result = rt.block_on(crate::run::run_until(async {
        let _ = stop_rx.await;
    }));
    let code = if result.is_ok() { 0 } else { 1 };
    h.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), code))?;
    result
}

/// 서비스를 등록한다. 이미 있으면 이 실행 파일을 가리키게 고친다(설치 폴더가 바뀐 업데이트).
pub fn install() -> anyhow::Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: SERVICE_TYPE,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec!["service".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    match mgr.open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG) {
        Ok(svc) => {
            svc.change_config(&info)?;
            println!("서비스 {SERVICE_NAME}의 등록을 고쳤습니다. 시작: sc start {SERVICE_NAME}");
        }
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
            mgr.create_service(&info, ServiceAccess::CHANGE_CONFIG)?;
            println!("서비스 {SERVICE_NAME}를 등록했습니다. 시작: sc start {SERVICE_NAME}");
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

pub fn uninstall() -> anyhow::Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::DELETE | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    if svc.query_status()?.current_state != ServiceState::Stopped {
        let _ = svc.stop();
    }
    svc.delete()?;
    println!("서비스 {SERVICE_NAME}를 지웠습니다");
    Ok(())
}
