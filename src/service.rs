//! The `appwall` Windows service. It only writes the log: the blocking is
//! done by persistent WFP filters inside Windows, which keep working even
//! if this service is stopped.

use std::ffi::OsString;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceDependency, ServiceErrorControl, ServiceExitCode, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{logger, sys};

pub const NAME: &str = "appwall";
const DISPLAY_NAME: &str = "appwall firewall logger";
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;

define_windows_service!(ffi_service_main, service_main);

/// Entry point when Windows starts the service (`appwall.exe service`).
pub fn run_dispatcher() -> Result<(), String> {
    service_dispatcher::start(NAME, ffi_service_main)
        .map_err(|e| format!("This command is run by Windows, not by hand ({e})"))
}

fn service_main(_args: Vec<OsString>) {
    let (stop_tx, stop_rx) = mpsc::channel();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(NAME, handler) else {
        return;
    };
    let set = |state, accept, code| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    };
    set(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    );
    let code = match logger::run(stop_rx) {
        Ok(()) => 0,
        Err(e) => {
            if let Ok(log) = sys::service_log_path() {
                let _ = logger::append_line(&log, &format!("appwall service error: {e}"));
            }
            1
        }
    };
    set(ServiceState::Stopped, ServiceControlAccept::empty(), code);
}

fn manager() -> Result<ServiceManager, String> {
    ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("Opening the Windows service manager failed: {e}"))
}

fn os_code(e: &windows_service::Error) -> Option<i32> {
    match e {
        windows_service::Error::Winapi(io) => io.raw_os_error(),
        _ => None,
    }
}

/// Stops the service if it exists and waits for it to stop. Returns
/// whether the service exists.
pub fn stop() -> Result<bool, String> {
    let m = manager()?;
    let svc = match m.open_service(NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) {
        Ok(s) => s,
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(false),
        Err(e) => return Err(format!("Opening the appwall service failed: {e}")),
    };
    match svc.stop() {
        Ok(_) => {}
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_NOT_ACTIVE) => return Ok(true),
        Err(e) => return Err(format!("Stopping the appwall service failed: {e}")),
    }
    for _ in 0..100 {
        match svc.query_status() {
            Ok(s) if s.current_state == ServiceState::Stopped => return Ok(true),
            Ok(_) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("Checking the appwall service failed: {e}")),
        }
    }
    Err("The appwall service did not stop within 10 seconds".into())
}

/// Creates the service if needed (runs as LocalSystem, starts at boot,
/// restarts if it crashes) and starts it.
pub fn install_and_start(exe: &Path) -> Result<(), String> {
    let m = manager()?;
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::QUERY_CONFIG;
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: vec!["service".into()],
        // Base Filtering Engine: the Windows service that runs WFP.
        dependencies: vec![ServiceDependency::Service("BFE".into())],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc = match m.open_service(NAME, access) {
        Ok(s) => {
            // Already installed: make sure it points at the current program.
            s.change_config(&info)
                .map_err(|e| format!("Updating the appwall service failed: {e}"))?;
            s
        }
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => m
            .create_service(&info, access)
            .map_err(|e| format!("Creating the appwall service failed: {e}"))?,
        Err(e) => return Err(format!("Opening the appwall service failed: {e}")),
    };
    let restart = ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(5),
    };
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    })
    .map_err(|e| format!("Setting the appwall service to restart on failure failed: {e}"))?;
    // Also restart it if it stops with an error rather than crashing.
    svc.set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| format!("Setting the appwall service to restart on failure failed: {e}"))?;
    match svc.start::<&str>(&[]) {
        Ok(()) => Ok(()),
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_ALREADY_RUNNING) => Ok(()),
        Err(e) => Err(format!("Starting the appwall service failed: {e}")),
    }
}

/// Stops and deletes the service. Returns whether it existed.
pub fn uninstall() -> Result<bool, String> {
    if !stop()? {
        return Ok(false);
    }
    let m = manager()?;
    let svc = m
        .open_service(NAME, ServiceAccess::DELETE)
        .map_err(|e| format!("Opening the appwall service failed: {e}"))?;
    svc.delete()
        .map_err(|e| format!("Deleting the appwall service failed: {e}"))?;
    Ok(true)
}

/// "running", "stopped", "not installed", etc.
pub fn state() -> String {
    let Ok(m) = manager() else {
        return "unknown".into();
    };
    match m.open_service(NAME, ServiceAccess::QUERY_STATUS) {
        Ok(s) => match s.query_status() {
            Ok(st) => match st.current_state {
                ServiceState::Running => "running".into(),
                ServiceState::Stopped => "stopped".into(),
                other => format!("{other:?}").to_lowercase(),
            },
            Err(_) => "unknown".into(),
        },
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => "not installed".into(),
        Err(_) => "unknown".into(),
    }
}
