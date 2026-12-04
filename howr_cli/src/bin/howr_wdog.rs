use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    sync::mpsc,
    time::Duration,
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    Security::{DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ALL_ACCESS},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
        RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken},
        Threading::{
            CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, NORMAL_PRIORITY_CLASS,
            PROCESS_INFORMATION, STARTUPINFOW,
        },
    },
};

const SERVICE_NAME: &str = "HoWRWatchdog";
const STATE_DIR: &str = r"C:\ProgramData\HoWR";

define_windows_service!(ffi_service_main, watchdog_service_main);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Allow running interactively with `howr_wdog.exe --console` for testing
    if env::args().any(|a| a == "--console") {
        println!("HoWR Watchdog running in console test mode (Ctrl+C to stop)...");
        let (_tx, rx) = mpsc::channel();
        watchdog_loop(rx);
        return Ok(());
    }

    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

fn watchdog_service_main(_arguments: Vec<OsString>) {
    let (shutdown_tx, shutdown_rx) = mpsc::channel();

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = match service_control_handler::register(SERVICE_NAME, event_handler) {
        Ok(h) => h,
        Err(_) => return,
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    watchdog_loop(shutdown_rx);

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

fn watchdog_loop(shutdown_rx: mpsc::Receiver<()>) {
    let _ = fs::create_dir_all(STATE_DIR);

    // Immediate power-cut cleanup before launching lock UI
    cleanup_stale_session_if_needed();

    loop {
        if shutdown_rx
            .recv_timeout(Duration::from_millis(1500))
            .is_ok()
        {
            break;
        }

        #[cfg(windows)]
        {
            if !is_process_running("howr_cli.exe") {
                // If howr_cli died unexpectedly while locked, wipe leftover wrkn before relaunching
                cleanup_stale_session_if_needed();
                launch_howr_cli_in_active_session();
            }
        }
    }
}

/// Checks `C:\ProgramData\HoWR\active_session.lock`. If present when `howr_cli.exe` is dead,
/// wipes the leftover `wrkn` workspace so a crash or power cut never leaks student files.
fn cleanup_stale_session_if_needed() {
    let lock_path = Path::new(STATE_DIR).join("active_session.lock");
    if !lock_path.exists() {
        return;
    }

    if let Ok(wrkn_str) = fs::read_to_string(&lock_path) {
        let wrkn_path = PathBuf::from(wrkn_str.trim());
        if wrkn_path.exists() && wrkn_path.ends_with("wrkn") {
            let _ = fs::remove_dir_all(&wrkn_path);
        }
    }
    let _ = fs::remove_file(&lock_path);
}

fn resolve_cli_exe_path() -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("howr_cli.exe");
            if sibling.exists() {
                return sibling;
            }
        }
    }
    PathBuf::from(r"C:\Program Files\HoWR\howr_cli.exe")
}

#[cfg(windows)]
fn is_process_running(target_name: &str) -> bool {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return false;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        let mut found = false;
        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if exe_name.eq_ignore_ascii_case(target_name) {
                    found = true;
                    break;
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snapshot);
        found
    }
}

/// Launches `howr_cli.exe` from Session 0 (SYSTEM service) into the active desktop user session
#[cfg(windows)]
fn launch_howr_cli_in_active_session() {
    let cli_path = resolve_cli_exe_path();
    if !cli_path.exists() {
        return;
    }

    unsafe {
        let session_id = WTSGetActiveConsoleSessionId();
        if session_id == 0xFFFF_FFFF {
            return;
        }

        let mut user_token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session_id, &mut user_token) == 0 {
            return;
        }

        let mut primary_token: HANDLE = std::ptr::null_mut();
        let dup_ok = DuplicateTokenEx(
            user_token,
            TOKEN_ALL_ACCESS,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_token,
        );
        CloseHandle(user_token);

        if dup_ok == 0 {
            return;
        }

        let mut env_block: *mut core::ffi::c_void = std::ptr::null_mut();
        let has_env = CreateEnvironmentBlock(&mut env_block, primary_token, 0) != 0;

        let mut desktop_w: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
        let mut startup_info: STARTUPINFOW = std::mem::zeroed();
        startup_info.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup_info.lpDesktop = desktop_w.as_mut_ptr();

        let mut proc_info: PROCESS_INFORMATION = std::mem::zeroed();
        let mut cmd_w: Vec<u16> = format!("\"{}\"\0", cli_path.display())
            .encode_utf16()
            .collect();
        let work_dir_w: Vec<u16> = cli_path
            .parent()
            .unwrap_or_else(|| Path::new(r"C:\Program Files\HoWR"))
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let flags = NORMAL_PRIORITY_CLASS
            | if has_env {
                CREATE_UNICODE_ENVIRONMENT
            } else {
                0
            };

        let created = CreateProcessAsUserW(
            primary_token,
            std::ptr::null(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            flags,
            if has_env { env_block } else { std::ptr::null() },
            work_dir_w.as_ptr(),
            &startup_info,
            &mut proc_info,
        );

        if created != 0 {
            CloseHandle(proc_info.hProcess);
            CloseHandle(proc_info.hThread);
        }

        if has_env && !env_block.is_null() {
            DestroyEnvironmentBlock(env_block);
        }
        CloseHandle(primary_token);
    }
}