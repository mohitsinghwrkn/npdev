use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{LPARAM, LRESULT, WPARAM},
    UI::WindowsAndMessaging::{
        CallNextHookEx, DispatchMessageW, GetMessageW, SetWindowsHookExW, TranslateMessage,
        UnhookWindowsHookEx, KBDLLHOOKSTRUCT, LLKHF_ALTDOWN, MSG, WH_KEYBOARD_LL, WM_KEYDOWN,
        WM_SYSKEYDOWN,
    },
};

/// Global flag: true = lock screen active (block Alt+Tab, Win, Alt+Esc), false = student working
static KIOSK_LOCKED: AtomicBool = AtomicBool::new(true);

pub fn set_kiosk_locked(locked: bool) {
    KIOSK_LOCKED.store(locked, Ordering::SeqCst);
}

/// Resolves workspace path:
/// - In dev mode (`HOWR_DEV_PATHS=1` or debug build), uses `../client_desktop/wrkn`
/// - In production (`--release`), uses `%USERPROFILE%\Desktop\wrkn`
pub fn resolve_wrkn_dir() -> PathBuf {
    if env::var("HOWR_DEV_PATHS").is_ok() || cfg!(debug_assertions) {
        return PathBuf::from("../client_desktop/wrkn");
    }
    if let Ok(profile) = env::var("USERPROFILE") {
        return Path::new(&profile).join("Desktop").join("wrkn");
    }
    PathBuf::from(r"C:\Users\Public\Desktop\wrkn")
}

/// System-wide state directory (`C:\ProgramData\HoWR` in release, `../client_desktop` in debug)
pub fn resolve_state_dir() -> PathBuf {
    if env::var("HOWR_DEV_PATHS").is_ok() || cfg!(debug_assertions) {
        return PathBuf::from("../client_desktop");
    }
    PathBuf::from(r"C:\ProgramData\HoWR")
}

/// Writes an active session lock file containing the target wrkn path so `howr_wdog`
/// can wipe leftover student files after a power cut or crash.
pub fn write_session_lock(wrkn_dir: &Path) {
    let state_dir = resolve_state_dir();
    let _ = fs::create_dir_all(&state_dir);
    let lock_file = state_dir.join("active_session.lock");
    let _ = fs::write(lock_file, wrkn_dir.to_string_lossy().as_bytes());
}

pub fn clear_session_lock() {
    let lock_file = resolve_state_dir().join("active_session.lock");
    let _ = fs::remove_file(lock_file);
}

/// Starts a background Windows WH_KEYBOARD_LL hook thread in release builds.
/// Blocks Win key, Alt+Tab, Alt+Esc, and Alt+F4 ONLY while `KIOSK_LOCKED` is true.
pub fn start_keyboard_lock_guard() {
    #[cfg(windows)]
    {
        if cfg!(debug_assertions) {
            return;
        }
        thread::spawn(|| unsafe {
            let hook =
                SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), std::ptr::null_mut(), 0);
            if hook.is_null() {
                return;
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            UnhookWindowsHookEx(hook);
        });
    }
}

#[cfg(windows)]
unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && KIOSK_LOCKED.load(Ordering::SeqCst) {
        let msg = wparam as u32;
        if msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN {
            let kb = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
            let vk = kb.vkCode;
            let alt_down = (kb.flags & LLKHF_ALTDOWN) != 0;

            let is_win_key = vk == 0x5B || vk == 0x5C;
            let is_alt_tab = vk == 0x09 && alt_down;
            let is_alt_esc = vk == 0x1B && alt_down;
            let is_alt_f4 = vk == 0x73 && alt_down;

            if is_win_key || is_alt_tab || is_alt_esc || is_alt_f4 {
                return 1;
            }
        }
    }
    unsafe { CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam) }
}