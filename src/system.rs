use std::ffi::OsStr;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr::{null, null_mut};

use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const AUTOSTART_TASK_NAME: &str = "Slipstream";
const SINGLE_INSTANCE_MUTEX: &str = "Local\\SlipstreamDPI_SingleInstance_v1";

/// Known DPI / WinDivert tools that conflict if left running simultaneously with Slipstream.
const CONFLICTING_PROCESSES: &[&str] = &[
    "goodbyedpi.exe",
    "winws.exe",
    "vol2dpi.exe",
    "splitwire.exe",
    "spoofdpi.exe",
    "ciadpi.exe",
    "byedpi.exe",
    "nodpi.exe",
    "zapret.exe",
];

/// Holds the Windows named mutex for the lifetime of the primary Slipstream process.
pub struct SingleInstanceGuard {
    handle: HANDLE,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

/// Attempt to acquire the single-instance mutex.
/// Returns `Ok(Some(guard))` if we are the primary instance, or `Ok(None)` if another instance
/// is already running.
pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    let name: Vec<u16> = OsStr::new(SINGLE_INSTANCE_MUTEX)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let handle = CreateMutexW(null(), 0, name.as_ptr());
        if handle.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            return None;
        }
        Some(SingleInstanceGuard { handle })
    }
}

/// Returns true if the current process is running with Windows Administrator privileges.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Relaunch the current executable with Administrator privileges (Windows UAC prompt).
/// Returns `true` if elevation was initiated, `false` if the user cancelled UAC.
pub fn relaunch_as_admin(args: &[String]) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb: Vec<u16> = OsStr::new("runas")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let params_str = args
        .iter()
        .map(|a| {
            if a.contains(' ') {
                format!("\"{}\"", a)
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let params: Vec<u16> = OsStr::new(&params_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let work_dir = exe
        .parent()
        .map(|p| p.as_os_str().to_os_string())
        .unwrap_or_default();
    let dir_wide: Vec<u16> = work_dir
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let res = ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            if params_str.is_empty() {
                null()
            } else {
                params.as_ptr()
            },
            dir_wide.as_ptr(),
            SW_SHOWNORMAL,
        );
        (res as isize) > 32
    }
}

/// Scan running Windows processes for other DPI bypass tools that could conflict with WinDivert.
pub fn detect_conflicting_dpi_processes() -> Vec<String> {
    let mut found = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return found;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if CONFLICTING_PROCESSES.iter().any(|&p| name == p) && !found.contains(&name) {
                    found.push(name);
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    found
}

/// Open a URL in the user's default Windows browser.
pub fn open_url_in_browser(url: &str) {
    let op: Vec<u16> = OsStr::new("open")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let target: Vec<u16> = OsStr::new(url)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        ShellExecuteW(
            null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        );
    }
}

/// Flush Windows DNS Client resolver cache silently so stale ISP-poisoned records
/// (from before Slipstream started) are immediately cleared.
pub fn flush_windows_dns_cache() {
    let _ = Command::new("ipconfig.exe")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

/// Check if the `Slipstream` Task Scheduler autostart task is currently registered.
pub fn is_autostart_enabled() -> bool {
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", AUTOSTART_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Enable or disable silent elevated Windows logon autostart via Task Scheduler.
pub fn set_autostart_enabled(enable: bool) -> Result<()> {
    if !enable {
        let out = Command::new("schtasks.exe")
            .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.to_ascii_lowercase().contains("cannot find") {
                bail!("Could not remove autostart task: {}", err.trim());
            }
        }
        return Ok(());
    }

    let exe = std::env::current_exe()?;
    let work_dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());

    let exe_str = exe.to_string_lossy().replace('\'', "''");
    let dir_str = work_dir.to_string_lossy().replace('\'', "''");

    let ps = format!(
        "$u = [Security.Principal.WindowsIdentity]::GetCurrent().Name; \
         $a = New-ScheduledTaskAction -Execute '{exe}' -Argument '--silent' -WorkingDirectory '{dir}'; \
         $t = New-ScheduledTaskTrigger -AtLogOn -User $u; \
         $p = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest; \
         $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries \
              -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew \
              -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); \
         Register-ScheduledTask -TaskName '{name}' -Description 'Slipstream - Zero-Touch Adaptive DPI Bypass' \
              -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null",
        exe = exe_str,
        dir = dir_str,
        name = AUTOSTART_TASK_NAME
    );

    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;

    if !out.status.success() {
        bail!(
            "Could not register autostart task: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}
