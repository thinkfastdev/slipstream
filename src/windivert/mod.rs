pub mod ffi;

use std::ffi::{c_void, CString};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};

use self::ffi::{
    Handle, WinDivertAddress, WinDivertApi, INVALID_HANDLE_VALUE, WINDIVERT_LAYER_NETWORK,
    WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
    WINDIVERT_SHUTDOWN_BOTH,
};

pub struct WinDivertHandle {
    api: Arc<WinDivertApi>,
    handle: Handle,
}

// SAFETY: WinDivert handles are kernel handles safe to send across threads and share for send/shutdown.
unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

impl WinDivertHandle {
    pub fn open(api: Arc<WinDivertApi>, filter: &str, priority: i16, flags: u64) -> Result<Self> {
        let c_filter = CString::new(filter).context("Invalid WinDivert filter string")?;
        let handle = unsafe {
            (api.open)(
                c_filter.as_ptr(),
                WINDIVERT_LAYER_NETWORK,
                priority,
                flags,
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            bail!(
                "WinDivertOpen failed (OS error: {}). Run as Administrator and ensure WinDivert64.sys is next to WinDivert.dll",
                err
            );
        }

        // Generous queue sizes to prevent packet drops under heavy load (games/downloads).
        unsafe {
            (api.set_param)(handle, WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
            (api.set_param)(handle, WINDIVERT_PARAM_QUEUE_TIME, 4000);
            (api.set_param)(handle, WINDIVERT_PARAM_QUEUE_SIZE, 33_554_432);
        }

        Ok(Self { api, handle })
    }

    pub fn recv(&self, buf: &mut [u8]) -> Result<(usize, WinDivertAddress)> {
        let mut recv_len: u32 = 0;
        let mut addr = WinDivertAddress::default();
        let ok = unsafe {
            (self.api.recv)(
                self.handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            bail!("WinDivertRecv failed: {}", err);
        }
        Ok((recv_len as usize, addr))
    }

    pub fn send(&self, packet: &[u8], addr: &WinDivertAddress) -> Result<usize> {
        let mut send_len: u32 = 0;
        let ok = unsafe {
            (self.api.send)(
                self.handle,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut send_len,
                addr,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            bail!("WinDivertSend failed: {}", err);
        }
        Ok(send_len as usize)
    }

    #[allow(dead_code)]
    pub fn calc_checksums(&self, packet: &mut [u8], addr: &mut WinDivertAddress, flags: u64) -> bool {
        unsafe {
            (self.api.calc_checksums)(
                packet.as_mut_ptr() as *mut c_void,
                packet.len() as u32,
                addr,
                flags,
            ) != 0
        }
    }

    pub fn shutdown(&self) {
        unsafe {
            (self.api.shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
        }
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        unsafe {
            (self.api.shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
            (self.api.close)(self.handle);
        }
    }
}

/// Locate WinDivert.dll in executable directory, `./runtime`, or working directory.
pub fn locate_windivert_dll() -> Result<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("WinDivert.dll"));
            candidates.push(dir.join("runtime").join("WinDivert.dll"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("runtime").join("WinDivert.dll"));
        candidates.push(cwd.join("WinDivert.dll"));
    }

    for candidate in &candidates {
        if candidate.is_file() {
            ensure_sys_adjacent(candidate)?;
            return Ok(candidate.clone());
        }
    }

    bail!(
        "WinDivert.dll not found. Run `powershell -ExecutionPolicy Bypass -File .\\scripts\\fetch-windivert.ps1` first. Checked: {:?}",
        candidates
    )
}

fn ensure_sys_adjacent(dll_path: &Path) -> Result<()> {
    let sys = dll_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("WinDivert64.sys");
    if !sys.is_file() {
        bail!(
            "WinDivert64.sys must sit next to WinDivert.dll (expected at {})",
            sys.display()
        );
    }
    Ok(())
}
