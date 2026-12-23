#![allow(dead_code)]
use std::ffi::{c_char, c_void};
use std::path::Path;

use anyhow::{Context, Result};
use libloading::{Library, Symbol};

pub type Handle = *mut c_void;
pub const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

pub const WINDIVERT_LAYER_NETWORK: u32 = 0;

pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;

pub const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;

pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 3;

pub const WINDIVERT_HELPER_NO_TCP_CHECKSUM: u64 = 8;

/// Exact C ABI layout of `WINDIVERT_ADDRESS` from WinDivert 2.2.2 `windivert.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub flags: u32,
    pub reserved2: u32,
    pub data: [u8; 64],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            flags: 0,
            reserved2: 0,
            data: [0u8; 64],
        }
    }
}

impl WinDivertAddress {
    #[inline]
    pub fn is_outbound(&self) -> bool {
        (self.flags & (1 << 17)) != 0
    }

    #[inline]
    pub fn set_outbound(&mut self, outbound: bool) {
        if outbound {
            self.flags |= 1 << 17;
        } else {
            self.flags &= !(1 << 17);
        }
    }

    #[inline]
    pub fn is_loopback(&self) -> bool {
        (self.flags & (1 << 18)) != 0
    }

    #[inline]
    pub fn set_impostor(&mut self, impostor: bool) {
        if impostor {
            self.flags |= 1 << 19;
        } else {
            self.flags &= !(1 << 19);
        }
    }

    #[inline]
    pub fn is_ipv6(&self) -> bool {
        (self.flags & (1 << 20)) != 0
    }

    #[inline]
    pub fn set_ip_checksum(&mut self, valid: bool) {
        if valid {
            self.flags |= 1 << 21;
        } else {
            self.flags &= !(1 << 21);
        }
    }

    #[inline]
    pub fn set_tcp_checksum(&mut self, valid: bool) {
        if valid {
            self.flags |= 1 << 22;
        } else {
            self.flags &= !(1 << 22);
        }
    }

    #[inline]
    pub fn set_udp_checksum(&mut self, valid: bool) {
        if valid {
            self.flags |= 1 << 23;
        } else {
            self.flags &= !(1 << 23);
        }
    }

    #[inline]
    pub fn if_idx(&self) -> u32 {
        u32::from_ne_bytes([self.data[0], self.data[1], self.data[2], self.data[3]])
    }

    #[inline]
    pub fn sub_if_idx(&self) -> u32 {
        u32::from_ne_bytes([self.data[4], self.data[5], self.data[6], self.data[7]])
    }
}

pub type FnWinDivertOpen =
    unsafe extern "system" fn(filter: *const c_char, layer: u32, priority: i16, flags: u64) -> Handle;

pub type FnWinDivertRecv = unsafe extern "system" fn(
    handle: Handle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut WinDivertAddress,
) -> i32;

pub type FnWinDivertSend = unsafe extern "system" fn(
    handle: Handle,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    addr: *const WinDivertAddress,
) -> i32;

pub type FnWinDivertShutdown = unsafe extern "system" fn(handle: Handle, how: u32) -> i32;
pub type FnWinDivertClose = unsafe extern "system" fn(handle: Handle) -> i32;
pub type FnWinDivertSetParam =
    unsafe extern "system" fn(handle: Handle, param: u32, value: u64) -> i32;

pub type FnWinDivertHelperCalcChecksums = unsafe extern "system" fn(
    packet: *mut c_void,
    packet_len: u32,
    addr: *mut WinDivertAddress,
    flags: u64,
) -> i32;

pub struct WinDivertApi {
    _lib: Library,
    pub open: FnWinDivertOpen,
    pub recv: FnWinDivertRecv,
    pub send: FnWinDivertSend,
    pub shutdown: FnWinDivertShutdown,
    pub close: FnWinDivertClose,
    pub set_param: FnWinDivertSetParam,
    pub calc_checksums: FnWinDivertHelperCalcChecksums,
}

// SAFETY: WinDivert DLL function pointers are process-wide and thread-safe.
unsafe impl Send for WinDivertApi {}
unsafe impl Sync for WinDivertApi {}

impl WinDivertApi {
    pub fn load<P: AsRef<Path>>(dll_path: P) -> Result<Self> {
        let path = dll_path.as_ref();
        unsafe {
            let lib = Library::new(path)
                .with_context(|| format!("Failed to load WinDivert DLL from {}", path.display()))?;

            let open: Symbol<FnWinDivertOpen> = lib.get(b"WinDivertOpen\0")?;
            let recv: Symbol<FnWinDivertRecv> = lib.get(b"WinDivertRecv\0")?;
            let send: Symbol<FnWinDivertSend> = lib.get(b"WinDivertSend\0")?;
            let shutdown: Symbol<FnWinDivertShutdown> = lib.get(b"WinDivertShutdown\0")?;
            let close: Symbol<FnWinDivertClose> = lib.get(b"WinDivertClose\0")?;
            let set_param: Symbol<FnWinDivertSetParam> = lib.get(b"WinDivertSetParam\0")?;
            let calc_checksums: Symbol<FnWinDivertHelperCalcChecksums> =
                lib.get(b"WinDivertHelperCalcChecksums\0")?;

            let open = *open;
            let recv = *recv;
            let send = *send;
            let shutdown = *shutdown;
            let close = *close;
            let set_param = *set_param;
            let calc_checksums = *calc_checksums;

            Ok(Self {
                _lib: lib,
                open,
                recv,
                send,
                shutdown,
                close,
                set_param,
                calc_checksums,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn windivert_address_layout_matches_c_abi() {
        assert_eq!(size_of::<WinDivertAddress>(), 80);
        assert_eq!(align_of::<WinDivertAddress>(), 8);

        let mut addr = WinDivertAddress::default();
        assert!(!addr.is_outbound());
        addr.set_outbound(true);
        assert!(addr.is_outbound());
        addr.set_outbound(false);
        assert!(!addr.is_outbound());
    }
}
