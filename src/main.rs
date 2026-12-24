#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autotune;
mod config;
mod dns;
mod engine;
mod packet;
mod system;
mod ui;
mod windivert;

use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::Arc;

use anyhow::Result;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

use crate::config::{app_data_paths, AppConfig};
use crate::engine::{RunningEngine, SharedState};
use crate::system::{
    acquire_single_instance, detect_conflicting_dpi_processes, is_elevated, open_url_in_browser,
    relaunch_as_admin,
};
use crate::windivert::ffi::WinDivertApi;
use crate::windivert::locate_windivert_dll;

fn show_error_dialog(title: &str, message: &str) {
    let t: Vec<u16> = OsStr::new(title)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let m: Vec<u16> = OsStr::new(message)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        MessageBoxW(null_mut(), m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

fn init_logging(no_tray: bool, log_path: &Path) {
    if no_tray {
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    if no_tray {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    } else if let Ok(file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)
    {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter(filter)
            .with_writer(Arc::new(file))
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let no_tray = raw_args.iter().any(|a| a == "--no-tray");
    let silent = raw_args.iter().any(|a| a == "--silent" || a == "--no-ui");
    let (config_path, rules_path, log_path) = app_data_paths();

    // 1. Single-instance check BEFORE UAC: if Slipstream is already running and the user
    //    double-clicks Slipstream.exe again, immediately open the live dashboard without UAC!
    let _instance_guard = match acquire_single_instance() {
        Some(g) => g,
        None => {
            if !silent {
                let addr = AppConfig::load_or_create(&config_path)
                    .map(|c| c.dashboard_addr)
                    .unwrap_or_else(|_| "127.0.0.1:17777".into());
                open_url_in_browser(&format!("http://{}", addr));
            }
            return;
        }
    };

    // 2. Automatic UAC elevation on normal double-click so anyone can just run Slipstream.exe.
    if !is_elevated() {
        // Release mutex before elevated child acquires it.
        drop(_instance_guard);
        if relaunch_as_admin(&raw_args) {
            return;
        }
        show_error_dialog(
            "Slipstream: Administrator Permission Required",
            "Slipstream needs Windows Administrator privileges to load the WinDivert network driver.\n\
             Please run Slipstream.exe again and approve the UAC prompt.",
        );
        std::process::exit(1);
    }

    init_logging(no_tray, &log_path);

    // Open dashboard automatically on manual double-click; stay quiet in tray on `--silent` boot.
    let open_ui = !silent;

    if let Err(e) = run(no_tray, open_ui, config_path, rules_path) {
        error!("Fatal error: {:#}", e);
        if !no_tray {
            show_error_dialog("Slipstream Startup Error", &format!("{:#}", e));
        }
        std::process::exit(1);
    }
}

fn run(
    no_tray: bool,
    open_ui: bool,
    config_path: std::path::PathBuf,
    rules_path: std::path::PathBuf,
) -> Result<()> {
    info!("Slipstream v{} starting...", env!("CARGO_PKG_VERSION"));

    let conflicts = detect_conflicting_dpi_processes();
    if !conflicts.is_empty() {
        warn!(
            "Conflicting DPI tool(s) detected running: {:?}. Close them for clean results.",
            conflicts
        );
    }

    let cfg = AppConfig::load_or_create(&config_path)?;
    let dashboard_url = format!("http://{}", cfg.dashboard_addr);

    let dll_path = locate_windivert_dll()?;
    info!("Loading WinDivert from {}", dll_path.display());
    let api = Arc::new(WinDivertApi::load(&dll_path)?);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("slipstream-async")
        .build()?;

    let state = SharedState::new(cfg, config_path, rules_path)?;
    let engine = Arc::new(RunningEngine::start(api, state.clone(), rt.handle().clone())?);

    // Clear stale ISP-poisoned DNS entries from Windows cache right after engine starts.
    std::thread::spawn(crate::system::flush_windows_dns_cache);

    {
        let s = state.clone();
        rt.spawn(async move {
            if let Err(e) = ui::server::start_dashboard_server(s).await {
                error!("Dashboard server error: {}", e);
            }
        });
    }

    info!("Slipstream Dashboard available at {}", dashboard_url);
    if open_ui {
        // Give axum a brief moment to bind before opening the browser tab.
        std::thread::sleep(std::time::Duration::from_millis(250));
        open_url_in_browser(&dashboard_url);
    }

    {
        let eng = engine.clone();
        rt.spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                info!("Ctrl+C received — stopping WinDivert cleanly...");
                eng.stop();
                std::process::exit(0);
            }
        });
    }

    if no_tray {
        info!("Running in headless (--no-tray) mode. Press Ctrl+C to exit cleanly.");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            if state.shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
        }
    } else {
        let eng = engine.clone();
        let on_exit = Arc::new(move || {
            eng.stop();
        });
        if let Err(e) = ui::tray::run_tray_loop(state.clone(), on_exit) {
            warn!(
                "Tray UI unavailable ({}), keeping engine alive in background",
                e
            );
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    }

    engine.stop();
    Ok(())
}
