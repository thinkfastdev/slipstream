use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
};

use crate::engine::SharedState;
use crate::system::open_url_in_browser;

/// Generate a crisp 32x32 RGBA Slipstream icon matching `assets/slipstream.ico`.
fn generate_tray_icon(active: bool) -> Result<Icon> {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let cx = (size as f32 - 1.0) / 2.0;
    let cy = cx;

    for y in 0..size {
        for x in 0..size {
            let nx = (x as f32 - cx) / (size as f32 / 2.0);
            let ny = (y as f32 - cy) / (size as f32 / 2.0);
            let dist = (nx.abs().powi(4) + ny.abs().powi(4)).powf(0.25);
            let idx = (y * size + x) * 4;
            if dist <= 0.92 {
                let t = ((nx + ny + 1.6) / 3.2).clamp(0.0, 1.0);
                let (mut r, mut g, mut b) = if active {
                    (
                        (6.0 + 10.0 * (1.0 - t)) as u8,
                        (182.0 + 3.0 * (1.0 - t)) as u8,
                        (212.0 * t + 129.0 * (1.0 - t)) as u8,
                    )
                } else {
                    (100u8, 116u8, 139u8)
                };

                let u1 = ((ny + 0.18) + 0.42 * nx).abs() < 0.14 && (-0.48..=0.36).contains(&nx);
                let u2 = ((ny - 0.18) + 0.42 * nx).abs() < 0.14 && (-0.36..=0.48).contains(&nx);
                let u3 = (ny - 0.85 * nx).abs() < 0.12 && (-0.22..=0.22).contains(&nx);
                if u1 || u2 || u3 {
                    r = 255;
                    g = 255;
                    b = 255;
                }
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 255;
            }
        }
    }

    Ok(Icon::from_rgba(rgba, size as u32, size as u32)?)
}

/// Runs the Windows System Tray event loop on the calling UI thread until the user clicks Exit.
pub fn run_tray_loop(state: Arc<SharedState>, on_exit: Arc<dyn Fn() + Send + Sync>) -> Result<()> {
    let menu = Menu::new();
    let item_open = MenuItem::new("Open Slipstream Dashboard", true, None);
    let item_toggle = MenuItem::new("Pause / Resume", true, None);
    let item_exit = MenuItem::new("Exit (Clean Shutdown)", true, None);

    menu.append(&item_open)?;
    menu.append(&item_toggle)?;
    menu.append(&PredefinedMenuItem::separator())?;
    menu.append(&item_exit)?;

    let active_icon = generate_tray_icon(true)?;
    let paused_icon = generate_tray_icon(false)?;
    let mut last_enabled = state.enabled.load(Ordering::Relaxed);

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(if last_enabled {
            "Slipstream: Active (Zero-Touch DPI Bypass)"
        } else {
            "Slipstream: Paused"
        })
        .with_icon(if last_enabled {
            active_icon.clone()
        } else {
            paused_icon.clone()
        })
        .build()?;

    let open_id = item_open.id().clone();
    let toggle_id = item_toggle.id().clone();
    let exit_id = item_exit.id().clone();
    let dashboard_url = format!("http://{}", state.config.read().dashboard_addr);
    let rx = MenuEvent::receiver();

    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while !state.shutdown.load(Ordering::Relaxed) {
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            while let Ok(ev) = rx.try_recv() {
                if ev.id == open_id {
                    open_url_in_browser(&dashboard_url);
                } else if ev.id == toggle_id {
                    let next = !state.enabled.load(Ordering::Relaxed);
                    let mut cfg = state.config.read().clone();
                    cfg.enabled = next;
                    state.apply_updated_config(cfg);
                } else if ev.id == exit_id {
                    on_exit();
                    return Ok(());
                }
            }

            let cur_enabled = state.enabled.load(Ordering::Relaxed);
            if cur_enabled != last_enabled {
                last_enabled = cur_enabled;
                let _ = tray.set_icon(Some(if cur_enabled {
                    active_icon.clone()
                } else {
                    paused_icon.clone()
                }));
                let _ = tray.set_tooltip(Some(if cur_enabled {
                    "Slipstream: Active (Zero-Touch DPI Bypass)"
                } else {
                    "Slipstream: Paused"
                }));
            }

            std::thread::sleep(Duration::from_millis(40));
        }
    }

    Ok(())
}
