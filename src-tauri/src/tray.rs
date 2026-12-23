//! System tray companion with live Lane 3 recording/pause/consent status,
//! dynamic status indicator icon (Red = Recording, Amber = Paused,
//! Neutral = Not recording), recent hosts, and Quit.
//!
//! The indicator ALWAYS reflects the actual recorder state reported to Lane 3.
//! It never displays "Recording" merely because DeskVNC is open.

use lane3_core::{Lane3StatusSnapshot, TrayIndicatorState};
use parking_lot::Mutex;
use tauri::image::Image;
use tauri::menu::{Menu, MenuBuilder, MenuItemBuilder};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, Wry};

use crate::commands::lane3::{self, Lane3State};
use crate::i18n::tr;
use crate::state::AppState;

const MAX_RECENT: usize = 5;

/// Last rendered tray state, so periodic monitor ticks do not rebuild the
/// native Windows popup menu unless something visible actually changed.
#[derive(PartialEq, Eq)]
struct TraySignature {
    tray_state: TrayIndicatorState,
    tray_label: String,
    tray_reason: String,
    paused: bool,
    can_resume: bool,
    desktop: String,
    browser: String,
}

static LAST_SIG: Mutex<Option<TraySignature>> = Mutex::new(None);

fn signature_of(snap: &Lane3StatusSnapshot) -> TraySignature {
    TraySignature {
        tray_state: snap.tray_state,
        tray_label: snap.tray_label.clone(),
        tray_reason: snap.tray_reason.clone(),
        paused: snap.pause.paused,
        can_resume: snap.pause.paused && snap.consent.as_ref().is_some_and(|c| c.valid),
        desktop: snap.desktop_recorder.state.as_str().to_string(),
        browser: snap.browser_recorder.state.as_str().to_string(),
    }
}

pub fn install(app: &AppHandle) -> tauri::Result<()> {
    let snap = current_snapshot(app);
    let menu = build_menu(app, snap.as_ref())?;
    let mut tray = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .show_menu_on_left_click(true)
        .tooltip(tooltip_for(snap.as_ref()))
        .on_menu_event(|app, event| handle_tray_event(app, event.id().as_ref()));

    if let Some(st) = snap.as_ref().map(|s| s.tray_state) {
        tray = tray.icon(build_status_icon(st));
    } else if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

/// Update tray icon, tooltip, and menu whenever visible Lane 3 state changes.
pub fn update_lane3(app: &AppHandle, snap: &Lane3StatusSnapshot) -> tauri::Result<()> {
    let sig = signature_of(snap);
    {
        let mut last = LAST_SIG.lock();
        if last.as_ref() == Some(&sig) {
            return Ok(());
        }
        *last = Some(sig);
    }
    if let Some(tray) = app.tray_by_id("main") {
        tray.set_icon(Some(build_status_icon(snap.tray_state)))?;
        tray.set_tooltip(Some(tooltip_for(Some(snap))))?;
        tray.set_menu(Some(build_menu(app, Some(snap))?))?;
    }
    Ok(())
}

/// The tray menu again, in the language now in use.
pub fn relabel(app: &AppHandle) -> tauri::Result<()> {
    if let Some(tray) = app.tray_by_id("main") {
        let snap = current_snapshot(app);
        tray.set_menu(Some(build_menu(app, snap.as_ref())?))?;
    }
    Ok(())
}

fn current_snapshot(app: &AppHandle) -> Option<Lane3StatusSnapshot> {
    let state = app.try_state::<Lane3State>()?;
    state.controller.snapshot().ok()
}

fn tooltip_for(snap: Option<&Lane3StatusSnapshot>) -> String {
    match snap {
        Some(s) => format!("DeskVNCViewer — {} ({})", s.tray_label, s.tray_reason),
        None => "DeskVNCViewer — Not recording".to_string(),
    }
}

/// Render a crisp 32x32 RGBA circular status indicator (Red / Amber / Neutral).
fn build_status_icon(state: TrayIndicatorState) -> Image<'static> {
    let (r, g, b): (u8, u8, u8) = match state {
        TrayIndicatorState::Recording => (220, 53, 47), // Red
        TrayIndicatorState::Paused => (227, 161, 60),   // Amber
        TrayIndicatorState::NotRecording => (135, 142, 155), // Neutral slate
    };
    const SIZE: u32 = 32;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
    let center = (SIZE as f32 - 1.0) / 2.0;
    let outer_r = 13.0f32;
    let inner_r = 10.5f32;
    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let d = (dx * dx + dy * dy).sqrt();
            let idx = ((y * SIZE + x) * 4) as usize;
            if d <= inner_r {
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 255;
            } else if d <= outer_r {
                // Dark crisp ring for contrast on both light and dark Windows taskbars.
                rgba[idx] = 24;
                rgba[idx + 1] = 28;
                rgba[idx + 2] = 36;
                rgba[idx + 3] = 235;
            } else if d <= outer_r + 1.0 {
                let alpha = ((outer_r + 1.0 - d).clamp(0.0, 1.0) * 180.0) as u8;
                rgba[idx] = 24;
                rgba[idx + 1] = 28;
                rgba[idx + 2] = 36;
                rgba[idx + 3] = alpha;
            }
        }
    }
    Image::new_owned(rgba, SIZE, SIZE)
}

fn build_menu(app: &AppHandle, snap: Option<&Lane3StatusSnapshot>) -> tauri::Result<Menu<Wry>> {
    let mut builder = MenuBuilder::new(app);

    if let Some(s) = snap {
        let dot = match s.tray_state {
            TrayIndicatorState::Recording => "●",
            TrayIndicatorState::Paused => "◐",
            TrayIndicatorState::NotRecording => "○",
        };
        let status_line = format!("{dot} {} — {}", s.tray_label, s.tray_reason);
        builder = builder.item(
            &MenuItemBuilder::with_id("tray:status", status_line)
                .enabled(false)
                .build(app)?,
        );
        let rec_line = format!(
            "Desktop: {}  |  Browser: {}",
            s.desktop_recorder.state.as_str(),
            s.browser_recorder.state.as_str()
        );
        builder = builder.item(
            &MenuItemBuilder::with_id("tray:recorders", rec_line)
                .enabled(false)
                .build(app)?,
        );
        builder = builder.separator();

        let can_resume = s.pause.paused && s.consent.as_ref().is_some_and(|c| c.valid);
        builder = builder
            .item(
                &MenuItemBuilder::with_id("tray:pause20", "Pause recording (20 min)")
                    .enabled(!s.pause.paused)
                    .build(app)?,
            )
            .item(
                &MenuItemBuilder::with_id("tray:resume", "Resume recording")
                    .enabled(can_resume)
                    .build(app)?,
            )
            .separator();
    }

    builder = builder
        .item(&MenuItemBuilder::with_id("tray:open", tr("Open DeskVNCViewer")).build(app)?)
        .item(&MenuItemBuilder::with_id("tray:consent", "Open Consent & Worker").build(app)?);

    let recent = recent_hosts(app);
    if !recent.is_empty() {
        builder = builder.separator();
        for (host_id, name) in &recent {
            builder = builder
                .item(&MenuItemBuilder::with_id(format!("tray:host:{host_id}"), name).build(app)?);
        }
    }
    builder
        .separator()
        .item(&MenuItemBuilder::with_id("tray:quit", tr("Quit DeskVNCViewer")).build(app)?)
        .build()
}

fn handle_tray_event(app: &AppHandle, id: &str) {
    match id {
        "tray:open" => show_main(app),
        "tray:consent" => {
            show_main(app);
            let _ = app.emit_to("main", "tray://lane3", serde_json::json!({}));
        }
        "tray:pause20" => {
            if let Some(state) = app.try_state::<Lane3State>() {
                let actor = state.controller.current_worker();
                match state.controller.pause(
                    actor.as_ref(),
                    Some("Paused from system tray".into()),
                    Some(20),
                ) {
                    Ok(_) => {
                        lane3::sync_ui_and_tray(app);
                    }
                    Err(e) => {
                        tracing::warn!("tray pause failed: {e}");
                    }
                }
            }
        }
        "tray:resume" => {
            if let Some(state) = app.try_state::<Lane3State>() {
                if let Some(actor) = state.controller.current_worker() {
                    if let Err(e) = state.controller.resume(&actor) {
                        tracing::warn!("tray resume refused: {e}");
                        show_main(app);
                        let _ = app.emit_to("main", "tray://lane3", serde_json::json!({}));
                    }
                    lane3::sync_ui_and_tray(app);
                } else {
                    show_main(app);
                    let _ = app.emit_to("main", "tray://lane3", serde_json::json!({}));
                }
            }
        }
        "tray:quit" => {
            if let Some(state) = app.try_state::<Lane3State>() {
                state.controller.fail_closed_shutdown();
            }
            app.exit(0);
        }
        host_item if host_item.starts_with("tray:host:") => {
            let host_id = &host_item["tray:host:".len()..];
            show_main(app);
            let _ = app.emit_to(
                "main",
                "tray://connect",
                serde_json::json!({ "hostId": host_id }),
            );
        }
        _ => {}
    }
}

fn show_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Best effort: most recently connected saved hosts, newest first.
fn recent_hosts(app: &AppHandle) -> Vec<(String, String)> {
    let Some(state) = app.try_state::<AppState>() else {
        return Vec::new();
    };
    match state.store.list_hosts() {
        Ok(mut hosts) => {
            hosts.sort_by_key(|h| std::cmp::Reverse(h.last_connected));
            hosts
                .into_iter()
                .filter(|h| h.last_connected.is_some())
                .take(MAX_RECENT)
                .map(|h| (h.id, h.friendly_name))
                .collect()
        }
        Err(e) => {
            tracing::warn!("could not list hosts for tray menu: {e}");
            Vec::new()
        }
    }
}
