use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::autotune::{run_auto_tune, AutoTuneReport};
use crate::config::{AppConfig, DesyncStrategy, IspPreset, LearnedRule};
use crate::engine::{LiveEvent, MetricsSnapshot, SharedState};
use crate::system::{
    detect_conflicting_dpi_processes, flush_windows_dns_cache, is_autostart_enabled,
    set_autostart_enabled,
};

const INDEX_HTML: &str = include_str!("assets/index.html");

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    metrics: MetricsSnapshot,
    config: AppConfig,
    learned: Vec<LearnedRule>,
    events: Vec<LiveEvent>,
    conflicts: Vec<String>,
    autostart: bool,
}

#[derive(Deserialize)]
struct DomainActionReq {
    domain: String,
    strategy: Option<DesyncStrategy>,
}

#[derive(Deserialize)]
struct AutoTuneReq {
    domain: Option<String>,
}

#[derive(Deserialize)]
struct ToggleReq {
    enabled: bool,
}

#[derive(Deserialize)]
struct PresetReq {
    preset: IspPreset,
}

pub async fn start_dashboard_server(state: Arc<SharedState>) -> anyhow::Result<()> {
    let addr = state.config.read().dashboard_addr.clone();

    let app = Router::new()
        .route("/", get(index))
        .route("/api/status", get(get_status))
        .route("/api/toggle", post(toggle_engine))
        .route("/api/autostart", post(toggle_autostart))
        .route("/api/preset", post(apply_preset))
        .route("/api/config", post(update_config))
        .route("/api/whitelist", post(add_whitelist))
        .route("/api/whitelist/remove", post(remove_whitelist))
        .route("/api/bypass", post(add_bypass))
        .route("/api/learned/remove", post(remove_learned))
        .route("/api/dns/flush", post(flush_dns))
        .route("/api/autotune", post(trigger_autotune))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!("Slipstream Dashboard listening on http://{}", addr);
    axum::serve(listener, app).await?;
    Ok(())
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn get_status(State(state): State<Arc<SharedState>>) -> Json<StatusResponse> {
    let metrics = state.metrics_snapshot();
    let config = state.config.read().clone();
    let learned = state.domains.snapshot_learned();
    let events: Vec<LiveEvent> = state.recent_events.lock().iter().rev().cloned().collect();
    let conflicts = detect_conflicting_dpi_processes();
    let autostart = is_autostart_enabled();

    Json(StatusResponse {
        version: env!("CARGO_PKG_VERSION"),
        metrics,
        config,
        learned,
        events,
        conflicts,
        autostart,
    })
}

async fn toggle_engine(
    State(state): State<Arc<SharedState>>,
    Json(req): Json<ToggleReq>,
) -> impl IntoResponse {
    let mut cfg = state.config.read().clone();
    cfg.enabled = req.enabled;
    state.apply_updated_config(cfg);
    state.push_event(
        "system",
        "Slipstream",
        if req.enabled {
            "Engine enabled"
        } else {
            "Engine paused (all traffic passing through)"
        },
    );
    StatusCode::OK
}

async fn toggle_autostart(
    State(state): State<Arc<SharedState>>,
    Json(req): Json<ToggleReq>,
) -> impl IntoResponse {
    match set_autostart_enabled(req.enabled) {
        Ok(()) => {
            state.push_event(
                "system",
                "autostart",
                if req.enabled {
                    "Windows logon autostart enabled"
                } else {
                    "Windows logon autostart disabled"
                },
            );
            StatusCode::OK
        }
        Err(e) => {
            state.push_event("system", "autostart", format!("Error: {}", e));
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

async fn apply_preset(
    State(state): State<Arc<SharedState>>,
    Json(req): Json<PresetReq>,
) -> impl IntoResponse {
    let mut cfg = state.config.read().clone();
    cfg.apply_isp_preset(req.preset);
    let label = format!("{:?}", req.preset);
    state.apply_updated_config(cfg);
    std::thread::spawn(flush_windows_dns_cache);
    state.push_event("system", "ISP Preset", format!("Profile applied: {}", label));
    StatusCode::OK
}

async fn update_config(
    State(state): State<Arc<SharedState>>,
    Json(new_cfg): Json<AppConfig>,
) -> impl IntoResponse {
    state.apply_updated_config(new_cfg);
    state.push_event("system", "config", "Settings saved");
    StatusCode::OK
}

async fn add_whitelist(
    State(state): State<Arc<SharedState>>,
    Json(req): Json<DomainActionReq>,
) -> impl IntoResponse {
    let domain = crate::engine::domain::normalize_raw(&req.domain);
    if domain.is_empty() {
        return StatusCode::BAD_REQUEST;
    }
    let mut cfg = state.config.read().clone();
    cfg.manual_bypass.retain(|d| d != &domain);
    if !cfg.whitelist.iter().any(|d| d == &domain) {
        cfg.whitelist.push(domain.clone());
    }
    state.domains.add_to_whitelist(&domain);
    state.apply_updated_config(cfg);
    state.push_event("whitelist", &domain, "Added to whitelist (untouched)");
    StatusCode::OK
}

async fn remove_whitelist(
    State(state): State<Arc<SharedState>>,
    Json(req): Json<DomainActionReq>,
) -> impl IntoResponse {
    let domain = crate::engine::domain::normalize_raw(&req.domain);
    let mut cfg = state.config.read().clone();
    cfg.whitelist.retain(|d| d != &domain);
    state.apply_updated_config(cfg);
    StatusCode::OK
}

async fn add_bypass(
    State(state): State<Arc<SharedState>>,
    Json(req): Json<DomainActionReq>,
) -> impl IntoResponse {
    let domain = crate::engine::domain::normalize_raw(&req.domain);
    if domain.is_empty() {
        return StatusCode::BAD_REQUEST;
    }
    let mut cfg = state.config.read().clone();
    cfg.whitelist.retain(|d| d != &domain);
    let strat = req.strategy.unwrap_or(cfg.default_strategy);
    state.domains.set_domain_strategy(&domain, strat);
    state.apply_updated_config(cfg);
    state.push_event(
        "bypass",
        &domain,
        format!("Manual bypass added: {}", strat.label()),
    );
    StatusCode::OK
}

async fn remove_learned(
    State(state): State<Arc<SharedState>>,
    Json(req): Json<DomainActionReq>,
) -> impl IntoResponse {
    state.domains.remove_learned(&req.domain);
    StatusCode::OK
}

async fn flush_dns(State(state): State<Arc<SharedState>>) -> impl IntoResponse {
    state.dns.clear_cache();
    std::thread::spawn(flush_windows_dns_cache);
    state.push_event("dns", "cache", "Cleared Slipstream & Windows DNS cache");
    StatusCode::OK
}

async fn trigger_autotune(
    State(state): State<Arc<SharedState>>,
    Json(req): Json<AutoTuneReq>,
) -> Json<AutoTuneReport> {
    let report = run_auto_tune(state, req.domain).await;
    Json(report)
}
