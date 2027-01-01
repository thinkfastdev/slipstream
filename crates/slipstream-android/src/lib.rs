pub mod autotune;
pub mod socket_desync;
pub mod socks5_server;
pub mod state;

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use parking_lot::Mutex;
use tracing::{error, info, warn};

use slipstream_core::config::{AppConfig, DesyncStrategy, IspPreset};

use crate::autotune::run_android_auto_tune;
use crate::socks5_server::RunningSocks5Proxy;
use crate::state::{AndroidSharedState, SocketProtectFn};

struct GlobalEngine {
    rt: tokio::runtime::Runtime,
    state: Arc<AndroidSharedState>,
    running: Mutex<Option<RunningSocks5Proxy>>,
    protector: Mutex<Option<SocketProtectFn>>,
}

static ENGINE: OnceLock<GlobalEngine> = OnceLock::new();

fn init_android_logging() {
    #[cfg(target_os = "android")]
    {
        android_logger::init_once(
            android_logger::Config::default()
                .with_max_level(log::LevelFilter::Info)
                .with_tag("SlipstreamNative"),
        );
    }
}

fn jstring_to_rust(env: &mut JNIEnv, s: JString) -> String {
    if s.is_null() {
        return String::new();
    }
    env.get_string(&s)
        .map(|js| js.into())
        .unwrap_or_default()
}

fn rust_to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn make_jni_protector(vm: JavaVM, callback_ref: GlobalRef) -> SocketProtectFn {
    Arc::new(move |fd: i32| -> bool {
        let Ok(mut env) = vm.attach_current_thread_as_daemon() else {
            return false;
        };
        let res = env.call_method(
            callback_ref.as_obj(),
            "protect",
            "(I)Z",
            &[JValue::Int(fd)],
        );
        match res {
            Ok(v) => v.z().unwrap_or(false),
            Err(e) => {
                warn!("JNI protect({}) call failed: {}", fd, e);
                let _ = env.exception_clear();
                false
            }
        }
    })
}

fn parse_isp_preset(s: &str) -> IspPreset {
    match s.trim().to_ascii_lowercase().as_str() {
        "turk_telekom" | "turktelekom" => IspPreset::TurkTelekom,
        "superonline" => IspPreset::Superonline,
        "turk_net" | "turknet" => IspPreset::TurkNet,
        "vodafone_kablonet" | "vodafone" => IspPreset::VodafoneKablonet,
        "turkcell" => IspPreset::Turkcell,
        _ => IspPreset::Auto,
    }
}

fn parse_strategy(s: &str) -> Option<DesyncStrategy> {
    match s.trim().to_ascii_lowercase().as_str() {
        "tls_record_split" => Some(DesyncStrategy::TlsRecordSplit),
        "sni_split" => Some(DesyncStrategy::SniSplit),
        "multi_split" => Some(DesyncStrategy::MultiSplit),
        "oob_split" => Some(DesyncStrategy::OobSplit),
        "disorder_ttl" => Some(DesyncStrategy::DisorderTtl),
        "sni_disorder" => Some(DesyncStrategy::SniDisorder),
        "fake_ttl_disorder" => Some(DesyncStrategy::FakeTtlDisorder),
        "fake_ttl_split" => Some(DesyncStrategy::FakeTtlSplit),
        _ => None,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeInit(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jboolean {
    init_android_logging();
    let dir_str = jstring_to_rust(&mut env, data_dir);
    if dir_str.is_empty() {
        return JNI_FALSE;
    }

    if ENGINE.get().is_some() {
        return JNI_TRUE;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .thread_name("slipstream-android")
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            error!("Failed to build tokio runtime: {}", e);
            return JNI_FALSE;
        }
    };

    let state = match AndroidSharedState::new(PathBuf::from(&dir_str)) {
        Ok(s) => s,
        Err(e) => {
            error!(
                "Failed to initialize AndroidSharedState in {}: {}",
                dir_str, e
            );
            return JNI_FALSE;
        }
    };

    let _ = ENGINE.set(GlobalEngine {
        rt,
        state,
        running: Mutex::new(None),
        protector: Mutex::new(None),
    });

    info!("Slipstream Android native engine initialized in {}", dir_str);
    JNI_TRUE
}

/// Starts the local Slipstream SOCKS5 DPI engine on `127.0.0.1:<port>` (or ephemeral fallback).
/// Returns the actual bound port (> 0) on success, or 0 on failure.
#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeStartProxy(
    env: JNIEnv,
    _class: JClass,
    requested_port: jint,
    protector_obj: JObject,
) -> jint {
    let Some(eng) = ENGINE.get() else {
        error!("nativeStartProxy called before nativeInit");
        return 0;
    };

    let protector: Option<SocketProtectFn> = if !protector_obj.is_null() {
        match (env.get_java_vm(), env.new_global_ref(protector_obj)) {
            (Ok(vm), Ok(gref)) => Some(make_jni_protector(vm, gref)),
            _ => None,
        }
    } else {
        None
    };

    *eng.protector.lock() = protector.clone();

    let mut guard = eng.running.lock();
    if let Some(old) = guard.take() {
        old.stop();
    }

    let port_u16 = requested_port.clamp(0, 65535) as u16;
    match eng
        .rt
        .block_on(RunningSocks5Proxy::start(port_u16, eng.state.clone(), protector))
    {
        Ok(proxy) => {
            let actual = proxy.port() as jint;
            *guard = Some(proxy);
            actual
        }
        Err(e) => {
            error!("Failed to start Slipstream SOCKS5 proxy: {:#}", e);
            0
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeStopProxy(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Some(eng) = ENGINE.get() {
        if let Some(running) = eng.running.lock().take() {
            running.stop();
        }
        *eng.protector.lock() = None;
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeIsRunning(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    let running = ENGINE
        .get()
        .map(|e| e.state.running.load(Ordering::Relaxed))
        .unwrap_or(false);
    if running {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeGetStatusJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let json = match ENGINE.get() {
        Some(eng) => {
            serde_json::to_string(&eng.state.status_payload()).unwrap_or_else(|_| "{}".into())
        }
        None => "{}".into(),
    };
    rust_to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeSetEnabled(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
) {
    if let Some(eng) = ENGINE.get() {
        let on = enabled != JNI_FALSE;
        let mut cfg = eng.state.config.read().clone();
        cfg.enabled = on;
        eng.state.apply_updated_config(cfg);
        eng.state.push_event(
            "system",
            "Slipstream",
            if on {
                "DPI bypass enabled"
            } else {
                "DPI bypass paused (passthrough)"
            },
        );
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeApplyPreset(
    mut env: JNIEnv,
    _class: JClass,
    preset: JString,
) {
    let name = jstring_to_rust(&mut env, preset);
    if let Some(eng) = ENGINE.get() {
        eng.state.apply_preset(parse_isp_preset(&name));
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeUpdateConfigJson(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) -> jboolean {
    let raw = jstring_to_rust(&mut env, config_json);
    let Some(eng) = ENGINE.get() else {
        return JNI_FALSE;
    };
    match serde_json::from_str::<AppConfig>(&raw) {
        Ok(cfg) => {
            eng.state.apply_updated_config(cfg);
            eng.state.push_event("system", "config", "Settings saved");
            JNI_TRUE
        }
        Err(e) => {
            warn!("Invalid config JSON from Android UI: {}", e);
            JNI_FALSE
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeAddWhitelist(
    mut env: JNIEnv,
    _class: JClass,
    domain: JString,
) -> jboolean {
    let dom = jstring_to_rust(&mut env, domain);
    let ok = ENGINE
        .get()
        .map(|e| e.state.add_whitelist(&dom))
        .unwrap_or(false);
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeRemoveWhitelist(
    mut env: JNIEnv,
    _class: JClass,
    domain: JString,
) -> jboolean {
    let dom = jstring_to_rust(&mut env, domain);
    let ok = ENGINE
        .get()
        .map(|e| e.state.remove_whitelist(&dom))
        .unwrap_or(false);
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeAddBypass(
    mut env: JNIEnv,
    _class: JClass,
    domain: JString,
    strategy: JString,
) -> jboolean {
    let dom = jstring_to_rust(&mut env, domain);
    let strat_str = jstring_to_rust(&mut env, strategy);
    let strat = parse_strategy(&strat_str);
    let ok = ENGINE
        .get()
        .map(|e| e.state.add_bypass(&dom, strat))
        .unwrap_or(false);
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeRemoveLearned(
    mut env: JNIEnv,
    _class: JClass,
    domain: JString,
) -> jboolean {
    let dom = jstring_to_rust(&mut env, domain);
    let ok = ENGINE
        .get()
        .map(|e| e.state.domains.remove_learned(&dom))
        .unwrap_or(false);
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeClearLearned(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Some(eng) = ENGINE.get() {
        eng.state.domains.clear_learned();
        eng.state
            .push_event("system", "Auto-Hostlist", "Cleared learned rules");
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeFlushDns(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Some(eng) = ENGINE.get() {
        eng.state.dns.clear_cache();
        eng.state.ip_to_domain.clear();
        eng.state.push_event("dns", "cache", "Cleared DoH cache");
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeOnNetworkChanged(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Some(eng) = ENGINE.get() {
        eng.state.on_network_changed();
        let st = eng.state.clone();
        eng.rt.spawn(async move {
            if let Some((winner, ms)) = st.dns.select_fastest_working().await {
                st.push_event(
                    "dns",
                    &winner.name,
                    format!("Re-locked fastest DoH: {} ({} ms)", winner.label, ms),
                );
            }
        });
    }
}

#[no_mangle]
pub extern "system" fn Java_com_slipstream_android_nativebridge_NativeEngine_nativeRunAutoTuneJson(
    mut env: JNIEnv,
    _class: JClass,
    test_domain: JString,
) -> jstring {
    let dom = jstring_to_rust(&mut env, test_domain);
    let Some(eng) = ENGINE.get() else {
        return rust_to_jstring(&mut env, "{}");
    };

    let prot = eng.protector.lock().clone();
    let domain_opt = (!dom.trim().is_empty()).then_some(dom);
    let report = eng
        .rt
        .block_on(run_android_auto_tune(eng.state.clone(), prot, domain_opt));
    let json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
    rust_to_jstring(&mut env, &json)
}
