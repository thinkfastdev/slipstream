package com.slipstream.android.nativebridge

import org.json.JSONArray
import org.json.JSONObject

fun interface SocketProtector {
    fun protect(fd: Int): Boolean
}

data class MetricsSnapshot(
    val enabled: Boolean = true,
    val passthroughCount: Long = 0,
    val bypassedCount: Long = 0,
    val quicDroppedCount: Long = 0,
    val autoLearnedCount: Long = 0,
    val learnedDomainsTotal: Int = 0,
    val dnsDohCount: Long = 0,
    val dnsCacheHits: Long = 0,
    val transparentRetries: Long = 0,
    val activeFlows: Int = 0,
)

data class EngineConfig(
    val enabled: Boolean = true,
    val bypassMode: String = "universal",
    val ispPreset: String = "auto",
    val autoHostlist: Boolean = true,
    val selectiveQuicDrop: Boolean = true,
    val dohEnabled: Boolean = true,
    val dohProvider: String = "cloudflare",
    val defaultStrategy: String = "tls_record_split",
    val fakeTtl: Int = 4,
    val autoTtl: Boolean = false,
    val dashboardAddr: String = "127.0.0.1:17777",
    val useStarterList: Boolean = true,
    val whitelist: List<String> = emptyList(),
    val manualBypass: List<String> = emptyList(),
    val excludedApps: List<String> = emptyList(),
    val blockDotPort853: Boolean = true,
    val configVersion: Int = 3,
) {
    fun toJsonString(): String = JSONObject().apply {
        put("enabled", enabled)
        put("bypass_mode", bypassMode)
        put("isp_preset", ispPreset)
        put("auto_hostlist", autoHostlist)
        put("selective_quic_drop", selectiveQuicDrop)
        put("doh_enabled", dohEnabled)
        put("doh_provider", dohProvider)
        put("default_strategy", defaultStrategy)
        put("fake_ttl", fakeTtl.coerceIn(2, 16))
        put("auto_ttl", autoTtl)
        put("dashboard_addr", dashboardAddr)
        put("use_starter_list", useStarterList)
        put("whitelist", JSONArray(whitelist))
        put("manual_bypass", JSONArray(manualBypass))
        put("excluded_apps", JSONArray(excludedApps))
        put("block_dot_port_853", blockDotPort853)
        put("config_version", configVersion)
    }.toString()
}

data class LearnedRule(
    val domain: String,
    val strategy: String,
    val reason: String,
    val hits: Long,
    val failures: Int,
)

data class LiveEvent(
    val timestamp: String,
    val kind: String,
    val domain: String,
    val detail: String,
)

data class StatusPayload(
    val version: String = "1.2.1",
    val running: Boolean = false,
    val socksPort: Int = 0,
    val activeDoh: String = "cloudflare",
    val metrics: MetricsSnapshot = MetricsSnapshot(),
    val config: EngineConfig = EngineConfig(),
    val learned: List<LearnedRule> = emptyList(),
    val events: List<LiveEvent> = emptyList(),
)

data class DohProbeResult(
    val name: String,
    val label: String,
    val success: Boolean,
    val latencyMs: Long?,
)

data class StrategyProbeResult(
    val strategy: String,
    val label: String,
    val ttlUsed: Int?,
    val success: Boolean,
    val latencyMs: Long?,
    val detail: String,
)

data class AutoTuneReport(
    val testDomain: String,
    val selectedDoh: String?,
    val selectedStrategy: String?,
    val selectedTtl: Int?,
    val normalSiteOk: Boolean,
    val normalSiteMs: Long?,
    val dohProbes: List<DohProbeResult>,
    val probes: List<StrategyProbeResult>,
)

object NativeEngine {
    @Volatile
    private var initialized = false

    init {
        System.loadLibrary("slipstream_android")
    }

    @JvmStatic
    external fun nativeInit(dataDir: String): Boolean

    @JvmStatic
    external fun nativeStartProxy(requestedPort: Int, protector: SocketProtector?): Int

    @JvmStatic
    external fun nativeStopProxy()

    @JvmStatic
    external fun nativeIsRunning(): Boolean

    @JvmStatic
    external fun nativeGetStatusJson(): String

    @JvmStatic
    external fun nativeSetEnabled(enabled: Boolean)

    @JvmStatic
    external fun nativeApplyPreset(preset: String)

    @JvmStatic
    external fun nativeUpdateConfigJson(configJson: String): Boolean

    @JvmStatic
    external fun nativeAddWhitelist(domain: String): Boolean

    @JvmStatic
    external fun nativeRemoveWhitelist(domain: String): Boolean

    @JvmStatic
    external fun nativeAddBypass(domain: String, strategy: String): Boolean

    @JvmStatic
    external fun nativeRemoveLearned(domain: String): Boolean

    @JvmStatic
    external fun nativeClearLearned()

    @JvmStatic
    external fun nativeFlushDns()

    @JvmStatic
    external fun nativeOnNetworkChanged()

    @JvmStatic
    external fun nativeRunAutoTuneJson(testDomain: String): String

    fun ensureInitialized(dataDir: String): Boolean {
        if (initialized) return true
        synchronized(this) {
            if (!initialized) {
                initialized = nativeInit(dataDir)
            }
            return initialized
        }
    }

    fun getStatus(): StatusPayload {
        val raw = runCatching { nativeGetStatusJson() }.getOrDefault("{}")
        return parseStatus(raw)
    }

    fun runAutoTune(testDomain: String): AutoTuneReport? {
        val raw = runCatching { nativeRunAutoTuneJson(testDomain) }.getOrNull() ?: return null
        return parseAutoTune(raw)
    }

    private fun parseStringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "")
                if (s.isNotBlank()) add(s)
            }
        }
    }

    private fun parseStatus(raw: String): StatusPayload {
        val root = runCatching { JSONObject(raw) }.getOrNull() ?: return StatusPayload()
        val m = root.optJSONObject("metrics")
        val metrics = if (m != null) {
            MetricsSnapshot(
                enabled = m.optBoolean("enabled", true),
                passthroughCount = m.optLong("passthrough_count", 0),
                bypassedCount = m.optLong("bypassed_count", 0),
                quicDroppedCount = m.optLong("quic_dropped_count", 0),
                autoLearnedCount = m.optLong("auto_learned_count", 0),
                learnedDomainsTotal = m.optInt("learned_domains_total", 0),
                dnsDohCount = m.optLong("dns_doh_count", 0),
                dnsCacheHits = m.optLong("dns_cache_hits", 0),
                transparentRetries = m.optLong("transparent_retries", 0),
                activeFlows = m.optInt("active_flows", 0),
            )
        } else {
            MetricsSnapshot()
        }

        val c = root.optJSONObject("config")
        val config = if (c != null) {
            EngineConfig(
                enabled = c.optBoolean("enabled", true),
                bypassMode = c.optString("bypass_mode", "universal"),
                ispPreset = c.optString("isp_preset", "auto"),
                autoHostlist = c.optBoolean("auto_hostlist", true),
                selectiveQuicDrop = c.optBoolean("selective_quic_drop", true),
                dohEnabled = c.optBoolean("doh_enabled", true),
                dohProvider = c.optString("doh_provider", "cloudflare"),
                defaultStrategy = c.optString("default_strategy", "tls_record_split"),
                fakeTtl = c.optInt("fake_ttl", 4),
                autoTtl = c.optBoolean("auto_ttl", false),
                dashboardAddr = c.optString("dashboard_addr", "127.0.0.1:17777"),
                useStarterList = c.optBoolean("use_starter_list", true),
                whitelist = parseStringList(c.optJSONArray("whitelist")),
                manualBypass = parseStringList(c.optJSONArray("manual_bypass")),
                excludedApps = parseStringList(c.optJSONArray("excluded_apps")),
                blockDotPort853 = c.optBoolean("block_dot_port_853", false),
                configVersion = c.optInt("config_version", 2),
            )
        } else {
            EngineConfig()
        }

        val learnedArr = root.optJSONArray("learned")
        val learned = buildList {
            if (learnedArr != null) {
                for (i in 0 until learnedArr.length()) {
                    val o = learnedArr.optJSONObject(i) ?: continue
                    add(
                        LearnedRule(
                            domain = o.optString("domain", ""),
                            strategy = o.optString("strategy", ""),
                            reason = o.optString("reason", ""),
                            hits = o.optLong("hits", 0),
                            failures = o.optInt("failures", 0),
                        )
                    )
                }
            }
        }

        val eventsArr = root.optJSONArray("events")
        val events = buildList {
            if (eventsArr != null) {
                for (i in 0 until eventsArr.length()) {
                    val o = eventsArr.optJSONObject(i) ?: continue
                    add(
                        LiveEvent(
                            timestamp = o.optString("timestamp", ""),
                            kind = o.optString("kind", ""),
                            domain = o.optString("domain", ""),
                            detail = o.optString("detail", ""),
                        )
                    )
                }
            }
        }

        return StatusPayload(
            version = root.optString("version", "1.2.1"),
            running = root.optBoolean("running", false),
            socksPort = root.optInt("socks_port", 0),
            activeDoh = root.optString("active_doh", config.dohProvider),
            metrics = metrics,
            config = config,
            learned = learned,
            events = events,
        )
    }

    private fun parseAutoTune(raw: String): AutoTuneReport? {
        val root = runCatching { JSONObject(raw) }.getOrNull() ?: return null
        if (!root.has("test_domain")) return null

        val dohArr = root.optJSONArray("doh_probes")
        val dohProbes = buildList {
            if (dohArr != null) {
                for (i in 0 until dohArr.length()) {
                    val o = dohArr.optJSONObject(i) ?: continue
                    add(
                        DohProbeResult(
                            name = o.optString("name", ""),
                            label = o.optString("label", ""),
                            success = o.optBoolean("success", false),
                            latencyMs = if (o.isNull("latency_ms")) null else o.optLong("latency_ms"),
                        )
                    )
                }
            }
        }

        val probesArr = root.optJSONArray("probes")
        val probes = buildList {
            if (probesArr != null) {
                for (i in 0 until probesArr.length()) {
                    val o = probesArr.optJSONObject(i) ?: continue
                    add(
                        StrategyProbeResult(
                            strategy = o.optString("strategy", ""),
                            label = o.optString("label", ""),
                            ttlUsed = if (o.isNull("ttl_used")) null else o.optInt("ttl_used"),
                            success = o.optBoolean("success", false),
                            latencyMs = if (o.isNull("latency_ms")) null else o.optLong("latency_ms"),
                            detail = o.optString("detail", ""),
                        )
                    )
                }
            }
        }

        return AutoTuneReport(
            testDomain = root.optString("test_domain", "discord.com"),
            selectedDoh = if (root.isNull("selected_doh")) null else root.optString("selected_doh"),
            selectedStrategy = if (root.isNull("selected_strategy")) null else root.optString("selected_strategy"),
            selectedTtl = if (root.isNull("selected_ttl")) null else root.optInt("selected_ttl"),
            normalSiteOk = root.optBoolean("normal_site_ok", false),
            normalSiteMs = if (root.isNull("normal_site_ms")) null else root.optLong("normal_site_ms"),
            dohProbes = dohProbes,
            probes = probes,
        )
    }
}
