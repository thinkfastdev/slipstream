package com.slipstream.android.ui

import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.slipstream.android.nativebridge.AutoTuneReport
import com.slipstream.android.nativebridge.EngineConfig
import com.slipstream.android.nativebridge.NativeEngine
import com.slipstream.android.nativebridge.StatusPayload
import com.slipstream.android.vpn.SlipstreamVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class InstalledAppItem(
    val packageName: String,
    val label: String,
)

data class SlipstreamUiState(
    val status: StatusPayload = StatusPayload(),
    val language: AppLanguage = AppLanguage.SYSTEM,
    val vpnRunning: Boolean = false,
    val proxyOnlyMode: Boolean = false,
    val ipv6Active: Boolean = false,
    val socksPort: Int = 0,
    val autoTuneRunning: Boolean = false,
    val autoTuneReport: AutoTuneReport? = null,
    val installedApps: List<InstalledAppItem> = emptyList(),
    val appsLoaded: Boolean = false,
    val excludedAppsDirty: Boolean = false,
    val privateDnsMode: String = "off",
    val snackbarMessage: String? = null,
)

class SlipstreamViewModel(application: Application) : AndroidViewModel(application) {

    private val _uiState = MutableStateFlow(
        SlipstreamUiState(language = AppLanguage.load(application))
    )
    val uiState: StateFlow<SlipstreamUiState> = _uiState.asStateFlow()

    private val strings: AppStrings
        get() = stringsFor(_uiState.value.language)

    init {
        NativeEngine.ensureInitialized(application.filesDir.absolutePath)
        refreshOnce()
        observeVpnState()
        startStatusPolling()
    }

    fun setLanguage(lang: AppLanguage) {
        AppLanguage.save(getApplication(), lang)
        _uiState.value = _uiState.value.copy(language = lang)
    }

    fun toggleLanguageQuick() {
        val next = if (_uiState.value.language.resolveIsTurkish()) AppLanguage.EN else AppLanguage.TR
        setLanguage(next)
    }

    private fun observeVpnState() {
        viewModelScope.launch {
            SlipstreamVpnService.isRunningFlow.collect { running ->
                _uiState.value = _uiState.value.copy(
                    vpnRunning = running,
                    proxyOnlyMode = SlipstreamVpnService.proxyOnlyFlow.value,
                    ipv6Active = SlipstreamVpnService.ipv6ActiveFlow.value,
                    socksPort = SlipstreamVpnService.socksPortFlow.value,
                )
                refreshOnce()
            }
        }
    }

    private fun startStatusPolling() {
        viewModelScope.launch(Dispatchers.IO) {
            while (isActive) {
                val payload = NativeEngine.getStatus()
                val dnsMode = detectPrivateDnsMode()
                val running = SlipstreamVpnService.isRunningFlow.value || payload.running
                _uiState.value = _uiState.value.copy(
                    status = payload,
                    vpnRunning = running,
                    proxyOnlyMode = SlipstreamVpnService.proxyOnlyFlow.value,
                    ipv6Active = SlipstreamVpnService.ipv6ActiveFlow.value,
                    socksPort = if (payload.socksPort > 0) payload.socksPort else SlipstreamVpnService.socksPortFlow.value,
                    privateDnsMode = dnsMode,
                )
                delay(1000)
            }
        }
    }

    private fun detectPrivateDnsMode(): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return "off"
        return runCatching {
            Settings.Global.getString(
                getApplication<Application>().contentResolver,
                "private_dns_mode",
            ) ?: "opportunistic"
        }.getOrDefault("opportunistic")
    }

    fun refreshOnce() {
        viewModelScope.launch(Dispatchers.IO) {
            val payload = NativeEngine.getStatus()
            _uiState.value = _uiState.value.copy(
                status = payload,
                vpnRunning = SlipstreamVpnService.isRunningFlow.value || payload.running,
                privateDnsMode = detectPrivateDnsMode(),
            )
        }
    }

    fun loadInstalledAppsIfNeeded() {
        if (_uiState.value.appsLoaded) return
        viewModelScope.launch(Dispatchers.IO) {
            val app = getApplication<Application>()
            val pm = app.packageManager
            val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(launcherIntent, 0)
            }
            val items = resolved
                .mapNotNull { info ->
                    val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
                    if (pkg == app.packageName) return@mapNotNull null
                    val label = info.loadLabel(pm).toString().takeIf { it.isNotBlank() } ?: pkg
                    InstalledAppItem(packageName = pkg, label = label)
                }
                .distinctBy { it.packageName }
                .sortedBy { it.label.lowercase() }

            _uiState.value = _uiState.value.copy(
                installedApps = items,
                appsLoaded = true,
            )
        }
    }

    fun applyPreset(preset: String) {
        viewModelScope.launch(Dispatchers.IO) {
            NativeEngine.nativeApplyPreset(preset)
            val payload = NativeEngine.getStatus()
            _uiState.value = _uiState.value.copy(
                status = payload,
                snackbarMessage = strings.snackPresetApplied,
            )
        }
    }

    fun updateConfig(transform: (EngineConfig) -> EngineConfig) {
        viewModelScope.launch(Dispatchers.IO) {
            val updated = transform(_uiState.value.status.config)
            NativeEngine.nativeUpdateConfigJson(updated.toJsonString())
            val payload = NativeEngine.getStatus()
            _uiState.value = _uiState.value.copy(status = payload)
        }
    }

    fun toggleExcludedApp(packageName: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val cfg = _uiState.value.status.config
            val next = cfg.excludedApps.toMutableList()
            if (next.contains(packageName)) {
                next.remove(packageName)
            } else {
                next.add(packageName)
            }
            NativeEngine.nativeUpdateConfigJson(cfg.copy(excludedApps = next).toJsonString())
            val payload = NativeEngine.getStatus()
            _uiState.value = _uiState.value.copy(
                status = payload,
                excludedAppsDirty = _uiState.value.vpnRunning,
            )
        }
    }

    fun applyExcludedAppsAndRestartTunnel() {
        SlipstreamVpnService.restartIfRunning(getApplication())
        _uiState.value = _uiState.value.copy(
            excludedAppsDirty = false,
            snackbarMessage = strings.snackAppsApplied,
        )
    }

    fun addWhitelist(domain: String) {
        val clean = domain.trim()
        if (clean.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            NativeEngine.nativeAddWhitelist(clean)
            val payload = NativeEngine.getStatus()
            _uiState.value = _uiState.value.copy(
                status = payload,
                snackbarMessage = strings.snackWhitelisted(clean),
            )
        }
    }

    fun removeWhitelist(domain: String) {
        viewModelScope.launch(Dispatchers.IO) {
            NativeEngine.nativeRemoveWhitelist(domain)
            _uiState.value = _uiState.value.copy(status = NativeEngine.getStatus())
        }
    }

    fun addBypass(domain: String, strategy: String = "") {
        val clean = domain.trim()
        if (clean.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            NativeEngine.nativeAddBypass(clean, strategy)
            val payload = NativeEngine.getStatus()
            _uiState.value = _uiState.value.copy(
                status = payload,
                snackbarMessage = strings.snackBypassAdded(clean),
            )
        }
    }

    fun removeLearned(domain: String) {
        viewModelScope.launch(Dispatchers.IO) {
            NativeEngine.nativeRemoveLearned(domain)
            _uiState.value = _uiState.value.copy(status = NativeEngine.getStatus())
        }
    }

    fun clearLearned() {
        viewModelScope.launch(Dispatchers.IO) {
            NativeEngine.nativeClearLearned()
            _uiState.value = _uiState.value.copy(
                status = NativeEngine.getStatus(),
                snackbarMessage = strings.snackLearnedCleared,
            )
        }
    }

    fun flushDns() {
        viewModelScope.launch(Dispatchers.IO) {
            NativeEngine.nativeFlushDns()
            _uiState.value = _uiState.value.copy(
                status = NativeEngine.getStatus(),
                snackbarMessage = strings.snackDnsFlushed,
            )
        }
    }

    fun runAutoTune(testDomain: String = "discord.com") {
        if (_uiState.value.autoTuneRunning) return
        _uiState.value = _uiState.value.copy(autoTuneRunning = true, autoTuneReport = null)
        viewModelScope.launch {
            val report = withContext(Dispatchers.IO) {
                NativeEngine.runAutoTune(testDomain.ifBlank { "discord.com" })
            }
            val payload = withContext(Dispatchers.IO) { NativeEngine.getStatus() }
            val msg = if (report?.selectedStrategy != null) {
                strings.snackAutoTuneSelected(strategyLabel(report.selectedStrategy))
            } else {
                strings.snackAutoTuneDone
            }
            _uiState.value = _uiState.value.copy(
                status = payload,
                autoTuneRunning = false,
                autoTuneReport = report,
                snackbarMessage = msg,
            )
        }
    }

    fun clearSnackbar() {
        _uiState.value = _uiState.value.copy(snackbarMessage = null)
    }

    companion object {
        fun strategyLabel(id: String): String = when (id) {
            "tls_record_split" -> "TLS Record Split"
            "sni_split" -> "SNI Split"
            "multi_split" -> "Multi Split"
            "oob_split" -> "OOB Urgent + Split"
            "disorder_ttl" -> "Disorder Low-TTL"
            else -> id
        }
    }
}
