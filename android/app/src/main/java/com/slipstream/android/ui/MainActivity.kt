package com.slipstream.android.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Rule
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.slipstream.android.R
import com.slipstream.android.nativebridge.AutoTuneReport
import com.slipstream.android.nativebridge.LiveEvent
import com.slipstream.android.ui.theme.SlipstreamTheme
import com.slipstream.android.vpn.SlipstreamVpnService
import kotlin.math.roundToInt

class MainActivity : ComponentActivity() {

    private val viewModel: SlipstreamViewModel by viewModels()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            SlipstreamVpnService.start(this)
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        proceedStartVpn()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        if (intent?.getBooleanExtra(EXTRA_AUTO_CONNECT, false) == true) {
            requestStartVpn()
        }

        setContent {
            SlipstreamTheme {
                val state by viewModel.uiState.collectAsStateWithLifecycle()
                SlipstreamApp(
                    state = state,
                    viewModel = viewModel,
                    onToggleVpn = {
                        if (state.vpnRunning) {
                            SlipstreamVpnService.stop(this)
                        } else {
                            requestStartVpn()
                        }
                    },
                    onStartProxyOnly = {
                        if (state.vpnRunning && state.proxyOnlyMode) {
                            SlipstreamVpnService.stop(this)
                        } else {
                            SlipstreamVpnService.startProxyOnly(this)
                        }
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.getBooleanExtra(EXTRA_AUTO_CONNECT, false)) {
            requestStartVpn()
        }
    }

    private fun requestStartVpn() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        proceedStartVpn()
    }

    private fun proceedStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            SlipstreamVpnService.start(this)
        }
    }

    companion object {
        const val EXTRA_AUTO_CONNECT = "extra_auto_connect"
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SlipstreamApp(
    state: SlipstreamUiState,
    viewModel: SlipstreamViewModel,
    onToggleVpn: () -> Unit,
    onStartProxyOnly: () -> Unit,
) {
    val s = remember(state.language) { stringsFor(state.language) }
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.clearSnackbar()
    }

    LaunchedEffect(selectedTab) {
        if (selectedTab == 2) {
            viewModel.loadInstalledAppsIfNeeded()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(32.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .background(MaterialTheme.colorScheme.primary),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                painter = painterResource(R.drawable.ic_slipstream_tile),
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(
                                text = "Slipstream",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "v${state.status.version} • ${s.subtitle}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                actions = {
                    TextButton(onClick = { viewModel.toggleLanguageQuick() }) {
                        Text(
                            text = if (s.isTurkish) "TR" else "EN",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    IconButton(onClick = { viewModel.flushDns() }) {
                        Icon(
                            imageVector = Icons.Outlined.Refresh,
                            contentDescription = s.flushDnsDesc,
                        )
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Outlined.Shield, contentDescription = null) },
                    label = { Text(s.tabStatus) },
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.AutoMirrored.Outlined.Rule, contentDescription = null) },
                    label = { Text(s.tabRules) },
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Outlined.Apps, contentDescription = null) },
                    label = { Text(s.tabApps) },
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Outlined.Tune, contentDescription = null) },
                    label = { Text(s.tabSettings) },
                )
            }
        },
    ) { innerPadding ->
        when (selectedTab) {
            0 -> DashboardTab(innerPadding, state, s, viewModel, onToggleVpn)
            1 -> RulesTab(innerPadding, state, s, viewModel)
            2 -> AppsTab(innerPadding, state, s, viewModel)
            3 -> SettingsTab(innerPadding, state, s, viewModel, onStartProxyOnly)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DashboardTab(
    innerPadding: PaddingValues,
    state: SlipstreamUiState,
    s: AppStrings,
    viewModel: SlipstreamViewModel,
    onToggleVpn: () -> Unit,
) {
    val cfg = state.status.config
    val metrics = state.status.metrics
    val haptics = LocalHapticFeedback.current
    var testDomain by rememberSaveable { mutableStateOf("discord.com") }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(innerPadding)
            .imePadding(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Hero Connect Card
        item {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (state.vpnRunning) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        MaterialTheme.colorScheme.surface
                    },
                ),
                shape = RoundedCornerShape(16.dp),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = if (state.vpnRunning) {
                                if (state.proxyOnlyMode) s.statusProxyActive(state.socksPort)
                                else s.statusActive
                            } else {
                                s.statusDisconnected
                            },
                            style = MaterialTheme.typography.headlineSmall,
                            fontWeight = FontWeight.Bold,
                            color = if (state.vpnRunning) {
                                MaterialTheme.colorScheme.onPrimaryContainer
                            } else {
                                MaterialTheme.colorScheme.onSurface
                            },
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = if (state.vpnRunning) {
                                val netTag = if (state.ipv6Active) "IPv4+IPv6" else "IPv4"
                                "${SlipstreamViewModel.strategyLabel(cfg.defaultStrategy)} • DoH (${state.status.activeDoh}) • $netTag"
                            } else {
                                s.statusIdleDesc
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (state.vpnRunning) {
                                MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.85f)
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                    }

                    Button(
                        onClick = {
                            haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                            onToggleVpn()
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp),
                        colors = if (state.vpnRunning) {
                            ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.surface,
                                contentColor = MaterialTheme.colorScheme.onSurface,
                            )
                        } else {
                            ButtonDefaults.buttonColors()
                        },
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.PowerSettingsNew,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (state.vpnRunning) s.btnStop else s.btnStart,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }

        if (state.privateDnsMode == "hostname") {
            item {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant,
                    ),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.ErrorOutline,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = s.privateDnsNotice,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        // 2x2 Metrics Grid
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    MetricCard(
                        title = s.metricBypassed,
                        value = metrics.bypassedCount.toString(),
                        subtitle = s.metricActiveFlows(metrics.activeFlows),
                        modifier = Modifier.weight(1f),
                    )
                    MetricCard(
                        title = s.metricDohQueries,
                        value = (metrics.dnsDohCount + metrics.dnsCacheHits).toString(),
                        subtitle = s.metricCacheHits(metrics.dnsCacheHits),
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    MetricCard(
                        title = s.metricQuicDropped,
                        value = metrics.quicDroppedCount.toString(),
                        subtitle = s.metricQuicSub,
                        modifier = Modifier.weight(1f),
                    )
                    MetricCard(
                        title = s.metricRetriesLearned,
                        value = "${metrics.transparentRetries} / ${metrics.learnedDomainsTotal}",
                        subtitle = s.metricAutoHostlistActive,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        // ISP Presets
        item {
            SectionCard(title = s.ispPresetTitle) {
                val presets = listOf(
                    "auto" to s.presetAuto,
                    "turk_telekom" to "Türk Telekom",
                    "turkcell" to "Turkcell",
                    "superonline" to "Superonline",
                    "turk_net" to "TurkNet",
                    "vodafone_kablonet" to "Vodafone / Kablonet",
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    presets.forEach { (id, label) ->
                        FilterChip(
                            selected = cfg.ispPreset == id,
                            onClick = { viewModel.applyPreset(id) },
                            label = { Text(label) },
                        )
                    }
                }
            }
        }

        // Auto-Tune Card
        item {
            SectionCard(title = s.autoTuneTitle) {
                Text(
                    text = s.autoTuneDesc,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = testDomain,
                        onValueChange = { testDomain = it },
                        label = { Text(s.testDomainLabel) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = { viewModel.runAutoTune(testDomain) },
                        enabled = !state.autoTuneRunning,
                        modifier = Modifier.height(54.dp),
                    ) {
                        if (state.autoTuneRunning) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                        } else {
                            Icon(Icons.Outlined.Speed, contentDescription = null)
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (state.autoTuneRunning) s.btnTesting else s.btnTest)
                    }
                }

                state.autoTuneReport?.let { report ->
                    Spacer(Modifier.height(12.dp))
                    AutoTuneResultView(report, s)
                }
            }
        }
    }
}

@Composable
private fun AutoTuneResultView(report: AutoTuneReport, s: AppStrings) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        HorizontalDivider()
        Text(
            text = s.dohLatencies,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
        )
        report.dohProbes.forEach { d ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(d.label, style = MaterialTheme.typography.bodySmall)
                Text(
                    text = if (d.success) "${d.latencyMs} ms" else s.unreachable,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (d.success) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                    fontWeight = FontWeight.Medium,
                )
            }
        }

        if (report.probes.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Text(
                text = s.strategyTests(report.testDomain),
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
            )
            report.probes.forEach { p ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(
                            imageVector = if (p.success) Icons.Outlined.CheckCircle else Icons.Outlined.ErrorOutline,
                            contentDescription = null,
                            tint = if (p.success) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = p.label,
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Text(
                        text = p.detail,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun RulesTab(
    innerPadding: PaddingValues,
    state: SlipstreamUiState,
    s: AppStrings,
    viewModel: SlipstreamViewModel,
) {
    val cfg = state.status.config
    var domainInput by rememberSaveable { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(innerPadding)
            .imePadding(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SectionCard(title = s.modeTitle) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = cfg.bypassMode == "selective",
                        onClick = { viewModel.updateConfig { it.copy(bypassMode = "selective") } },
                        label = { Text(s.modeSelective) },
                        modifier = Modifier.weight(1f),
                    )
                    FilterChip(
                        selected = cfg.bypassMode == "universal",
                        onClick = { viewModel.updateConfig { it.copy(bypassMode = "universal") } },
                        label = { Text(s.modeUniversal) },
                        modifier = Modifier.weight(1f),
                    )
                }
                Text(
                    text = if (cfg.bypassMode == "universal") s.modeUniversalDesc else s.modeSelectiveDesc,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        item {
            SectionCard(title = s.quickRuleTitle) {
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = { domainInput = it },
                    label = { Text(s.quickRuleHint) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = {
                            viewModel.addBypass(domainInput)
                            domainInput = ""
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(s.btnForceBypass)
                    }
                    OutlinedButton(
                        onClick = {
                            viewModel.addWhitelist(domainInput)
                            domainInput = ""
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(s.btnWhitelist)
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = s.learnedTitle(state.status.learned.size),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                if (state.status.learned.isNotEmpty()) {
                    TextButton(onClick = { viewModel.clearLearned() }) {
                        Text(s.btnClear)
                    }
                }
            }
        }

        if (state.status.learned.isEmpty()) {
            item {
                Text(
                    text = s.learnedEmpty,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            items(state.status.learned, key = { it.domain }) { rule ->
                Card(shape = RoundedCornerShape(10.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = rule.domain,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                text = "${SlipstreamViewModel.strategyLabel(rule.strategy)} • ${rule.reason} • ${s.hitsLabel(rule.hits)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        IconButton(onClick = { viewModel.removeLearned(rule.domain) }) {
                            Icon(Icons.Outlined.DeleteOutline, contentDescription = s.removeDesc)
                        }
                    }
                }
            }
        }

        item {
            Spacer(Modifier.height(4.dp))
            Text(
                text = s.whitelistTitle(cfg.whitelist.size),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
        }

        items(cfg.whitelist, key = { "wl_$it" }) { dom ->
            Card(shape = RoundedCornerShape(10.dp)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = dom,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = { viewModel.removeWhitelist(dom) }) {
                        Icon(Icons.Outlined.DeleteOutline, contentDescription = s.removeDesc)
                    }
                }
            }
        }
    }
}

@Composable
private fun AppsTab(
    innerPadding: PaddingValues,
    state: SlipstreamUiState,
    s: AppStrings,
    viewModel: SlipstreamViewModel,
) {
    var search by rememberSaveable { mutableStateOf("") }
    val excludedSet = remember(state.status.config.excludedApps) {
        state.status.config.excludedApps.toSet()
    }
    val filteredApps = remember(state.installedApps, search, excludedSet) {
        val q = search.trim().lowercase()
        state.installedApps
            .filter {
                q.isEmpty() || it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q)
            }
            .sortedWith(
                compareByDescending<InstalledAppItem> { excludedSet.contains(it.packageName) }
                    .thenBy { it.label.lowercase() }
            )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(innerPadding)
            .imePadding()
            .padding(horizontal = 16.dp),
    ) {
        Spacer(Modifier.height(8.dp))
        Text(
            text = s.appsTitle,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
        )
        Text(
            text = s.appsDesc,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        if (state.excludedAppsDirty) {
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = { viewModel.applyExcludedAppsAndRestartTunnel() },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(s.btnApplyApps)
            }
        }

        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
            placeholder = { Text(s.searchAppsHint) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(8.dp))

        if (!state.appsLoaded) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(4.dp),
                contentPadding = PaddingValues(bottom = 16.dp),
            ) {
                items(filteredApps, key = { it.packageName }) { app ->
                    val checked = excludedSet.contains(app.packageName)
                    Surface(
                        onClick = { viewModel.toggleExcludedApp(app.packageName) },
                        shape = RoundedCornerShape(10.dp),
                        tonalElevation = if (checked) 2.dp else 0.dp,
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { viewModel.toggleExcludedApp(app.packageName) },
                            )
                            Spacer(Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = app.label,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = app.packageName,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SettingsTab(
    innerPadding: PaddingValues,
    state: SlipstreamUiState,
    s: AppStrings,
    viewModel: SlipstreamViewModel,
    onStartProxyOnly: () -> Unit,
) {
    val cfg = state.status.config

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(innerPadding),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SectionCard(title = s.languageTitle) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = state.language == AppLanguage.SYSTEM,
                        onClick = { viewModel.setLanguage(AppLanguage.SYSTEM) },
                        label = { Text(s.langSystem) },
                        modifier = Modifier.weight(1f),
                    )
                    FilterChip(
                        selected = state.language == AppLanguage.TR,
                        onClick = { viewModel.setLanguage(AppLanguage.TR) },
                        label = { Text(s.langTurkish) },
                        modifier = Modifier.weight(1f),
                    )
                    FilterChip(
                        selected = state.language == AppLanguage.EN,
                        onClick = { viewModel.setLanguage(AppLanguage.EN) },
                        label = { Text(s.langEnglish) },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        item {
            SectionCard(title = s.defaultStrategyTitle) {
                val strategies = listOf(
                    "tls_record_split" to "TLS Record Split",
                    "disorder_ttl" to "Disorder Low-TTL",
                    "oob_split" to "OOB Urgent",
                    "multi_split" to "Multi Split",
                    "sni_split" to "SNI Split",
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    strategies.forEach { (id, label) ->
                        FilterChip(
                            selected = cfg.defaultStrategy == id,
                            onClick = { viewModel.updateConfig { it.copy(defaultStrategy = id) } },
                            label = { Text(label) },
                        )
                    }
                }

                Spacer(Modifier.height(8.dp))
                Text(
                    text = s.disorderTtlLabel(cfg.fakeTtl),
                    style = MaterialTheme.typography.bodySmall,
                )
                @Suppress("DEPRECATION")
                Slider(
                    value = cfg.fakeTtl.toFloat(),
                    onValueChange = { v ->
                        viewModel.updateConfig { it.copy(fakeTtl = v.roundToInt().coerceIn(2, 10)) }
                    },
                    valueRange = 2f..10f,
                    steps = 7,
                )
            }
        }

        item {
            SectionCard(title = s.dohProviderTitle) {
                val providers = listOf(
                    "cloudflare" to "Cloudflare (1.1.1.1)",
                    "adguard" to "AdGuard (94.140.14.14)",
                    "quad9" to "Quad9 (9.9.9.9)",
                    "google" to "Google (8.8.8.8)",
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    providers.forEach { (id, label) ->
                        FilterChip(
                            selected = cfg.dohProvider == id,
                            onClick = { viewModel.updateConfig { it.copy(dohProvider = id) } },
                            label = { Text(label) },
                        )
                    }
                }
            }
        }

        item {
            SectionCard(title = s.engineOptionsTitle) {
                ToggleRow(
                    title = s.optAutoHostlist,
                    subtitle = s.optAutoHostlistSub,
                    checked = cfg.autoHostlist,
                    onCheckedChange = { v -> viewModel.updateConfig { it.copy(autoHostlist = v) } },
                )
                ToggleRow(
                    title = s.optQuicDrop,
                    subtitle = s.optQuicDropSub,
                    checked = cfg.selectiveQuicDrop,
                    onCheckedChange = { v -> viewModel.updateConfig { it.copy(selectiveQuicDrop = v) } },
                )
                ToggleRow(
                    title = s.optDoh,
                    subtitle = s.optDohSub,
                    checked = cfg.dohEnabled,
                    onCheckedChange = { v -> viewModel.updateConfig { it.copy(dohEnabled = v) } },
                )
                ToggleRow(
                    title = s.optBlockDot,
                    subtitle = s.optBlockDotSub,
                    checked = cfg.blockDotPort853,
                    onCheckedChange = { v -> viewModel.updateConfig { it.copy(blockDotPort853 = v) } },
                )
            }
        }

        item {
            SectionCard(title = s.proxyOnlyTitle) {
                Text(
                    text = s.proxyOnlyDesc,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(6.dp))
                OutlinedButton(
                    onClick = onStartProxyOnly,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        if (state.vpnRunning && state.proxyOnlyMode) s.btnStopProxyOnly
                        else s.btnStartProxyOnly
                    )
                }
            }
        }

        item {
            Text(
                text = s.liveEventsTitle(state.status.events.size),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
        }

        if (state.status.events.isEmpty()) {
            item {
                Text(
                    text = s.noEvents,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            items(state.status.events.take(40)) { ev ->
                EventRow(ev)
            }
        }
    }
}

@Composable
private fun MetricCard(
    title: String,
    value: String,
    subtitle: String,
    modifier: Modifier = Modifier,
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = value,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun SectionCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            content()
        }
    }
}

@Composable
private fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Text(
                subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(8.dp))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun EventRow(ev: LiveEvent) {
    val badgeColor = when (ev.kind) {
        "bypass" -> MaterialTheme.colorScheme.primary
        "auto_learn", "escalate" -> MaterialTheme.colorScheme.tertiary
        "whitelist", "autotune", "dns" -> MaterialTheme.colorScheme.secondary
        else -> MaterialTheme.colorScheme.outline
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(4.dp))
                .background(badgeColor.copy(alpha = 0.16f))
                .padding(horizontal = 6.dp, vertical = 2.dp),
        ) {
            Text(
                text = ev.kind,
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = badgeColor,
            )
        }
        Spacer(Modifier.width(8.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = ev.domain,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = ev.detail,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
