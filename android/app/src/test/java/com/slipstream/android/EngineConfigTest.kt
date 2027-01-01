package com.slipstream.android

import com.slipstream.android.nativebridge.EngineConfig
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EngineConfigTest {

    @Test
    fun engineConfigSerializesExactRustSchema() {
        val cfg = EngineConfig(
            enabled = true,
            bypassMode = "universal",
            ispPreset = "superonline",
            autoHostlist = true,
            selectiveQuicDrop = true,
            dohEnabled = true,
            dohProvider = "adguard",
            defaultStrategy = "tls_record_split",
            fakeTtl = 4,
            autoTtl = false,
            useStarterList = true,
            whitelist = listOf("turkiye.gov.tr", "ziraatbank.com.tr"),
            manualBypass = listOf("discord.com"),
            excludedApps = listOf("tr.gov.turkiye.edevlet.kapisi"),
            blockDotPort853 = true,
        )

        val json = JSONObject(cfg.toJsonString())
        assertEquals(true, json.getBoolean("enabled"))
        assertEquals("universal", json.getString("bypass_mode"))
        assertEquals("superonline", json.getString("isp_preset"))
        assertEquals("adguard", json.getString("doh_provider"))
        assertEquals("tls_record_split", json.getString("default_strategy"))
        assertEquals(4, json.getInt("fake_ttl"))
        assertEquals(true, json.getBoolean("block_dot_port_853"))
        assertEquals(2, json.getJSONArray("whitelist").length())
        assertEquals("tr.gov.turkiye.edevlet.kapisi", json.getJSONArray("excluded_apps").getString(0))
        assertTrue(json.has("dashboard_addr"))
    }
}
