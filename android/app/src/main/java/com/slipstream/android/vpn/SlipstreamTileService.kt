package com.slipstream.android.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import com.slipstream.android.ui.AppLanguage
import com.slipstream.android.ui.MainActivity
import com.slipstream.android.ui.stringsFor

@RequiresApi(Build.VERSION_CODES.N)
class SlipstreamTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        if (SlipstreamVpnService.isRunningFlow.value) {
            SlipstreamVpnService.stop(this)
            updateTileState(false)
            return
        }

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent == null) {
            SlipstreamVpnService.start(this)
            updateTileState(true)
        } else {
            // Need user consent for VPN permission -> open MainActivity.
            val intent = Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                .putExtra(MainActivity.EXTRA_AUTO_CONNECT, true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    2,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        }
    }

    private fun refreshTile() {
        updateTileState(SlipstreamVpnService.isRunningFlow.value)
    }

    private fun updateTileState(active: Boolean) {
        val tile = qsTile ?: return
        val s = stringsFor(AppLanguage.load(this))
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "Slipstream"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (active) s.tileActive else s.tileInactive
        }
        tile.updateTile()
    }
}
