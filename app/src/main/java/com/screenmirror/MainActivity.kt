package com.screenmirror

import android.app.Activity
import android.app.UiModeManager
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.os.Bundle
import android.widget.Button
import com.screenmirror.receiver.TvReceiverActivity
import com.screenmirror.sender.SenderActivity

/**
 * Lean dual-mode launcher: auto-routes Android TV devices directly into {@link TvReceiverActivity},
 * or presents a D-pad friendly Sender / Receiver chooser on phones & tablets.
 */
class MainActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val uiModeMgr = getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
        if (uiModeMgr?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION) {
            startActivity(Intent(this, TvReceiverActivity::class.java))
            finish()
            return
        }

        setContentView(R.layout.activity_main)

        findViewById<Button>(R.id.btnSenderMode).setOnClickListener {
            startActivity(Intent(this, SenderActivity::class.java))
        }
        findViewById<Button>(R.id.btnReceiverMode).setOnClickListener {
            startActivity(Intent(this, TvReceiverActivity::class.java))
        }
    }
}
