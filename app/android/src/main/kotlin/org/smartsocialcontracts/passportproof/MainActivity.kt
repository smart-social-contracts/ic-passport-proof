package org.smartsocialcontracts.passportproof

import android.app.Activity
import android.os.Bundle
import android.view.WindowManager
import android.widget.TextView

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // R1: no screenshots or recents thumbnails of screens that can show passport data.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(TextView(this).apply { setText(R.string.app_name) })
    }
}
