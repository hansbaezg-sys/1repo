package com.secaudit.netsentry.scan

import android.content.Context
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import com.secaudit.netsentry.model.Finding
import com.secaudit.netsentry.model.Severity
import com.secaudit.netsentry.model.WifiNetworkInfo
import com.secaudit.netsentry.model.WifiSecurity

/**
 * Reads nearby Wi-Fi scan results and flags weak security configurations.
 * Read-only: never attempts to join, deauth, or crack any network.
 */
object WifiScanner {

    fun startScan(context: Context): Boolean {
        val wifiManager = context.applicationContext
            .getSystemService(Context.WIFI_SERVICE) as WifiManager
        return try {
            wifiManager.startScan()
        } catch (e: SecurityException) {
            false
        }
    }

    fun getScanResults(context: Context): List<WifiNetworkInfo> {
        val wifiManager = context.applicationContext
            .getSystemService(Context.WIFI_SERVICE) as WifiManager
        val results: List<ScanResult> = try {
            wifiManager.scanResults ?: emptyList()
        } catch (e: SecurityException) {
            emptyList()
        }

        return results.map { result ->
            val caps = result.capabilities ?: ""
            val security = classifySecurity(caps)
            val wpsEnabled = caps.contains("WPS")
            val findings = mutableListOf<Finding>()

            when (security) {
                WifiSecurity.OPEN -> findings.add(
                    Finding(
                        Severity.HIGH,
                        "Open network",
                        "No encryption. Traffic can be intercepted by anyone in range."
                    )
                )
                WifiSecurity.WEP -> findings.add(
                    Finding(
                        Severity.CRITICAL,
                        "WEP encryption",
                        "WEP is broken and can be cracked in minutes with widely available tools. Upgrade to WPA2/WPA3."
                    )
                )
                WifiSecurity.WPA -> findings.add(
                    Finding(
                        Severity.MEDIUM,
                        "Legacy WPA (TKIP)",
                        "WPA/TKIP has known weaknesses. Upgrade to WPA2-AES or WPA3."
                    )
                )
                else -> {}
            }

            if (wpsEnabled) {
                findings.add(
                    Finding(
                        Severity.MEDIUM,
                        "WPS enabled",
                        "WPS PIN can be brute-forced (e.g. Pixie Dust class attacks) on vulnerable routers. Disable WPS in router settings."
                    )
                )
            }

            WifiNetworkInfo(
                ssid = result.SSID.ifBlank { "(hidden)" },
                bssid = result.BSSID,
                capabilities = caps,
                frequencyMhz = result.frequency,
                signalDbm = result.level,
                security = security,
                wpsEnabled = wpsEnabled,
                findings = findings
            )
        }.sortedByDescending { it.signalDbm }
    }

    private fun classifySecurity(caps: String): WifiSecurity = when {
        caps.contains("WPA3") -> WifiSecurity.WPA3
        caps.contains("WPA2") -> WifiSecurity.WPA2
        caps.contains("WPA") -> WifiSecurity.WPA
        caps.contains("WEP") -> WifiSecurity.WEP
        caps.isBlank() || caps == "[ESS]" -> WifiSecurity.OPEN
        else -> WifiSecurity.UNKNOWN
    }
}
