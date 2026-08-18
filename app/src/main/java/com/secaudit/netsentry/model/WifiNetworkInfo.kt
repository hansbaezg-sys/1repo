package com.secaudit.netsentry.model

enum class WifiSecurity(val label: String) {
    OPEN("Open (no encryption)"),
    WEP("WEP"),
    WPA("WPA"),
    WPA2("WPA2"),
    WPA3("WPA3"),
    UNKNOWN("Unknown")
}

data class WifiNetworkInfo(
    val ssid: String,
    val bssid: String,
    val capabilities: String,
    val frequencyMhz: Int,
    val signalDbm: Int,
    val security: WifiSecurity,
    val wpsEnabled: Boolean,
    val findings: List<Finding>
)

fun wifiChannelFromFrequency(freqMhz: Int): Int = when {
    freqMhz in 2412..2484 -> if (freqMhz == 2484) 14 else (freqMhz - 2412) / 5 + 1
    freqMhz in 5170..5825 -> (freqMhz - 5000) / 5
    freqMhz in 5925..7125 -> (freqMhz - 5950) / 5 + 1
    else -> -1
}
