package com.secaudit.netsentry.model

data class OpenPort(
    val port: Int,
    val service: String,
    val banner: String?
)

data class DeviceInfo(
    val ipAddress: String,
    val hostname: String? = null,
    val openPorts: List<OpenPort> = emptyList(),
    val findings: List<Finding> = emptyList(),
    val isScanning: Boolean = false
)
