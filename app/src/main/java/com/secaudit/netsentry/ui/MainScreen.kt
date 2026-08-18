package com.secaudit.netsentry.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.secaudit.netsentry.model.DeviceInfo
import com.secaudit.netsentry.model.Finding
import com.secaudit.netsentry.model.Severity
import com.secaudit.netsentry.model.WifiNetworkInfo
import com.secaudit.netsentry.model.wifiChannelFromFrequency

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    hasPermissions: Boolean,
    onRequestPermissions: () -> Unit,
    viewModel: ScanViewModel = viewModel()
) {
    val state by viewModel.uiState.collectAsState()
    var tab by remember { mutableStateOf(0) }

    Scaffold(
        topBar = { TopAppBar(title = { Text("NetSentry — LAN Security Auditor") }) }
    ) { padding ->
        Column(modifier = Modifier.padding(padding).fillMaxSize()) {

            if (!hasPermissions) {
                PermissionNotice(onRequestPermissions)
            }

            TabRow(selectedTabIndex = tab) {
                Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("Wi-Fi Networks") })
                Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("LAN Devices") })
            }

            when (tab) {
                0 -> WifiTab(state.wifiNetworks, state.isScanningWifi, hasPermissions) { viewModel.scanWifi() }
                1 -> LanTab(state.devices, state.isScanningLan, state.lanScanProgress, hasPermissions) { viewModel.scanLan() }
            }
        }
    }
}

@Composable
private fun PermissionNotice(onRequest: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth().padding(12.dp)) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text("Location permission is required by Android to read Wi-Fi scan results and to determine your local subnet.")
            Spacer(Modifier.height(8.dp))
            Button(onClick = onRequest) { Text("Grant permissions") }
        }
    }
}

@Composable
private fun WifiTab(
    networks: List<WifiNetworkInfo>,
    isScanning: Boolean,
    enabled: Boolean,
    onScan: () -> Unit
) {
    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        Button(onClick = onScan, enabled = enabled && !isScanning) {
            Text(if (isScanning) "Scanning..." else "Scan Wi-Fi Networks")
        }
        Spacer(Modifier.height(8.dp))
        Text(
            "Only assess networks you own or are explicitly authorized to test.",
            style = MaterialTheme.typography.bodySmall
        )
        Spacer(Modifier.height(8.dp))
        LazyColumn {
            items(networks) { net -> WifiNetworkCard(net) }
        }
    }
}

@Composable
private fun WifiNetworkCard(net: WifiNetworkInfo) {
    Card(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(net.ssid, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                Text("${net.signalDbm} dBm", style = MaterialTheme.typography.bodySmall)
            }
            Text(net.bssid, style = MaterialTheme.typography.bodySmall)
            Text(
                "${net.security.label} · Channel ${wifiChannelFromFrequency(net.frequencyMhz)}" +
                    if (net.wpsEnabled) " · WPS" else "",
                style = MaterialTheme.typography.bodySmall
            )
            net.findings.forEach { FindingRow(it) }
        }
    }
}

@Composable
private fun LanTab(
    devices: List<DeviceInfo>,
    isScanning: Boolean,
    progress: String,
    enabled: Boolean,
    onScan: () -> Unit
) {
    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        Button(onClick = onScan, enabled = enabled && !isScanning) {
            Text(if (isScanning) "Scanning..." else "Scan Local Network")
        }
        Spacer(Modifier.height(4.dp))
        Text(
            "Only scan devices on networks you own or are explicitly authorized to test.",
            style = MaterialTheme.typography.bodySmall
        )
        if (isScanning) {
            Spacer(Modifier.height(8.dp))
            Text(progress, style = MaterialTheme.typography.bodySmall)
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }
        Spacer(Modifier.height(8.dp))
        LazyColumn {
            items(devices) { device -> DeviceCard(device) }
        }
    }
}

@Composable
private fun DeviceCard(device: DeviceInfo) {
    Card(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(device.ipAddress, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                if (device.isScanning) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                }
            }
            if (device.openPorts.isNotEmpty()) {
                Text(
                    "Open ports: " + device.openPorts.joinToString(", ") { "${it.port}/${it.service}" },
                    style = MaterialTheme.typography.bodySmall
                )
            } else if (!device.isScanning) {
                Text("No common ports found open", style = MaterialTheme.typography.bodySmall)
            }
            device.findings.forEach { FindingRow(it) }
        }
    }
}

@Composable
private fun FindingRow(finding: Finding) {
    val color = when (finding.severity) {
        Severity.CRITICAL -> Color(0xFFB00020)
        Severity.HIGH -> Color(0xFFD84315)
        Severity.MEDIUM -> Color(0xFFF9A825)
        Severity.LOW -> Color(0xFF757575)
        Severity.INFO -> Color(0xFF1565C0)
    }
    Row(modifier = Modifier.padding(top = 6.dp)) {
        Box(modifier = Modifier.padding(top = 4.dp, end = 6.dp).size(8.dp)) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                drawCircle(color = color)
            }
        }
        Column {
            Text("${finding.severity} — ${finding.title}", style = MaterialTheme.typography.bodyMedium)
            Text(finding.detail, style = MaterialTheme.typography.bodySmall)
        }
    }
}
