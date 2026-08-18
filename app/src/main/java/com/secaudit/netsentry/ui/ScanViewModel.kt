package com.secaudit.netsentry.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.secaudit.netsentry.model.DeviceInfo
import com.secaudit.netsentry.model.WifiNetworkInfo
import com.secaudit.netsentry.scan.NetworkDiscovery
import com.secaudit.netsentry.scan.PortScanner
import com.secaudit.netsentry.scan.VulnerabilityAnalyzer
import com.secaudit.netsentry.scan.WifiScanner
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class ScanUiState(
    val wifiNetworks: List<WifiNetworkInfo> = emptyList(),
    val devices: List<DeviceInfo> = emptyList(),
    val isScanningWifi: Boolean = false,
    val isScanningLan: Boolean = false,
    val lanScanProgress: String = ""
)

class ScanViewModel(application: Application) : AndroidViewModel(application) {

    private val _uiState = MutableStateFlow(ScanUiState())
    val uiState: StateFlow<ScanUiState> = _uiState.asStateFlow()

    fun scanWifi() {
        viewModelScope.launch {
            _uiState.update { it.copy(isScanningWifi = true) }
            WifiScanner.startScan(getApplication())
            delay(1500)
            val results = WifiScanner.getScanResults(getApplication())
            _uiState.update { it.copy(wifiNetworks = results, isScanningWifi = false) }
        }
    }

    fun scanLan() {
        viewModelScope.launch {
            _uiState.update {
                it.copy(isScanningLan = true, devices = emptyList(), lanScanProgress = "Discovering devices...")
            }

            val hosts = NetworkDiscovery.getLocalSubnetHosts(getApplication())
            val found = mutableListOf<String>()

            NetworkDiscovery.discoverLiveHosts(hosts) { host ->
                found.add(host)
                _uiState.update { state ->
                    state.copy(
                        devices = (state.devices + DeviceInfo(ipAddress = host))
                            .distinctBy { d -> d.ipAddress }
                            .sortedBy { d -> d.ipAddress },
                        lanScanProgress = "Found ${found.size} device(s), scanning ports..."
                    )
                }
            }

            for (ip in found.sorted()) {
                _uiState.update { state ->
                    state.copy(devices = state.devices.map { d ->
                        if (d.ipAddress == ip) d.copy(isScanning = true) else d
                    })
                }
                val openPorts = PortScanner.scanHost(ip)
                val findings = VulnerabilityAnalyzer.analyze(ip, openPorts)
                _uiState.update { state ->
                    state.copy(devices = state.devices.map { d ->
                        if (d.ipAddress == ip) {
                            d.copy(openPorts = openPorts, findings = findings, isScanning = false)
                        } else d
                    })
                }
            }

            _uiState.update { it.copy(isScanningLan = false, lanScanProgress = "Scan complete") }
        }
    }
}
