package com.secaudit.netsentry.scan

import android.content.Context
import android.net.wifi.WifiManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Enumerates the current Wi-Fi subnet and finds live hosts on it.
 * Uses ICMP reachability with a TCP-connect fallback (no raw sockets / no root required).
 */
object NetworkDiscovery {

    private val PROBE_PORTS = intArrayOf(80, 443, 22, 445, 139, 21, 8080, 8443, 62078)

    fun getLocalSubnetHosts(context: Context): List<String> {
        val wifiManager = context.applicationContext
            .getSystemService(Context.WIFI_SERVICE) as WifiManager
        val dhcp = wifiManager.dhcpInfo ?: return emptyList()

        val ip = dhcp.ipAddress
        val mask = dhcp.netmask
        if (ip == 0 || mask == 0) return emptyList()

        val network = ip and mask
        val broadcast = network or mask.inv()

        val hosts = mutableListOf<String>()
        var current = network + 1
        while (current < broadcast && hosts.size < 254) {
            hosts.add(intToIp(current))
            current++
        }
        return hosts
    }

    private fun intToIp(value: Int): String {
        return "${value and 0xFF}.${(value shr 8) and 0xFF}.${(value shr 16) and 0xFF}.${(value shr 24) and 0xFF}"
    }

    suspend fun discoverLiveHosts(
        hosts: List<String>,
        timeoutMs: Int = 400,
        concurrency: Int = 32,
        onHostFound: suspend (String) -> Unit
    ) = withContext(Dispatchers.IO) {
        val semaphore = Semaphore(concurrency)
        val jobs = hosts.map { host ->
            async {
                semaphore.withPermit {
                    if (isHostAlive(host, timeoutMs)) {
                        onHostFound(host)
                    }
                }
            }
        }
        jobs.awaitAll()
    }

    private fun isHostAlive(host: String, timeoutMs: Int): Boolean {
        return try {
            val addr = InetAddress.getByName(host)
            if (addr.isReachable(timeoutMs)) return true
            val perPortTimeout = (timeoutMs / PROBE_PORTS.size).coerceAtLeast(50)
            for (port in PROBE_PORTS) {
                try {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(addr, port), perPortTimeout)
                        return true
                    }
                } catch (e: Exception) {
                    // not open on this port, try next
                }
            }
            false
        } catch (e: Exception) {
            false
        }
    }
}
