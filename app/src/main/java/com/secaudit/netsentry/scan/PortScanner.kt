package com.secaudit.netsentry.scan

import com.secaudit.netsentry.model.OpenPort
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * TCP-connect scan against a fixed set of commonly-exploited ports, with
 * best-effort banner grabbing. No exploitation or credential attempts.
 */
object PortScanner {

    val COMMON_PORTS: Map<Int, String> = linkedMapOf(
        21 to "FTP", 22 to "SSH", 23 to "Telnet", 25 to "SMTP", 53 to "DNS",
        80 to "HTTP", 110 to "POP3", 139 to "NetBIOS", 143 to "IMAP",
        443 to "HTTPS", 445 to "SMB", 554 to "RTSP", 993 to "IMAPS",
        995 to "POP3S", 1723 to "PPTP", 3306 to "MySQL", 3389 to "RDP",
        5000 to "UPnP/AirPlay", 5900 to "VNC", 7000 to "AirPlay",
        8080 to "HTTP-Alt", 8443 to "HTTPS-Alt", 8888 to "HTTP-Alt",
        9100 to "Printer (JetDirect)", 62078 to "iOS lockdownd"
    )

    suspend fun scanHost(
        ip: String,
        ports: Collection<Int> = COMMON_PORTS.keys,
        connectTimeoutMs: Int = 350,
        concurrency: Int = 24
    ): List<OpenPort> = withContext(Dispatchers.IO) {
        val semaphore = Semaphore(concurrency)
        val mutex = Mutex()
        val results = mutableListOf<OpenPort>()

        val jobs = ports.map { port ->
            async {
                semaphore.withPermit {
                    val banner = tryConnect(ip, port, connectTimeoutMs)
                    if (banner != null) {
                        mutex.withLock {
                            results.add(OpenPort(port, COMMON_PORTS[port] ?: "Unknown", banner.ifBlank { null }))
                        }
                    }
                }
            }
        }
        jobs.awaitAll()
        results.sortedBy { it.port }
    }

    private fun tryConnect(ip: String, port: Int, timeoutMs: Int): String? {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                socket.soTimeout = timeoutMs
                grabBanner(socket, port)
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun grabBanner(socket: Socket, port: Int): String {
        return try {
            if (port == 80 || port == 8080 || port == 8888) {
                val out: OutputStream = socket.getOutputStream()
                out.write("GET / HTTP/1.0\r\nHost: ${socket.inetAddress.hostAddress}\r\n\r\n".toByteArray())
                out.flush()
            }
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
            val buffer = CharArray(512)
            val read = reader.read(buffer)
            if (read > 0) String(buffer, 0, read).trim().take(200) else ""
        } catch (e: Exception) {
            ""
        }
    }
}
