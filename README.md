# NetSentry — LAN & Wi-Fi Security Auditor

A native Android app (Kotlin + Jetpack Compose) for auditing the security
posture of your own Wi-Fi network and the devices on it. Built for
personal/home-network use.

## ⚠️ Authorized use only

This tool is for assessing networks and devices **you own or have explicit,
written permission to test**. Scanning networks or devices without
authorization is illegal in most jurisdictions (e.g. under computer-misuse
laws). The app does **not** attempt to:

- crack, brute-force, or guess Wi-Fi/device passwords
- capture WPA handshakes or perform deauthentication attacks
- exploit any discovered service

It only performs passive/read-only reconnaissance (Wi-Fi scan results, ping/TCP
host discovery, TCP port connect + banner grab) and turns the results into
plain-language risk findings.

## Features

- **Wi-Fi Networks tab** — lists nearby networks with signal strength,
  channel, and security type; flags open networks, WEP, legacy WPA(TKIP),
  and WPS-enabled routers (WPS PINs are brute-forceable on many devices).
- **LAN Devices tab** — discovers live hosts on your current subnet, TCP-scans
  a set of commonly-exploited ports (Telnet, FTP, SMB, RDP, VNC, HTTP admin
  panels, printer ports, etc.), grabs service banners where possible, and
  flags:
  - unencrypted/legacy protocols (Telnet, FTP)
  - historically high-risk exposed services (SMB, RDP, VNC)
  - outdated service versions matched against a small local list of known
    vulnerable banners (e.g. vsftpd 2.3.4 backdoor, old Apache/OpenSSH/IIS)
  - exposed web admin interfaces (flagged for you to verify credentials —
    the app never attempts a login)

## Why not more (WPA cracking, packet injection, etc.)?

Stock, non-rooted Android sandboxes apps away from raw sockets and monitor-mode
Wi-Fi, so handshake capture / deauth / WPA cracking aren't feasible as a
regular installable app — and are also the parts of the toolkit most tied to
unauthorized-access risk. If you're doing authorized professional pentesting
that needs that level of capability, the standard approach is a dedicated
Linux toolkit (e.g. `aircrack-ng`/`hashcat` on a laptop with a monitor-mode
capable Wi-Fi adapter) run only within a signed scope agreement — not a phone
app.

## Requirements

- Android Studio (Koala or newer recommended)
- JDK 17
- A physical device or emulator running Android 8.0 (API 26) or later,
  connected to the Wi-Fi network you want to audit

## Building

1. Open this project folder in Android Studio — it will prompt to generate
   the Gradle wrapper and sync automatically.
   - Alternatively, from the command line with a local Gradle 8.7+ install:
     `gradle wrapper && ./gradlew assembleDebug`
2. Run on your device (`Shift+F10` in Android Studio, or
   `./gradlew installDebug`).
3. On first launch, grant the location permission when prompted — Android
   requires it to return Wi-Fi scan results and to read your local subnet
   info (the app does not use it for any other purpose).

## Project layout

```
app/src/main/java/com/secaudit/netsentry/
  model/       data classes (WifiNetworkInfo, DeviceInfo, Finding, ...)
  scan/        WifiScanner, NetworkDiscovery, PortScanner, VulnerabilityAnalyzer
  ui/          ScanViewModel + Compose screens
  MainActivity.kt
```

## Extending

- `PortScanner.COMMON_PORTS` — add/remove ports to scan.
- `VulnerabilityAnalyzer.OUTDATED_BANNER_HINTS` — extend the local
  banner→CVE-hint list as needed.
- Both are plain Kotlin objects with no Android UI dependency, so they're
  easy to unit test independently.
