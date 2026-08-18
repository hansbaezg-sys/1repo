package com.secaudit.netsentry.model

enum class Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

data class Finding(
    val severity: Severity,
    val title: String,
    val detail: String
)
