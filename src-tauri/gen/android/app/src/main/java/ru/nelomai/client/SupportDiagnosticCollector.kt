package ru.nelomai.client

import android.system.Os
import org.json.JSONObject
import ru.nelomai.runtime.v1.KillSwitchLogFields
import ru.nelomai.runtime.v1.sanitizeLogcatLine
import java.io.File
import java.io.RandomAccessFile
import java.util.UUID

/** Immutable snapshot: the same bytes and UUID are used for every manual retry/export. */
internal class SupportDiagnosticReport(val reportId: String, val payload: String) {
    override fun toString() = "SupportDiagnosticReport($reportId)"
}

/** No owner, preferences, manifests, credentials, directory enumeration, or log journal locks. */
internal class SupportDiagnosticCollector(
    private val files: File,
    private val noBackup: File,
    private val platformVersion: String?,
    private val logcatFileId: (RandomAccessFile) -> Pair<Long, Long>? = { input ->
        try {
            val stat = Os.fstat(input.fd)
            if (stat.st_ino != 0L) stat.st_dev to stat.st_ino else null
        } catch (_: Exception) { null }
    },
) {
    fun collect(supportCode: String): SupportDiagnosticReport {
        val deadline = System.nanoTime() + 3_000_000_000L
        val directories = listOf(
            "runtime/latest/state/${BuildConfig.VERSION_NAME}/diagnostics",
            // The signed 0.5.x Stable writes under its own version. Keep the
            // pre-login collector independent of manifests and owner state.
            "runtime/stable/state/0.5.2/diagnostics",
            "runtime/latest/state/0.3.2/diagnostics",
            "runtime/stable/state/0.2.20/diagnostics",
            // Legacy Android releases used the unversioned diagnostics directory.
            "diagnostics",
        ).distinct()
        fun logs(names: List<String>, maximum: Int): String = buildString {
            // Reserve space for EVERY source, including its label. Never let an older
            // namespace/rotated file consume the budget of the current failing log.
            val sectionLimit = maximum / (directories.size * names.size)
            for (directory in directories) for (name in names) {
                val label = "[$directory/$name; source only, active runtime unavailable]\n"
                val limit = sectionLimit - label.toByteArray(Charsets.UTF_8).size - 1
                append(label)
                val segment = withLog(files, "$directory/$name", deadline) {
                    readLog(it, deadline, supportCode, limit)
                }
                append(boundedUtf8(segment, limit))
                append('\n')
            }
        }
        val application = logs(listOf("android-startup.jsonl", "application.previous.jsonl", "application.jsonl", "auth-refresh.previous.jsonl", "auth-refresh.jsonl"), 96 * 1024)
        val helper = logs(listOf("android-tunnel.previous.jsonl", "android-tunnel.jsonl"), 64 * 1024)
        val logcat = readLogcat(deadline, supportCode)
        val id = UUID.randomUUID().toString()
        val payload = JSONObject()
            .put("report_id", id)
            .put("trigger", "manual")
            .put("generated_at_unix", System.currentTimeMillis() / 1000L)
            .put("app_version", BuildConfig.VERSION_NAME)
            .put("container_version", BuildConfig.VERSION_NAME)
            .put("platform_version", platformVersion ?: JSONObject.NULL)
            .put("architecture", "aarch64")
            .put("application_log", application)
            .put("helper_log", helper)
            .put("logcat_log", logcat)
            .toString()
        check(payload.toByteArray(Charsets.UTF_8).size <= 768 * 1024)
        return SupportDiagnosticReport(id, payload)
    }

    private fun readLogcat(deadline: Long, code: String): String {
        val current = "diagnostics/logcat/logcat.log"
        val previous = "diagnostics/logcat/logcat.previous.log"
        val currentLabel = "[persistent.logcat.log]\n"
        val previousLabel = "[persistent.logcat.previous.log]\n"
        fun segment(label: String, input: RandomAccessFile): String {
            val limit = 48 * 1024 - label.toByteArray(Charsets.UTF_8).size - 1
            return boundedUtf8(readLog(input, deadline, code, limit, includeProtection = true), limit)
        }
        var older: String? = null
        // Pin current first. A rename between opens makes both descriptors refer
        // to that segment. Keep it as previous and open the new current once.
        val newer = withLog(noBackup, current, deadline) { first ->
            val id = logcatFileId(first)
            var rotated = false
            older = withLog(noBackup, previous, deadline) { second ->
                rotated = id != null && id == logcatFileId(second)
                segment(previousLabel, second)
            }
            if (rotated) withLog(noBackup, current, deadline) { segment(currentLabel, it) }
            else segment(currentLabel, first)
        }
        // The writer can be between rename and creation of a fresh current.
        val prior = older ?: withLog(noBackup, previous, deadline) { segment(previousLabel, it) }
        return "$previousLabel$prior\n$currentLabel$newer\n"
    }

    private inline fun withLog(
        root: File, relative: String, deadline: Long, read: (RandomAccessFile) -> String,
    ): String {
        if (Thread.currentThread().isInterrupted) return "[unavailable: collection_cancelled]"
        if (System.nanoTime() >= deadline) return "[unavailable: collection_timeout]"
        return try {
            val base = root.canonicalFile
            val file = File(base, relative)
            // Reject redirected ancestors as well as a symlink at the final filename.
            if (file.canonicalFile != file.absoluteFile || !file.isFile) return "[unavailable: log_missing_or_unsafe]"
            RandomAccessFile(file, "r").use(read)
        } catch (_: Exception) { "[unavailable: log_read_failed]" }
    }

    private fun readLog(
        input: RandomAccessFile, deadline: Long, code: String, limit: Int, includeProtection: Boolean = false,
    ): String {
        if (Thread.currentThread().isInterrupted) return "[unavailable: collection_cancelled]"
        if (System.nanoTime() >= deadline) return "[unavailable: collection_timeout]"
        val length = input.length()
        val count = minOf(length, if (includeProtection) 1024L * 1024 else limit.toLong()).toInt()
        input.seek(length - count)
        val bytes = ByteArray(count)
        input.readFully(bytes)
        // A partial first record can hide its sensitive field name; drop the whole record.
        val offset = maxOf(0, count - limit)
        val start = if (length > limit) {
            (offset until count).firstOrNull { bytes[it] == '\n'.code.toByte() }?.plus(1) ?: count
        } else 0
        val value = String(bytes, start, count - start, Charsets.UTF_8)
        val sanitized = value.lineSequence().joinToString("\n") { sanitizeSupportLine(it, code) }
        val recent = sanitized.ifBlank { "[unavailable: empty_or_truncated_log]" }
        if (!includeProtection || start == 0) return recent
        // Keep the existing per-segment budget. Only complete, validated protection
        // records can displace the oldest lines of the ordinary tail.
        val older = protectionHistory(bytes, start, length > count, deadline, code)
        if (older.isEmpty()) return recent
        var excess = older.toByteArray().size + recent.toByteArray().size - limit
        // A protection event just inside the original tail takes priority
        // over older history. Never include a record from both windows.
        return older + recent.lineSequence().filter { line ->
            if (excess <= 0 || isProtectionRecord(line)) true else {
                excess -= line.toByteArray().size + 1
                false
            }
        }.joinToString("\n")
    }
}

// LogcatJournal stores Android threadtime. Require the exact tag and writer format,
// including the end of the record, to avoid forwarding arbitrary older log content.
private const val HISTORY_BYTES = 4096
private val protectionRecord = Regex(
    """^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+\d+\s+\d+\s+I\s+NelomaiTunnel\s*:\s+""" +
        """kill_switch\.operation stage=([a-z_]+) outcome=([a-z_]+) state=([a-z_]+)(?: reason=([a-z_]+))?$"""
)

private fun isProtectionRecord(line: String): Boolean {
    if (line.length !in 70..384 || "kill_switch.operation" !in line) return false
    val match = protectionRecord.matchEntire(line) ?: return false
    return KillSwitchLogFields.valid(match.groupValues[1], match.groupValues[2], match.groupValues[3]) &&
        KillSwitchLogFields.validReason(match.groups[4]?.value)
}

private fun protectionHistory(
    bytes: ByteArray, end: Int, truncated: Boolean, deadline: Long, code: String,
): String {
    val records = ArrayDeque<String>()
    var used = 0
    var upper = end - 1
    while (upper >= 0 && used < HISTORY_BYTES) {
        if (Thread.currentThread().isInterrupted || System.nanoTime() >= deadline) break
        var lower = upper - 1
        while (lower >= 0 && bytes[lower] != '\n'.code.toByte()) lower--
        if (lower < 0 && truncated) break
        val length = upper - lower - 1
        if (length in 70..384 && bytes[upper] == '\n'.code.toByte()) {
            val line = String(bytes, lower + 1, length, Charsets.UTF_8)
            if (isProtectionRecord(line)) {
                val safe = sanitizeSupportLine(line, code) + "\n"
                used += safe.toByteArray(Charsets.UTF_8).size
                if (used > HISTORY_BYTES) break
                records.addFirst(safe)
            }
        }
        upper = lower
    }
    return records.joinToString("")
}

private val supportSensitiveField = Regex("""(?i)(?:password|passwd|pwd|authorization|cookie|token|secret|install(?:ation)?[_-]?id|(?:private|public|preshared)[_-]?key|wg[_-]?key|psk|support[_-]?code|diagnostics[_-]?code|X-Nelomai-Diagnostics-Code)[\\"']*\s*[:=]""")

internal fun sanitizeSupportLine(line: String, supportCode: String): String {
    val field = supportSensitiveField.find(line)
    val safe = if (field != null) line.take(field.range.first) + "[sensitive fields redacted]" else line
    return sanitizeLogcatLine(if (supportCode.isEmpty()) safe else safe.replace(supportCode, "[support code redacted]"))
}

private fun boundedUtf8(value: String, maximum: Int): String {
    val bytes = value.toByteArray(Charsets.UTF_8)
    if (bytes.size <= maximum) return value
    val marker = "[older records truncated]\n"
    val start = bytes.size - (maximum - marker.toByteArray(Charsets.UTF_8).size)
    // Sanitizing a short sensitive field may expand it. Keep complete recent
    // records even in that case; never create an unlabelled partial first record.
    val newline = (start until bytes.size).firstOrNull { bytes[it] == '\n'.code.toByte() }
        ?: return marker
    return marker + String(bytes, newline + 1, bytes.size - newline - 1, Charsets.UTF_8)
}
