package ru.nelomai.tunnel

import android.content.Context
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException

/** Future connections only. The runtime and VPN processes see the same atomic record. */
internal class AndroidLanModePreference(private val file: File) {
    constructor(context: Context) : this(context.noBackupFilesDir.resolve("android-lan-mode"))

    fun automatic(): Boolean {
        val value = try {
            file.readText()
        } catch (error: FileNotFoundException) {
            if (file.exists()) throw error
            return false
        }
        return when (value) {
            "automatic" -> true
            "tunnel" -> false
            else -> throw IOException("invalid_android_lan_mode")
        }
    }

    fun save(automatic: Boolean) {
        val pending = File.createTempFile("lan-mode-", ".tmp", file.parentFile)
        try {
            pending.outputStream().use {
                it.write((if (automatic) "automatic" else "tunnel").toByteArray())
                it.fd.sync()
            }
            if (!pending.renameTo(file)) throw IOException("android_lan_mode_save_failed")
        } finally {
            pending.delete()
        }
    }
}
