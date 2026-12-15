package io.github.wuttttta.blescan.capture

import android.content.Context
import io.github.wuttttta.blescan.ble.Allowlist
import java.io.File

/** The allowlist lives in app-private storage (backup is off: it can hold IRKs). */
object AllowlistStore {
    private fun file(ctx: Context) = File(ctx.filesDir, "allowlist.json")

    fun load(ctx: Context): Allowlist {
        val f = file(ctx)
        if (!f.exists()) return Allowlist(emptyList())
        return runCatching { Allowlist.fromJson(f.readText()) }.getOrElse { Allowlist(emptyList()) }
    }

    fun save(ctx: Context, a: Allowlist) {
        val tmp = File(ctx.filesDir, "allowlist.json.tmp")
        tmp.writeText(a.toJson())
        tmp.renameTo(file(ctx))
    }
}
