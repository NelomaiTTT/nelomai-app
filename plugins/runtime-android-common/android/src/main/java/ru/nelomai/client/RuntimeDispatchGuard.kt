package ru.nelomai.client

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Process-local fence between an accepted dispatch and VPN idle recycle. */
object RuntimeDispatchGuard {
    private val pending = AtomicInteger(0)
    private val completed = AtomicInteger(0)

    fun begin(): AutoCloseable {
        pending.incrementAndGet()
        val open = AtomicBoolean(true)
        return AutoCloseable {
            if (open.compareAndSet(true, false)) {
                completed.incrementAndGet()
                pending.decrementAndGet()
            }
        }
    }

    fun hasPending(): Boolean = pending.get() > 0
    fun completedRevision(): Int = completed.get()
}
