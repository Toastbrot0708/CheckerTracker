package com.netsentinel.core.util

import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Token bucket limiting the number of new network probes per second (scan speed limit).
 * [ratePerSecond] <= 0 disables limiting.
 */
class RateLimiter(private val ratePerSecond: Int, private val burst: Int = maxOf(1, ratePerSecond / 4)) {
    private val mutex = Mutex()
    private var tokens = burst.toDouble()
    private var last = System.nanoTime()

    @Volatile
    var acquired: Long = 0
        private set

    suspend fun acquire() {
        if (ratePerSecond <= 0) { acquired++; return }
        while (true) {
            val waitMs = mutex.withLock {
                val now = System.nanoTime()
                tokens = minOf(burst.toDouble(), tokens + (now - last) / 1e9 * ratePerSecond)
                last = now
                if (tokens >= 1.0) {
                    tokens -= 1.0
                    acquired++
                    0L
                } else {
                    ((1.0 - tokens) / ratePerSecond * 1000).toLong().coerceAtLeast(1)
                }
            }
            if (waitMs == 0L) return
            delay(waitMs)
        }
    }
}
