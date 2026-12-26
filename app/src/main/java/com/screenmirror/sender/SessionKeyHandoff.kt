package com.screenmirror.sender

import com.screenmirror.protocol.PairingAuth
import java.security.SecureRandom

/**
 * Process-local atomic one-shot key handoff between {@link SenderActivity} and
 * {@link ScreenCaptureService}, preventing raw 256-bit AEAD keys from crossing
 * Android's {@code system_server} Binder via {@link android.content.Intent} extras.
 */
object SessionKeyHandoff {

    data class HandoffPayload(
        val endpoint: String,
        val keys: PairingAuth.DirectionalKeys
    )

    private data class StoredEntry(
        val endpoint: String,
        val keys: PairingAuth.DirectionalKeys,
        val createdMonoMs: Long
    )

    private const val TTL_MS = 15_000L
    private const val MAX_ENTRIES = 4
    private val rng = SecureRandom()
    private val lock = Any()
    private val entries = LinkedHashMap<String, StoredEntry>(MAX_ENTRIES)

    private fun monotonicMs(): Long = System.nanoTime() / 1_000_000L

    private fun pruneExpiredLocked(nowMs: Long) {
        val it = entries.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next().value
            if ((nowMs - entry.createdMonoMs) > TTL_MS) {
                entry.keys.zeroizeAll()
                it.remove()
            }
        }
    }

    private fun newToken(): String {
        val bytes = ByteArray(16)
        rng.nextBytes(bytes)
        val hex = StringBuilder(32)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            hex.append(Character.forDigit(v ushr 4, 16))
            hex.append(Character.forDigit(v and 0x0F, 16))
        }
        return hex.toString()
    }

    /**
     * Stores a defensive copy of {@code keys} bound to {@code endpoint} under a CSPRNG one-time ID.
     */
    fun put(endpoint: String, keys: PairingAuth.DirectionalKeys): String {
        val keysCopy = PairingAuth.DirectionalKeys(
            keys.txKey,
            keys.rxKey,
            keys.txPrefix,
            keys.rxPrefix
        )
        val nowMs = monotonicMs()
        synchronized(lock) {
            pruneExpiredLocked(nowMs)
            while (entries.size >= MAX_ENTRIES) {
                val oldest = entries.entries.iterator().next()
                oldest.value.keys.zeroizeAll()
                entries.remove(oldest.key)
            }
            var id = newToken()
            while (entries.containsKey(id)) {
                id = newToken()
            }
            entries[id] = StoredEntry(endpoint, keysCopy, nowMs)
            return id
        }
    }

    /**
     * Atomically retrieves and removes the handoff payload for {@code handoffId}.
     * Returns {@code null} if unknown, already consumed, or expired past TTL.
     */
    fun take(handoffId: String?): HandoffPayload? {
        if (handoffId.isNullOrBlank()) return null
        val nowMs = monotonicMs()
        synchronized(lock) {
            pruneExpiredLocked(nowMs)
            val removed = entries.remove(handoffId) ?: return null
            if ((nowMs - removed.createdMonoMs) > TTL_MS) {
                removed.keys.zeroizeAll()
                return null
            }
            return HandoffPayload(removed.endpoint, removed.keys)
        }
    }

    fun clearAll() {
        synchronized(lock) {
            for (entry in entries.values) {
                entry.keys.zeroizeAll()
            }
            entries.clear()
        }
    }
}
