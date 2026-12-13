package me.youngwon.auth

import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.security.core.AuthenticatedPrincipal
import org.springframework.stereotype.Repository
import org.springframework.transaction.annotation.Transactional
import java.nio.charset.StandardCharsets.US_ASCII
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.util.Base64

@Repository
class BrowserSessionRepository(private val jdbc: JdbcTemplate) {
    @Transactional
    fun start(subject: String, replacedCookie: String?): CookieValue {
        revoke(replacedCookie)
        val now = Instant.now().epochSecond
        val id = randomValue(16)
        val secret = randomValue(32)
        val expiresAt = now + absoluteLifetime
        check(jdbc.update(
            """
            INSERT INTO auth_browser_sessions
                (session_id, user_id, secret_hash, previous_until, rotate_after, idle_until, expires_at)
            SELECT ?, id, ?, 0, ?, ?, ? FROM auth_users WHERE google_sub = ?
            """.trimIndent(), id, hash(secret), now + rotationInterval, now + idleLifetime, expiresAt, subject,
        ) == 1) { "A browser session requires a registered Google subject." }
        return CookieValue("$id.$secret", expiresAt - now)
    }

    @Transactional
    fun restore(cookie: String?, renew: Boolean): RestoredSession? {
        val credential = Credential.parse(cookie) ?: return null
        val entry = find(credential.id) ?: return null
        val now = Instant.now().epochSecond
        if (entry.idleUntil <= now || entry.expiresAt <= now || !entry.accepts(credential.hash, now)) return null

        var replacement: CookieValue? = null
        if (renew) {
            val idleUntil = minOf(now + idleLifetime, entry.expiresAt)
            if (entry.rotateAfter <= now && MessageDigest.isEqual(entry.hash, credential.hash)) {
                val secret = randomValue(32)
                jdbc.update(
                    """
                    UPDATE auth_browser_sessions
                    SET previous_hash = secret_hash, previous_until = ?, secret_hash = ?,
                        rotate_after = ?, idle_until = ?
                    WHERE session_id = ?
                    """.trimIndent(), now + rotationOverlap, hash(secret), now + rotationInterval, idleUntil, credential.id,
                )
                replacement = CookieValue("${credential.id}.$secret", entry.expiresAt - now)
            } else if (entry.idleUntil != idleUntil) {
                jdbc.update("UPDATE auth_browser_sessions SET idle_until = ? WHERE session_id = ?", idleUntil, credential.id)
            }
        }
        return RestoredSession(BrowserIdentity(credential.id, entry.subject, entry.email), replacement)
    }

    @Transactional
    fun revoke(cookie: String?) {
        val credential = Credential.parse(cookie) ?: return
        val entry = find(credential.id) ?: return
        if (entry.accepts(credential.hash, Instant.now().epochSecond)) {
            jdbc.update("DELETE FROM auth_browser_sessions WHERE session_id = ?", credential.id)
        }
    }

    fun isActive(id: String): Boolean {
        val now = Instant.now().epochSecond
        return jdbc.queryForObject(
            "SELECT COUNT(*) FROM auth_browser_sessions WHERE session_id = ? AND idle_until > ? AND expires_at > ?",
            Int::class.java, id, now, now,
        ) == 1
    }

    @Scheduled(fixedDelayString = "PT1H", initialDelayString = "PT1H")
    fun removeExpired() {
        jdbc.update("DELETE FROM auth_browser_sessions WHERE idle_until <= ?", Instant.now().epochSecond)
    }

    private fun find(id: String): Entry? = jdbc.query(
        """
        SELECT u.google_sub, u.email, s.secret_hash, s.previous_hash, s.previous_until,
               s.rotate_after, s.idle_until, s.expires_at
        FROM auth_browser_sessions s JOIN auth_users u ON u.id = s.user_id
        WHERE s.session_id = ? FOR UPDATE OF s.secret_hash
        """.trimIndent(), { row, _ ->
            Entry(
                row.getString("google_sub"), row.getString("email"), row.getBytes("secret_hash"),
                row.getBytes("previous_hash"), row.getLong("previous_until"), row.getLong("rotate_after"),
                row.getLong("idle_until"), row.getLong("expires_at"),
            )
        }, id,
    ).singleOrNull()

    class CookieValue(val value: String, val maxAge: Long)

    data class RestoredSession(val identity: BrowserIdentity, val replacement: CookieValue?)

    private data class Credential(val id: String, val hash: ByteArray) {
        companion object {
            private val pattern = Regex("([A-Za-z0-9_-]{22})\\.([A-Za-z0-9_-]{43})")

            fun parse(value: String?): Credential? {
                val match = value?.let(pattern::matchEntire) ?: return null
                return Credential(match.groupValues[1], hash(match.groupValues[2]))
            }
        }
    }

    private data class Entry(
        val subject: String,
        val email: String,
        val hash: ByteArray,
        val previousHash: ByteArray?,
        val previousUntil: Long,
        val rotateAfter: Long,
        val idleUntil: Long,
        val expiresAt: Long,
    ) {
        fun accepts(presented: ByteArray, now: Long): Boolean = MessageDigest.isEqual(hash, presented) ||
            (previousHash != null && previousUntil > now && MessageDigest.isEqual(previousHash, presented))
    }

    companion object {
        private val random = SecureRandom()
        private val encoder = Base64.getUrlEncoder().withoutPadding()
        private val absoluteLifetime = Duration.ofDays(7).seconds
        private val idleLifetime = Duration.ofDays(1).seconds
        private val rotationInterval = Duration.ofHours(12).seconds
        private const val rotationOverlap = 30L

        private fun randomValue(bytes: Int): String = encoder.encodeToString(ByteArray(bytes).also(random::nextBytes))

        private fun hash(secret: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(secret.toByteArray(US_ASCII))
    }
}

data class BrowserIdentity(val sessionId: String, val subject: String, val email: String) : AuthenticatedPrincipal {
    override fun getName(): String = "google:$subject"
}
