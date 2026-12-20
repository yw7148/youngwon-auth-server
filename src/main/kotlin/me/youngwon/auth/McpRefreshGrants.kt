package me.youngwon.auth

import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.stereotype.Repository
import org.springframework.transaction.annotation.Transactional
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@Repository
class McpRefreshGrants(
    private val jdbc: JdbcTemplate,
    private val properties: AuthProperties,
    private val users: AuthUserRepository,
) {
    private val random = SecureRandom()
    private val retrySeconds = 30L

    @Transactional
    fun issue(client: String, scopes: Set<String>): String {
        val id = randomBytes(16)
        val token = newToken()
        check(jdbc.update(
            """INSERT INTO auth_mcp_grants (grant_id, user_id, client_id, current_hash, idle_until, approved_scope)
               SELECT ?, id, ?, ?, ?, ? FROM auth_users WHERE google_sub = ?""",
            id, client, hash(token), Instant.now().plus(DevhubMcp.refreshLifetime).epochSecond,
            DevhubMcp.format(scopes), properties.adminGoogleSubject,
        ) == 1)
        remember(id, token)
        return token
    }

    @Transactional
    fun rotate(
        client: RegisteredClient, token: String, requested: Set<String>?, sign: (String, Instant, String) -> String,
    ): Map<String, Any>? {
        val digest = hash(token)
        val id = lock(client.clientId, digest) ?: return null
        // Read after acquiring the family lock so a waiting contender sees the committed rotation.
        val now = Instant.now()
        val grant = jdbc.query(
            """SELECT u.google_sub, g.current_hash, g.previous_hash, g.retry_until, g.sealed_response, g.approved_scope, g.retry_scope
               FROM auth_mcp_grants g JOIN auth_users u ON u.id = g.user_id
               WHERE g.grant_id = ? AND g.idle_until > ?""",
            { rs, _ -> Grant(rs.getString(1), rs.getBytes(2), rs.getBytes(3), rs.getLong(4), rs.getBytes(5), rs.getString(6), rs.getString(7)) },
            id, now.epochSecond,
        ).singleOrNull()
        if (grant == null || grant.subject != properties.adminGoogleSubject || "ADMIN" !in users.rolesFor(grant.subject)) {
            delete(id)
            return null
        }
        val approved = DevhubMcp.parse(grant.approved) ?: return null
        if (!client.scopes.containsAll(approved)) return null
        if (requested != null && !approved.containsAll(requested)) throw InvalidRefreshScope()
        val scope = DevhubMcp.format(requested ?: approved)
        if (!MessageDigest.isEqual(grant.current, digest)) {
            val remaining = grant.retryUntil - now.epochSecond
            if (remaining in 1..retrySeconds && MessageDigest.isEqual(grant.previous, digest)) {
                if (grant.retryScope != scope) throw InvalidRefreshScope()
                val sealed = requireNotNull(grant.sealed)
                val cipher = cipher(Cipher.DECRYPT_MODE, token, sealed.copyOfRange(0, 12), id)
                val pair = cipher.doFinal(sealed, 12, sealed.size - 12).decodeToString()
                return response(pair.substringBefore(':'), pair.substringAfter(':'), retrySeconds - remaining, scope)
            }
            // Return normally to commit revocation for older tokens or late retries.
            delete(id)
            return null
        }
        val access = sign(grant.subject, now, scope)
        val next = newToken()
        // Only the immediate predecessor can decrypt this response. The DB holds no bearer or key.
        val nonce = randomBytes(12)
        val sealed = nonce + cipher(Cipher.ENCRYPT_MODE, token, nonce, id).doFinal("$access:$next".toByteArray())
        remember(id, next)
        jdbc.update(
            """UPDATE auth_mcp_grants SET previous_hash = current_hash, current_hash = ?, idle_until = ?,
               retry_until = ?, sealed_response = ?, retry_scope = ? WHERE grant_id = ?""",
            hash(next), now.plus(DevhubMcp.refreshLifetime).epochSecond, now.epochSecond + retrySeconds, sealed, scope, id,
        )
        return response(access, next, 0, scope)
    }

    class InvalidRefreshScope : RuntimeException()

    private class Grant(
        val subject: String, val current: ByteArray, val previous: ByteArray?, val retryUntil: Long, val sealed: ByteArray?,
        val approved: String, val retryScope: String,
    )

    private fun cipher(mode: Int, token: String, nonce: ByteArray, id: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(Base64.getUrlDecoder().decode(token), "AES"), GCMParameterSpec(128, nonce))
            updateAAD(id)
        }

    private fun response(access: String, next: String, elapsed: Long, scope: String) = mapOf(
        "access_token" to access, "token_type" to "Bearer", "expires_in" to DevhubMcp.accessLifetime.seconds - elapsed,
        "refresh_token" to next, "scope" to scope,
    )

    @Transactional
    fun revoke(client: String, token: String) {
        lock(client, hash(token))?.let(::delete)
    }

    private fun lock(client: String, digest: ByteArray): ByteArray? = jdbc.query(
        """SELECT grant_id FROM auth_mcp_grants WHERE client_id = ?
           AND grant_id = (SELECT grant_id FROM auth_mcp_tokens WHERE token_hash = ?) FOR UPDATE""",
        { rs, _ -> rs.getBytes(1) }, client, digest,
    ).singleOrNull()

    private fun delete(id: ByteArray) {
        jdbc.update("DELETE FROM auth_mcp_grants WHERE grant_id = ?", id)
    }

    @Scheduled(initialDelayString = "PT1M", fixedDelayString = "PT1M")
    fun clearRetries() {
        jdbc.update(
            """UPDATE auth_mcp_grants SET previous_hash = NULL, retry_until = NULL, sealed_response = NULL
               WHERE retry_until <= ?""", Instant.now().epochSecond,
        )
    }

    @Scheduled(initialDelayString = "PT1H", fixedDelayString = "PT1H")
    fun purgeExpired() {
        jdbc.update("DELETE FROM auth_mcp_grants WHERE idle_until <= ?", Instant.now().epochSecond)
    }

    private fun remember(id: ByteArray, token: String) {
        jdbc.update("INSERT INTO auth_mcp_tokens (token_hash, grant_id) VALUES (?, ?)", hash(token), id)
    }

    private fun randomBytes(size: Int) = ByteArray(size).also(random::nextBytes)
    private fun newToken() = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes(32))
    private fun hash(token: String) = MessageDigest.getInstance("SHA-256").digest(token.toByteArray())
}
