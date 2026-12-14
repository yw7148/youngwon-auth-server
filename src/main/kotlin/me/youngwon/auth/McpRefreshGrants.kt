package me.youngwon.auth

import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Repository
import org.springframework.transaction.annotation.Transactional
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64

@Repository
class McpRefreshGrants(
    private val jdbc: JdbcTemplate,
    private val properties: AuthProperties,
    private val users: AuthUserRepository,
) {
    private val random = SecureRandom()

    @Transactional
    fun issue(client: String): String {
        val id = random.generateSeed(16)
        val token = newToken()
        check(jdbc.update(
            """INSERT INTO auth_mcp_grants (grant_id, user_id, client_id, current_hash, idle_until)
               SELECT ?, id, ?, ?, ? FROM auth_users WHERE google_sub = ?""",
            id, client, hash(token), deadline(), properties.adminGoogleSubject,
        ) == 1)
        remember(id, token)
        return token
    }

    @Transactional
    fun rotate(client: String, token: String, sign: (String) -> String): Map<String, Any>? {
        val digest = hash(token)
        val id = lock(client, digest) ?: return null
        // Read after acquiring the family lock so a waiting contender sees the committed rotation.
        val subject = jdbc.query(
            """SELECT u.google_sub FROM auth_mcp_grants g JOIN auth_users u ON u.id = g.user_id
               WHERE g.grant_id = ? AND g.current_hash = ? AND g.idle_until > ?""",
            { rs, _ -> rs.getString(1) }, id, digest, Instant.now().epochSecond,
        ).singleOrNull()
        if (subject == null || subject != properties.adminGoogleSubject || "ADMIN" !in users.rolesFor(subject)) {
            // Return normally to commit revocation on reuse, expiry or loss of authority.
            delete(id)
            return null
        }
        val access = sign(subject)
        val next = newToken()
        remember(id, next)
        jdbc.update("UPDATE auth_mcp_grants SET current_hash = ?, idle_until = ? WHERE grant_id = ?", hash(next), deadline(), id)
        return mapOf(
            "access_token" to access, "token_type" to "Bearer", "expires_in" to DevhubMcp.accessLifetime.seconds,
            "refresh_token" to next, "scope" to DevhubMcp.SCOPE,
        )
    }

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

    @Scheduled(fixedDelayString = "PT1H")
    fun purgeExpired() {
        jdbc.update("DELETE FROM auth_mcp_grants WHERE idle_until <= ?", Instant.now().epochSecond)
    }

    private fun remember(id: ByteArray, token: String) {
        jdbc.update("INSERT INTO auth_mcp_tokens (token_hash, grant_id) VALUES (?, ?)", hash(token), id)
    }

    private fun deadline() = Instant.now().plus(DevhubMcp.refreshLifetime).epochSecond
    private fun newToken() = Base64.getUrlEncoder().withoutPadding().encodeToString(random.generateSeed(32))
    private fun hash(token: String) = MessageDigest.getInstance("SHA-256").digest(token.toByteArray())
}
