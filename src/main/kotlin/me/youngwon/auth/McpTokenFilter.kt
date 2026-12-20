package me.youngwon.auth

import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.MediaType
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.jwt.JwtEncoderParameters
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder
import org.springframework.web.filter.OncePerRequestFilter
import tools.jackson.databind.json.JsonMapper
import java.time.Instant
import java.util.UUID

// Spring's public client authentication requires a PKCE code verifier. Refresh and
// revocation instead bind the opaque credential to the registered public client.
internal class McpTokenFilter(
    private val grants: McpRefreshGrants,
    private val issuer: String,
    keys: JWKSource<SecurityContext>,
    private val json: JsonMapper,
) : OncePerRequestFilter() {
    private val encoder = NimbusJwtEncoder(keys)

    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        val revoke = request.servletPath == "/oauth2/revoke"
        if (request.method != "POST" || (!revoke && request.servletPath != "/oauth2/token") ||
            (!revoke && request.getParameter("grant_type") != "refresh_token") ||
            !DevhubMcp.isClient(request.getParameter("client_id").orEmpty())
        ) return chain.doFilter(request, response)

        response.setHeader("Cache-Control", "no-store")
        response.setHeader("Pragma", "no-cache")
        fun error(code: String) {
            response.contentType = MediaType.APPLICATION_JSON_VALUE
            response.status = 400
            json.writeValue(response.outputStream, mapOf("error" to code))
        }

        val allowed = if (revoke) setOf("client_id", "token", "token_type_hint")
            else setOf("client_id", "grant_type", "refresh_token", "resource", "scope")
        if (request.queryString != null || request.getHeader("Authorization") != null ||
            !request.contentType.orEmpty().substringBefore(';').trim().equals(MediaType.APPLICATION_FORM_URLENCODED_VALUE, true) ||
            request.parameterMap.any { (key, values) -> key !in allowed || values.size != 1 }
        ) return error("invalid_request")
        val client = request.getParameter("client_id").orEmpty()
        val registration = DevhubMcp.registeredClient(client) ?: return error("invalid_client")
        val token = request.getParameter(if (revoke) "token" else "refresh_token")
        if (token.isNullOrBlank()) return error("invalid_request")
        if (revoke) {
            grants.revoke(client, token)
            response.status = 200
            return
        }
        val resource = DevhubMcp.resourceFor(registration.scopes) ?: return error("invalid_client")
        if (request.getParameter("resource") != resource) return error(DevhubMcp.INVALID_TARGET)
        val scopes = request.getParameter("scope")?.let { DevhubMcp.parse(it) ?: return error("invalid_scope") }
        val result = try {
            grants.rotate(registration, token, scopes) { subject, now, scope ->
                sign(subject, now, scope, resource)
            } ?: return error("invalid_grant")
        } catch (_: McpRefreshGrants.InvalidRefreshScope) {
            return error("invalid_scope")
        }
        response.contentType = MediaType.APPLICATION_JSON_VALUE
        json.writeValue(response.outputStream, result)
    }

    private fun sign(subject: String, now: Instant, scope: String, resource: String): String {
        val claims = JwtClaimsSet.builder().issuer(issuer).subject("google:$subject")
            .issuedAt(now).notBefore(now).expiresAt(now.plus(DevhubMcp.accessLifetime))
            .id(UUID.randomUUID().toString()).audience(listOf(resource))
            .claim("scope", scope).claim("roles", listOf("ADMIN")).build()
        return encoder.encode(JwtEncoderParameters.from(claims)).tokenValue
    }
}
