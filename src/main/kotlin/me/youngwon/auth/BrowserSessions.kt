package me.youngwon.auth

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.core.env.Environment
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseCookie
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler
import org.springframework.stereotype.Component
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.filter.OncePerRequestFilter
import java.net.URI

@Component
class BrowserSessions(
    properties: AuthProperties,
    environment: Environment,
    private val repository: BrowserSessionRepository,
) {
    private val secure = !environment.matchesProfiles("local") || URI.create(properties.issuer).scheme == "https"
    private val cookieName = if (secure) "__Host-youngwon-sso" else "youngwon-sso"

    val logoutOrigins: Set<String> = setOfNotNull(
        callbackOrigin(properties.client.redirectUri), callbackOrigin(properties.userClient.redirectUri), properties.devhub?.origin,
    )

    fun start(request: HttpServletRequest, response: HttpServletResponse, authentication: Authentication) {
        val user = authentication.principal as GoogleUser
        request.getSession(false)?.setAttribute(DURABLE_SESSION, true)
        val cookie = repository.start(user.subject, credential(request))
        writeCookie(response, cookie.value, cookie.maxAge)
    }

    fun authorizationFilter() = object : OncePerRequestFilter() {
        private fun path(request: HttpServletRequest) = request.requestURI.removePrefix(request.contextPath)

        override fun shouldNotFilter(request: HttpServletRequest): Boolean =
            path(request) != "/oauth2/authorize" && path(request) != "/connect/logout" && path(request) != McpConsent.PATH

        override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
            val credential = credential(request)
            // A Google callback also creates a servlet security context. A revoked persistent session must never fall back to it.
            if (credential != null || request.getSession(false)?.getAttribute(DURABLE_SESSION) == true) {
                val session = repository.restore(credential, renew = path(request) == "/oauth2/authorize")
                SecurityContextHolder.setContext(SecurityContextHolder.createEmptyContext().apply {
                    authentication = session?.let { UsernamePasswordAuthenticationToken.authenticated(it.identity, null, emptyList()) }
                })
                session?.replacement?.let { writeCookie(response, it.value, it.maxAge) }
            }
            chain.doFilter(request, response)
        }
    }

    fun revoke(request: HttpServletRequest, response: HttpServletResponse) {
        repository.revoke(credential(request))
        writeCookie(response, "", 0)
    }

    private fun credential(request: HttpServletRequest): String? =
        request.cookies?.singleOrNull { it.name == cookieName }?.value

    private fun writeCookie(response: HttpServletResponse, value: String, maxAge: Long) {
        response.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from(cookieName, value)
            .secure(secure).httpOnly(true).sameSite("Lax").path("/").maxAge(maxAge).build().toString())
    }

    private fun callbackOrigin(callback: String): String = URI.create(callback).let { "${it.scheme}://${it.rawAuthority}" }

    companion object {
        const val LOGOUT_PATH = "/session/logout"
        const val LOGOUT_HEADER = "X-Auth-Session"
        private val DURABLE_SESSION = BrowserSessions::class.java.name + ".durable"
    }
}

@RestController
class BrowserSessionLogout(private val browserSessions: BrowserSessions) {
    private val securityContextLogout = SecurityContextLogoutHandler()

    @PostMapping(BrowserSessions.LOGOUT_PATH)
    fun logout(request: HttpServletRequest, response: HttpServletResponse) {
        if (request.getHeader(HttpHeaders.ORIGIN) !in browserSessions.logoutOrigins ||
            request.getHeader(BrowserSessions.LOGOUT_HEADER) != "logout"
        ) {
            response.status = HttpStatus.FORBIDDEN.value()
            return
        }
        browserSessions.revoke(request, response)
        securityContextLogout.logout(request, response, SecurityContextHolder.getContext().authentication)
        response.status = HttpStatus.NO_CONTENT.value()
    }
}
