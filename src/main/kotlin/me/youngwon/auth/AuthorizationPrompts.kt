package me.youngwon.auth

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.security.authentication.AnonymousAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.authority.AuthorityUtils
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames
import org.springframework.security.oauth2.core.oidc.OidcScopes
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.security.oauth2.jwt.JwtIssuerValidator
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2AuthorizationCodeRequestAuthenticationConverter
import org.springframework.security.web.DefaultRedirectStrategy
import org.springframework.security.web.authentication.AuthenticationFailureHandler
import org.springframework.security.web.authentication.AuthenticationSuccessHandler
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.web.util.UriComponentsBuilder
import org.springframework.web.util.UriUtils
import java.io.Serializable
import java.nio.charset.StandardCharsets.UTF_8

internal class AuthorizationPrompts(private val clientIds: Set<String>, registrations: ClientRegistrationRepository) {
    private val codeRequestConverter = OAuth2AuthorizationCodeRequestAuthenticationConverter()
    private val googleResolver = DefaultOAuth2AuthorizationRequestResolver(registrations, "/oauth2/authorization")
    private val redirects = DefaultRedirectStrategy()
    private val normalSuccess = SavedRequestAwareAuthenticationSuccessHandler()
    private val normalFailure = SimpleUrlAuthenticationFailureHandler("/login?error")
    private val sessionRequests = HttpSessionOAuth2AuthorizationRequestRepository()

    val authorizationRequests = object : AuthorizationRequestRepository<OAuth2AuthorizationRequest>
        by sessionRequests {
        override fun removeAuthorizationRequest(
            request: HttpServletRequest,
            response: HttpServletResponse,
        ): OAuth2AuthorizationRequest? = sessionRequests.removeAuthorizationRequest(request, response)?.also { googleRequest ->
            // The repository consumes the pending request only when Google's state matches.
            googleRequest.getAttribute<Selection>(SELECTION)?.let { request.setAttribute(SELECTION, it) }
        }
    }

    fun convert(request: HttpServletRequest): OAuth2AuthorizationCodeRequestAuthenticationToken? {
        if (request.getParameter(OAuth2ParameterNames.CLIENT_ID) !in clientIds) return null
        val codeRequest = codeRequestConverter.convert(request) as? OAuth2AuthorizationCodeRequestAuthenticationToken
            ?: return null
        val prompt = codeRequest.additionalParameters[PROMPT]
        if (codeRequest.clientId !in clientIds || OidcScopes.OPENID !in codeRequest.scopes ||
            OAuth2ParameterNames.REQUEST_URI in codeRequest.additionalParameters
        ) return codeRequest

        if (prompt == NONE || prompt == SELECT_ACCOUNT) request.setAttribute(CODE_REQUEST, codeRequest)
        if (prompt != SELECT_ACCOUNT) return codeRequest
        // Validate the request before redirecting, with no role check for the previous user.
        return OAuth2AuthorizationCodeRequestAuthenticationToken(
            codeRequest.authorizationUri, codeRequest.clientId, anonymous, codeRequest.redirectUri,
            codeRequest.state, codeRequest.scopes, codeRequest.additionalParameters,
        )
    }

    fun authorizationFilter(jwkSource: JWKSource<SecurityContext>, issuer: String): OncePerRequestFilter {
        val processor = DefaultJWTProcessor<SecurityContext>().apply {
            jwsKeySelector = JWSVerificationKeySelector(JWSAlgorithm.RS256, jwkSource)
            // An ID token hint identifies a past login. The current session supplies authentication.
            setJWTClaimsSetVerifier { _, _ -> }
        }
        val hintDecoder = NimbusJwtDecoder(processor).apply { setJwtValidator(JwtIssuerValidator(issuer)) }

        return object : OncePerRequestFilter() {
            override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
                val codeRequest = request.getAttribute(CODE_REQUEST) as? OAuth2AuthorizationCodeRequestAuthenticationToken
                if (codeRequest?.additionalParameters?.get(PROMPT) == SELECT_ACCOUNT) {
                    startAccountSelection(request, response, codeRequest)
                    return
                }
                val error = codeRequest?.let { nonInteractiveError(it, hintDecoder) }
                if (error != null) {
                    sendError(request, response, requireNotNull(codeRequest.redirectUri), codeRequest.state, error)
                    return
                }
                chain.doFilter(request, response)
            }
        }
    }

    private fun nonInteractiveError(
        codeRequest: OAuth2AuthorizationCodeRequestAuthenticationToken,
        hintDecoder: NimbusJwtDecoder,
    ): String? {
        val principal = codeRequest.principal as? Authentication
        if (principal == null || !principal.isAuthenticated || principal is AnonymousAuthenticationToken) return LOGIN_REQUIRED
        if (ID_TOKEN_HINT !in codeRequest.additionalParameters) return null

        val hint = codeRequest.additionalParameters[ID_TOKEN_HINT] as? String ?: return OAuth2ErrorCodes.INVALID_REQUEST
        val identity = try {
            hintDecoder.decode(hint)
        } catch (_: JwtException) {
            return OAuth2ErrorCodes.INVALID_REQUEST
        }
        val clientId = codeRequest.clientId
        if (identity.audience != listOf(clientId) || identity.getClaimAsString(IdTokenClaimNames.AZP) != clientId) {
            return OAuth2ErrorCodes.INVALID_REQUEST
        }
        return if (identity.subject == principal.name) null else LOGIN_REQUIRED
    }

    private fun startAccountSelection(
        request: HttpServletRequest,
        response: HttpServletResponse,
        codeRequest: OAuth2AuthorizationCodeRequestAuthenticationToken,
    ) {
        val callback = requireNotNull(codeRequest.redirectUri)
        val resume = UriComponentsBuilder.fromPath(request.requestURI.removePrefix(request.contextPath))
            .param("response_type", "code")
            .param("client_id", codeRequest.clientId)
            .param("redirect_uri", callback)
            .param("state", codeRequest.state)
            .param("scope", codeRequest.scopes.joinToString(" "))
        (codeRequest.additionalParameters - PROMPT).forEach { (name, value) ->
            when (value) {
                is String -> resume.param(name, value)
                is Array<*> -> value.filterIsInstance<String>().forEach { resume.param(name, it) }
            }
        }
        val selection = Selection(resume.build(true).toUriString(), callback, codeRequest.state)
        val googleRequest = OAuth2AuthorizationRequest.from(requireNotNull(googleResolver.resolve(request, "google")))
            .additionalParameters { it[PROMPT] = SELECT_ACCOUNT }
            .attributes { it[SELECTION] = selection }
            .build()
        authorizationRequests.saveAuthorizationRequest(googleRequest, request, response)
        redirects.sendRedirect(request, response, googleRequest.authorizationRequestUri)
    }

    val successHandler = AuthenticationSuccessHandler { request, response, authentication ->
        val selection = request.getAttribute(SELECTION) as? Selection
        if (selection == null) normalSuccess.onAuthenticationSuccess(request, response, authentication)
        else redirects.sendRedirect(request, response, selection.resume)
    }

    val failureHandler = AuthenticationFailureHandler { request, response, exception ->
        val selection = request.getAttribute(SELECTION) as? Selection
        if (selection == null) {
            normalFailure.onAuthenticationFailure(request, response, exception)
        } else {
            sendError(request, response, selection.callback, selection.state, OAuth2ErrorCodes.ACCESS_DENIED)
        }
    }

    private fun sendError(
        request: HttpServletRequest,
        response: HttpServletResponse,
        callback: String,
        state: String?,
        error: String,
    ) {
        val location = UriComponentsBuilder.fromUriString(callback)
            .param("error", error)
            .param("state", state)
            .build(true).toUriString()
        redirects.sendRedirect(request, response, location)
    }

    private fun UriComponentsBuilder.param(name: String, value: String?): UriComponentsBuilder = apply {
        if (value != null) queryParam(UriUtils.encode(name, UTF_8), UriUtils.encode(value, UTF_8))
    }

    private data class Selection(val resume: String, val callback: String, val state: String?) : Serializable

    companion object {
        private const val PROMPT = "prompt"
        private const val NONE = "none"
        private const val SELECT_ACCOUNT = "select_account"
        private const val ID_TOKEN_HINT = "id_token_hint"
        private const val LOGIN_REQUIRED = "login_required"
        private val SELECTION = AuthorizationPrompts::class.java.name + ".selection"
        private val CODE_REQUEST = AuthorizationPrompts::class.java.name + ".codeRequest"
        private val anonymous = AnonymousAuthenticationToken(
            SELECT_ACCOUNT, "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"),
        )
    }
}
