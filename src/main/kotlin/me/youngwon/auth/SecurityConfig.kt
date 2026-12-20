package me.youngwon.auth

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.annotation.Order
import org.springframework.core.env.Environment
import org.springframework.core.io.ResourceLoader
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.security.authentication.AnonymousAuthenticationToken
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration
import org.springframework.security.core.Authentication
import org.springframework.security.crypto.factory.PasswordEncoderFactories
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.core.oidc.OidcScopes
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_SCOPE_VALIDATOR
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken
import org.springframework.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationSuccessHandler
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2AccessTokenResponseAuthenticationSuccessHandler
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.access.intercept.AuthorizationFilter
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint
import org.springframework.security.web.authentication.logout.LogoutFilter
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.cors.UrlBasedCorsConfigurationSource
import tools.jackson.databind.json.JsonMapper
import java.security.KeyStore
import java.time.Duration

@Configuration
class SecurityConfig(
    private val properties: AuthProperties,
    private val users: AuthUserRepository,
    private val browserSessions: BrowserSessions,
    private val sessionRepository: BrowserSessionRepository,
    googleRegistrations: ClientRegistrationRepository,
) {
    private val prompts = AuthorizationPrompts(
        setOfNotNull(properties.client.id, properties.userClient.id, properties.devhub?.id), googleRegistrations,
    )
    private val mcpRegistrationEndpoint = if (properties.devhubMcpEnabled) {
        properties.issuer.trimEnd('/') + DevhubMcp.REGISTRATION_PATH
    } else null

    @Bean
    fun authorizationService() = InMemoryOAuth2AuthorizationService()

    @Bean
    @Order(1)
    fun authorizationServerChain(
        http: HttpSecurity, jwkSource: JWKSource<SecurityContext>, grants: McpRefreshGrants, json: JsonMapper,
    ): SecurityFilterChain {
        http.oauth2AuthorizationServer { authorizationServer ->
            http.securityMatcher(authorizationServer.endpointsMatcher)
            if (properties.devhubMcpEnabled) {
                authorizationServer.authorizationConsentService(ConnectionConsent)
                val handler = OAuth2AccessTokenResponseAuthenticationSuccessHandler()
                handler.setAccessTokenResponseCustomizer { context ->
                    val result = context.getAuthentication<OAuth2AccessTokenAuthenticationToken>()
                    val client = result.registeredClient.clientId
                    if (isMcpClient(client) && AuthorizationGrantType.REFRESH_TOKEN in result.registeredClient.authorizationGrantTypes) {
                        context.accessTokenResponse.refreshToken(grants.issue(client, result.accessToken.scopes))
                    }
                }
                authorizationServer.tokenEndpoint { it.accessTokenResponseHandler(handler) }
                http.addFilterBefore(McpTokenFilter(grants, properties.issuer, jwkSource, json), LogoutFilter::class.java)
            }
            authorizationServer.oidc { oidc ->
                oidc.logoutEndpoint { endpoint ->
                    val success = OidcLogoutAuthenticationSuccessHandler()
                    val invalidate = SecurityContextLogoutHandler()
                    success.setLogoutHandler { request, response, authentication ->
                        val logout = authentication as OidcLogoutAuthenticationToken
                        if (logout.isPrincipalAuthenticated) {
                            browserSessions.revoke(request, response)
                            invalidate.logout(request, response, logout.principal as Authentication)
                        }
                    }
                    endpoint.logoutResponseHandler(success)
                }
                oidc.providerConfigurationEndpoint { endpoint ->
                    endpoint.providerConfigurationCustomizer { metadata ->
                        metadata.tokenEndpointAuthenticationMethods(::addPublicClientAuthentication)
                        mcpRegistrationEndpoint?.let {
                            metadata.clientRegistrationEndpoint(it).scopes { scopes -> scopes.addAll(DevhubMcp.supportedScopes) }
                            metadata.tokenRevocationEndpointAuthenticationMethods(::addPublicClientAuthentication)
                        }
                    }
                }
            }
            authorizationServer.authorizationServerMetadataEndpoint { endpoint ->
                endpoint.authorizationServerMetadataCustomizer { metadata ->
                    metadata.tokenEndpointAuthenticationMethods(::addPublicClientAuthentication)
                    mcpRegistrationEndpoint?.let {
                        metadata.clientRegistrationEndpoint(it).scopes { scopes -> scopes.addAll(DevhubMcp.supportedScopes) }
                        metadata.tokenRevocationEndpointAuthenticationMethods(::addPublicClientAuthentication)
                    }
                }
            }
            authorizationServer.authorizationEndpoint { endpoint ->
                if (properties.devhubMcpEnabled) endpoint.consentPage(McpConsent.PATH)
                endpoint.authorizationRequestConverter(prompts::convert)
                endpoint.authenticationProviders { providers ->
                    providers.filterIsInstance<OAuth2AuthorizationConsentAuthenticationProvider>().forEach { provider ->
                        provider.setAuthorizationConsentCustomizer { context ->
                            val client = context.registeredClient.clientId
                            if (!isMcpClient(client)) return@setAuthorizationConsentCustomizer
                            val consent = context.getAuthentication<OAuth2AuthorizationConsentAuthenticationToken>()
                            val principal = consent.principal as Authentication
                            val resource = DevhubMcp.resourceFor(consent.scopes)
                            val target = consent.additionalParameters[DevhubMcp.RESOURCE_PARAMETER]
                            if (resource == null || (target != null && target != resource) ||
                                !context.authorization.sameBrowserSession(principal) ||
                                !allowsClient(client, principal, currentRoles(principal))
                            ) {
                                // Spring consumes the pending request and returns access_denied before issuing a code.
                                context.authorizationConsent.authorities { it.clear() }
                            }
                        }
                    }
                    providers.filterIsInstance<OAuth2AuthorizationCodeRequestAuthenticationProvider>().forEach {
                        it.setAuthorizationConsentRequired { context ->
                            val request = context.getAuthentication<OAuth2AuthorizationCodeRequestAuthenticationToken>()
                            isMcpClient(request.clientId) && request.scopes.any { scope -> scope != DevhubMcp.SCOPE }
                        }
                        it.setAuthenticationValidator(
                            DEFAULT_REDIRECT_URI_VALIDATOR.andThen(::validateMcpAuthorization)
                                .andThen(DEFAULT_SCOPE_VALIDATOR).andThen(::validateClientRole),
                        )
                    }
                }
            }
        }
        http.addFilterBefore(browserSessions.authorizationFilter(), LogoutFilter::class.java)
        // Spring validates authorization requests before AuthorizationFilter, including for signed-in users.
        http.addFilterBefore(prompts.authorizationFilter(jwkSource, properties.issuer), AuthorizationFilter::class.java)
        http.authorizeHttpRequests { it.anyRequest().authenticated() }
        configureCors(http)
        http.exceptionHandling {
            it.defaultAuthenticationEntryPointFor(
                LoginUrlAuthenticationEntryPoint("/oauth2/authorization/google"),
                MediaTypeRequestMatcher(MediaType.TEXT_HTML),
            )
        }
        return http.build()
    }

    private fun addPublicClientAuthentication(methods: MutableList<String>) {
        if ((properties.devhub != null || properties.devhubMcpEnabled) && ClientAuthenticationMethod.NONE.value !in methods) {
            methods.add(ClientAuthenticationMethod.NONE.value)
        }
    }

    @Bean
    @Order(2)
    fun loginChain(
        http: HttpSecurity,
        googleRegistrations: ClientRegistrationRepository,
        googleUserService: OAuth2UserService<OidcUserRequest, OidcUser>,
    ): SecurityFilterChain {
        if (properties.devhubMcpEnabled) http.addFilterBefore(browserSessions.authorizationFilter(), LogoutFilter::class.java)
        val logoutRequest = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, BrowserSessions.LOGOUT_PATH)
        val registration = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, DevhubMcp.REGISTRATION_PATH)
        http.authorizeHttpRequests {
            it.requestMatchers(logoutRequest).permitAll()
            if (properties.devhubMcpEnabled) it.requestMatchers(registration).permitAll()
            it.anyRequest().authenticated()
        }
        // The browser API requires an exact Origin and a preflighted logout header in place of the form CSRF token.
        http.csrf {
            it.ignoringRequestMatchers(logoutRequest)
            if (properties.devhubMcpEnabled) it.ignoringRequestMatchers(registration)
        }
        http.logout { logout -> logout.addLogoutHandler { request, response, _ -> browserSessions.revoke(request, response) } }
        configureCors(http)
        http.oauth2Login { login ->
            login.clientRegistrationRepository(googleRegistrations)
            login.userInfoEndpoint { it.oidcUserService(googleUserService) }
            login.authorizationEndpoint { it.authorizationRequestRepository(prompts.authorizationRequests) }
            login.successHandler { request, response, authentication ->
                browserSessions.start(request, response, authentication)
                prompts.successHandler.onAuthenticationSuccess(request, response, authentication)
            }
            login.failureHandler(prompts.failureHandler)
        }
        return http.build()
    }

    @Bean
    fun passwordEncoder(): PasswordEncoder = PasswordEncoderFactories.createDelegatingPasswordEncoder()

    @Bean
    fun registeredClients(encoder: PasswordEncoder): RegisteredClientRepository {
        val clients = mutableListOf(
            registeredClient(properties.client, encoder, OidcScopes.OPENID),
            registeredClient(properties.userClient, encoder, OidcScopes.OPENID, OidcScopes.EMAIL),
        )
        properties.devhub?.let { clients.add(registeredPublicClient(it)) }
        val configured = InMemoryRegisteredClientRepository(clients)
        if (!properties.devhubMcpEnabled) return configured
        return object : RegisteredClientRepository by configured {
            override fun findByClientId(clientId: String): RegisteredClient? =
                DevhubMcp.registeredClient(clientId) ?: configured.findByClientId(clientId)

            override fun findById(id: String): RegisteredClient? =
                DevhubMcp.registeredClient(id) ?: configured.findById(id)
        }
    }

    private fun registeredPublicClient(client: AuthProperties.DevhubClient): RegisteredClient =
        RegisteredClient.withId(client.id)
            .clientId(client.id)
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri(client.redirectUri)
            .scope(OidcScopes.OPENID)
            .clientSettings(ClientSettings.builder().requireProofKey(true).build())
            .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5)).build())
            .build()

    private fun configureCors(http: HttpSecurity) {
        val source = UrlBasedCorsConfigurationSource()
        properties.devhub?.let { devhub ->
            val read = CorsConfiguration().apply {
                allowedOrigins = listOf(devhub.origin)
                allowedMethods = listOf("GET")
                allowedHeaders = listOf("Accept")
                allowCredentials = false
            }
            source.registerCorsConfiguration("/.well-known/openid-configuration", read)
            source.registerCorsConfiguration("/oauth2/jwks", read)
            source.registerCorsConfiguration("/oauth2/token", CorsConfiguration(read).apply {
                allowedMethods = listOf("POST")
                allowedHeaders = listOf("Accept", "Content-Type")
            })
        }
        source.registerCorsConfiguration(BrowserSessions.LOGOUT_PATH, CorsConfiguration().apply {
            allowedOrigins = browserSessions.logoutOrigins.toList()
            allowedMethods = listOf("POST")
            allowedHeaders = listOf(BrowserSessions.LOGOUT_HEADER)
            allowCredentials = true
        })
        http.cors { it.configurationSource(source) }
    }

    private fun registeredClient(client: AuthProperties.Client, encoder: PasswordEncoder, vararg scopes: String): RegisteredClient =
        RegisteredClient.withId(client.id)
            .clientId(client.id)
            .clientSecret(encoder.encode(client.secret))
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri(client.redirectUri)
            .scopes { it.addAll(scopes) }
            .clientSettings(ClientSettings.builder().requireProofKey(true).build())
            .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5)).build())
            .build()

    private fun validateClientRole(context: OAuth2AuthorizationCodeRequestAuthenticationContext) {
        val request = context.getAuthentication<OAuth2AuthorizationCodeRequestAuthenticationToken>()
        val principal = request.principal as? Authentication ?: return
        if (!principal.isAuthenticated || principal is AnonymousAuthenticationToken) return
        if (!allowsClient(context.registeredClient.clientId, principal, currentRoles(principal))) {
            throw OAuth2AuthorizationCodeRequestAuthenticationException(
                OAuth2Error("access_denied"),
                request,
            )
        }
    }

    private fun validateMcpAuthorization(context: OAuth2AuthorizationCodeRequestAuthenticationContext) {
        if (!isMcpClient(context.registeredClient.clientId)) return
        val request = context.getAuthentication<OAuth2AuthorizationCodeRequestAuthenticationToken>()
        if (request.redirectUri !in context.registeredClient.redirectUris) {
            throw OAuth2AuthorizationCodeRequestAuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST), null)
        }
        val resource = DevhubMcp.resourceFor(request.scopes)
        if (resource == null || !context.registeredClient.scopes.containsAll(request.scopes)) {
            throw OAuth2AuthorizationCodeRequestAuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE), request)
        }
        if (request.additionalParameters[DevhubMcp.RESOURCE_PARAMETER] != resource) {
            throw OAuth2AuthorizationCodeRequestAuthenticationException(OAuth2Error(DevhubMcp.INVALID_TARGET), request)
        }
    }

    private fun isMcpClient(clientId: String): Boolean = properties.devhubMcpEnabled && DevhubMcp.isClient(clientId)

    private fun allowsClient(clientId: String, principal: Authentication, roles: Set<String>): Boolean = when {
        isMcpClient(clientId) -> subject(principal) == properties.adminGoogleSubject && ADMIN_ROLE in roles
        clientId == properties.client.id -> ADMIN_ROLE in roles
        clientId == properties.devhub?.id -> USER_ROLE in roles || ADMIN_ROLE in roles
        else -> USER_ROLE in roles
    }

    private fun subject(principal: Authentication): String? = when (val user = principal.principal) {
        is BrowserIdentity -> user.subject
        is GoogleUser -> user.subject
        else -> null
    }

    private fun currentRoles(principal: Authentication): Set<String> = subject(principal)?.let(users::rolesFor) ?: emptySet()

    @Bean
    fun authorizationServerSettings(): AuthorizationServerSettings =
        AuthorizationServerSettings.builder().issuer(properties.issuer).build()

    @Bean
    fun tokenClaims(): OAuth2TokenCustomizer<JwtEncodingContext> = OAuth2TokenCustomizer { context ->
        val principal = context.getPrincipal<Authentication>()
        if (context.tokenType == OAuth2TokenType.ACCESS_TOKEN) {
            val devhub = properties.devhub
            val clientId = context.registeredClient.clientId
            val browserIdentity = principal.principal as? BrowserIdentity
            val roles = currentRoles(principal)
            if (!allowsClient(clientId, principal, roles) || (browserIdentity != null && !sessionRepository.isActive(browserIdentity.sessionId))) {
                throw OAuth2AuthenticationException(OAuth2Error("invalid_grant"))
            }
            if (isMcpClient(clientId)) {
                customizeMcpToken(context)
            } else {
                val audience = if (clientId == devhub?.id) devhub.apiAudience else properties.apiAudience
                context.claims.audience(listOf(audience))
                context.claims.claim("roles", if (clientId == properties.client.id || clientId == devhub?.id) roles.sorted() else listOf(USER_ROLE))
            }
        } else if (context.tokenType.value == OidcParameterNames.ID_TOKEN && OidcScopes.EMAIL in context.authorizedScopes) {
            val email = when (val user = principal.principal) {
                is BrowserIdentity -> user.email
                is GoogleUser -> user.email
                else -> return@OAuth2TokenCustomizer
            }
            context.claims.claim("email", email)
            context.claims.claim("email_verified", true)
        }
    }

    private fun customizeMcpToken(context: JwtEncodingContext) {
        val request = context.authorization?.getAttribute<OAuth2AuthorizationRequest>(OAuth2AuthorizationRequest::class.java.name)
        val exchange = context.getAuthorizationGrant<Authentication>() as? OAuth2AuthorizationCodeAuthenticationToken
        val resource = DevhubMcp.resourceFor(context.authorizedScopes)
            ?: throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE))
        if (request?.additionalParameters?.get(DevhubMcp.RESOURCE_PARAMETER) != resource ||
            exchange?.additionalParameters?.get(DevhubMcp.RESOURCE_PARAMETER) != resource
        ) throw OAuth2AuthenticationException(OAuth2Error(DevhubMcp.INVALID_TARGET))
        exchange.additionalParameters["scope"]?.let {
            if (it !is String || DevhubMcp.parse(it) != context.authorizedScopes) {
                throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE))
            }
        }

        context.claims.audience(listOf(resource))
        context.claims.claim("scope", DevhubMcp.format(context.authorizedScopes))
        context.claims.claim("roles", listOf(ADMIN_ROLE))
    }

    @Bean
    fun jwkSource(resources: ResourceLoader, environment: Environment): JWKSource<SecurityContext> {
        val settings = properties.signingKey
        val key = if (settings.location.isBlank()) {
            require(environment.matchesProfiles("local")) { "Set AUTH_SIGNING_KEY_LOCATION." }
            RSAKeyGenerator(2048)
                .keyIDFromThumbprint(true)
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .generate()
        } else {
            require(settings.password.isNotBlank()) { "Set AUTH_SIGNING_KEY_PASSWORD." }
            val password = settings.password.toCharArray()
            val store = KeyStore.getInstance("PKCS12")
            resources.getResource(settings.location).inputStream.use { store.load(it, password) }
            requireNotNull(RSAKey.load(store, settings.alias, password)) {
                "AUTH_SIGNING_KEY_ALIAS must identify an RSA private key."
            }
        }
        require(key.isPrivate && key.size() >= 2048) { "The signing key must be an RSA private key of at least 2048 bits." }
        return ImmutableJWKSet(JWKSet(key))
    }

    @Bean
    fun jwtDecoder(jwkSource: JWKSource<SecurityContext>): JwtDecoder =
        OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource)

    companion object {
        private const val ADMIN_ROLE = "ADMIN"
        private const val USER_ROLE = "USER"
    }
}
