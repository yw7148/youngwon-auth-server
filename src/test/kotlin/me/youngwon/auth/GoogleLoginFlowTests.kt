package me.youngwon.auth

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.context.TestConfiguration
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Import
import org.springframework.context.annotation.Primary
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import org.testcontainers.oracle.OracleContainer
import org.testcontainers.utility.DockerImageName
import tools.jackson.databind.json.JsonMapper
import java.net.CookieManager
import java.net.HttpCookie
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.time.Instant
import java.time.Duration
import java.util.Base64
import java.util.Date
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = [
        "auth.issuer=https://issuer.example.test",
        "auth.api-audience=test-portfolio-api",
        "auth.google.client-id=fixture-client",
        "auth.google.admin-subject=configured-admin-sub",
        "auth.google.client-secret=fixture-secret",
        "auth.devhub-mcp.enabled=true",
    ],
)
@ActiveProfiles("local")
@Import(GoogleLoginFlowTests.FixtureConfig::class)
@Testcontainers
class GoogleLoginFlowTests @Autowired constructor(
    @LocalServerPort port: Int,
    private val google: GoogleProviderFixture,
    private val jdbc: JdbcTemplate,
    private val users: AuthUserRepository,
) {
    private val origin = "http://127.0.0.1:$port"
    private val browserCookies = BrowserCookies()
    private val http = HttpClient.newBuilder().cookieHandler(browserCookies).build()
    private val json = JsonMapper.builder().build()

    @BeforeEach
    fun resetUsers() {
        jdbc.update("DELETE FROM auth_user_roles")
        jdbc.update("DELETE FROM auth_users")
        google.emailVerified = true
        google.cancelSelection = false
        google.subject = "fixture-user"
        google.email = "member@example.test"
    }

    @Test
    fun `Google login issues only USER tokens from our issuer and reuses its session`() {
        val first = redirect(get(authorization("portfolio-user", USER_CALLBACK, "openid email")))
        assertThat(first.path).isEqualTo("/oauth2/authorization/google")
        val provider = redirect(get(first))
        assertThat(query(provider)).doesNotContainKey("prompt")
        assertThat(provider.host).isEqualTo("127.0.0.1")
        assertThat(provider.port).isEqualTo(google.port)
        assertThat(query(provider)["code_challenge_method"]).isEqualTo("S256")

        val providerCallback = redirect(get(provider))
        assertThat(providerCallback.path).isEqualTo("/login/oauth2/code/google")
        val resume = redirect(get(providerCallback))
        val callback = redirect(get(resume))
        assertThat(callback.toString().substringBefore('?')).isEqualTo(USER_CALLBACK)
        assertThat(query(callback)["state"]).isEqualTo("service-state")
        val code = requireNotNull(query(callback)["code"])

        val token = token(code, "portfolio-user", "local-user-client-secret", USER_CALLBACK)
        assertThat(token.statusCode()).isEqualTo(200)
        val tokens = json.readTree(token.body())
        val decoder = decoder()
        val access = decoder.decode(tokens["access_token"].asString())
        val identity = decoder.decode(tokens["id_token"].asString())
        assertThat(access.subject).isEqualTo("google:fixture-user")
        assertThat(access.getClaimAsStringList("roles")).containsExactly("USER")
        assertThat(access.audience).containsExactly("test-portfolio-api")
        assertThat(identity.subject).isEqualTo(access.subject)
        assertThat(identity.audience).containsExactly("portfolio-user")
        assertThat(identity.getClaimAsString("email")).isEqualTo("member@example.test")
        assertThat(identity.getClaimAsBoolean("email_verified")).isTrue()
        assertThat(identity.getClaimAsString("nonce")).isEqualTo("service-nonce")
        assertThat(identity.claims).doesNotContainKey("roles")
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM auth_users", Int::class.java)).isEqualTo(1)
        assertThat(registeredRoles()).containsExactly("USER")

        val sso = redirect(get(authorization("portfolio-user", USER_CALLBACK, "openid email")))
        assertThat(sso.toString().substringBefore('?')).isEqualTo(USER_CALLBACK)
        assertThat(query(sso)["code"]).isNotBlank()

        val denied = redirect(get(authorization("portfolio-admin", ADMIN_CALLBACK, "openid")))
        assertThat(denied.toString().substringBefore('?')).isEqualTo(ADMIN_CALLBACK)
        assertThat(query(denied)["error"]).isEqualTo("access_denied")
    }

    @Test
    fun `a database admin can use all three clients with client-specific token privileges`() {
        login(USER_CLIENT, USER_CALLBACK, "openid email")
        grantAdmin()

        val adminCode = requireNotNull(query(redirect(get(authorization(ADMIN_CLIENT, ADMIN_CALLBACK, "openid"))))["code"])
        val adminToken = token(adminCode, ADMIN_CLIENT, ADMIN_SECRET, ADMIN_CALLBACK)
        assertThat(adminToken.statusCode()).isEqualTo(200)
        val tokens = json.readTree(adminToken.body())
        val access = decoder().decode(tokens["access_token"].asString())
        assertThat(access.subject).isEqualTo("google:fixture-user")
        assertThat(access.getClaimAsStringList("roles")).containsExactlyInAnyOrder("USER", "ADMIN")
        assertThat(access.audience).containsExactly("test-portfolio-api")
        assertThat(access.expiresAt).isAfter(Instant.now())
        assertThat(Duration.between(access.issuedAt, access.expiresAt)).isEqualTo(Duration.ofMinutes(5))
        assertThat(decoder().decode(tokens["id_token"].asString()).audience).containsExactly(ADMIN_CLIENT)

        val userCode = requireNotNull(query(redirect(get(authorization(USER_CLIENT, USER_CALLBACK, "openid email"))))["code"])
        val userToken = token(userCode, USER_CLIENT, USER_SECRET, USER_CALLBACK)
        assertThat(userToken.statusCode()).isEqualTo(200)
        val userAccess = decoder().decode(json.readTree(userToken.body())["access_token"].asString())
        assertThat(userAccess.getClaimAsStringList("roles")).containsExactly("USER")
        assertThat(userAccess.audience).containsExactly("test-portfolio-api")

        val devhubCode = requireNotNull(query(redirect(get(authorization(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid"))))["code"])
        val devhubToken = token(devhubCode, DEVHUB_CLIENT, null, DEVHUB_CALLBACK)
        assertThat(devhubToken.statusCode()).isEqualTo(200)
        val devhubAccess = decoder().decode(json.readTree(devhubToken.body())["access_token"].asString())
        assertThat(devhubAccess.audience).containsExactly("devhub-api")
        assertThat(devhubAccess.getClaimAsStringList("roles")).containsExactlyInAnyOrder("USER", "ADMIN")
    }

    @Test
    fun `Devhub tokens reflect independent admin roles and their removal at exchange time`() {
        login(USER_CLIENT, USER_CALLBACK, "openid email")
        grantAdmin()
        jdbc.update("DELETE FROM auth_user_roles WHERE role_id = (SELECT id FROM auth_roles WHERE name = 'USER')")
        val adminCode = requireNotNull(query(redirect(get(authorization(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid"))))["code"])
        val adminToken = token(adminCode, DEVHUB_CLIENT, null, DEVHUB_CALLBACK)
        assertThat(adminToken.statusCode()).isEqualTo(200)
        assertThat(decoder().decode(json.readTree(adminToken.body())["access_token"].asString())
            .getClaimAsStringList("roles")).containsExactly("ADMIN")

        val pendingCode = requireNotNull(query(redirect(get(authorization(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid"))))["code"])
        jdbc.update("DELETE FROM auth_user_roles WHERE role_id = (SELECT id FROM auth_roles WHERE name = 'ADMIN')")
        val denied = token(pendingCode, DEVHUB_CLIENT, null, DEVHUB_CALLBACK)
        assertThat(denied.statusCode()).isEqualTo(400)
        assertThat(json.readTree(denied.body())["error"].asString()).isEqualTo("invalid_grant")
    }

    @Test
    fun `Devhub public client exchanges a PKCE code without a secret and obtains its own audience`() {
        val code = login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid")
        val response = token(code, DEVHUB_CLIENT, null, DEVHUB_CALLBACK, requestOrigin = DEVHUB_ORIGIN)
        assertThat(response.statusCode()).isEqualTo(200)
        assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).hasValue(DEVHUB_ORIGIN)
        assertThat(response.headers().firstValue("Access-Control-Allow-Credentials")).isEmpty()
        val tokens = json.readTree(response.body())
        val access = decoder().decode(tokens["access_token"].asString())
        val identity = decoder().decode(tokens["id_token"].asString())
        assertThat(access.audience).containsExactly("devhub-api")
        assertThat(access.subject).isEqualTo("google:fixture-user")
        assertThat(access.getClaimAsStringList("roles")).containsExactly("USER")
        assertThat(Duration.between(access.issuedAt, access.expiresAt)).isEqualTo(Duration.ofMinutes(5))
        assertThat(identity.audience).containsExactly(DEVHUB_CLIENT)
        assertThat(identity.subject).isEqualTo(access.subject)
        assertThat(identity.claims).doesNotContainKeys("email", "roles")
        assertThat(tokens.has("refresh_token")).isFalse()
    }

    @Test
    fun `Devhub account selection replaces the signed-in user and resumes the original code request`() {
        login(USER_CLIENT, USER_CALLBACK, "openid email")
        jdbc.update("DELETE FROM auth_user_roles")

        val state = "switch+state&value"
        val nonce = "switch+nonce&value"
        val provider = redirect(get(accountSelection("state" to state, "nonce" to nonce)))
        assertThat(provider.port).isEqualTo(google.port)
        assertThat(query(provider)).containsEntry("prompt", "select_account").containsEntry("code_challenge_method", "S256")
        assertThat(query(provider)["state"]).isNotEqualTo(state)

        google.subject = "selected-user"
        google.email = "selected@example.test"
        val googleCallback = redirect(get(provider))
        val resume = redirect(get(googleCallback))
        assertThat(resume.path).isEqualTo("/oauth2/authorize")
        assertThat(query(resume)).doesNotContainKey("prompt")
        val callback = redirect(get(resume))
        assertThat(callback.toString().substringBefore('?')).isEqualTo(DEVHUB_CALLBACK)
        assertThat(query(callback)["state"]).isEqualTo(state)

        val response = token(requireNotNull(query(callback)["code"]), DEVHUB_CLIENT, null, DEVHUB_CALLBACK)
        assertThat(response.statusCode()).isEqualTo(200)
        val tokens = json.readTree(response.body())
        val decoder = decoder()
        val access = decoder.decode(tokens["access_token"].asString())
        val identity = decoder.decode(tokens["id_token"].asString())
        assertThat(access.subject).isEqualTo("google:selected-user")
        assertThat(access.getClaimAsStringList("roles")).containsExactly("USER")
        assertThat(access.audience).containsExactly("devhub-api")
        assertThat(identity.subject).isEqualTo(access.subject)
        assertThat(identity.getClaimAsString("nonce")).isEqualTo(nonce)

        val sso = redirect(get(authorization(USER_CLIENT, USER_CALLBACK, "openid email")))
        val userResponse = token(requireNotNull(query(sso)["code"]), USER_CLIENT, USER_SECRET, USER_CALLBACK)
        assertThat(userResponse.statusCode()).isEqualTo(200)
        assertThat(decoder.decode(json.readTree(userResponse.body())["id_token"].asString()).subject)
            .isEqualTo(access.subject)
    }

    @Test
    fun `canceling the Google chooser returns Devhub state and keeps the existing SSO session`() {
        login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid")
        val provider = redirect(get(accountSelection("state" to "canceled+state")))
        assertThat(query(provider)["prompt"]).isEqualTo("select_account")

        val otherClient = redirect(get(silentAuthorization(USER_CLIENT, USER_CALLBACK, "openid email")))
        assertThat(otherClient.toString().substringBefore('?')).isEqualTo(USER_CALLBACK)
        assertThat(query(otherClient)["code"]).isNotBlank()

        google.cancelSelection = true
        val googleCallback = redirect(get(provider))
        assertThat(query(googleCallback)["error"]).isEqualTo("access_denied")
        val wrongStateCallback = URI.create(
            "${googleCallback.toString().substringBefore('?')}?${form(query(googleCallback) + ("state" to "wrong-state"))}",
        )
        assertThat(redirect(get(wrongStateCallback)).path).isEqualTo("/login")

        val canceled = redirect(get(googleCallback))
        assertThat(canceled.toString().substringBefore('?')).isEqualTo(DEVHUB_CALLBACK)
        assertThat(query(canceled)).containsExactlyInAnyOrderEntriesOf(
            mapOf("error" to "access_denied", "state" to "canceled+state"),
        )
        assertThat(redirect(get(googleCallback)).path).isEqualTo("/login")

        val sso = redirect(get(authorization(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid")))
        val response = token(requireNotNull(query(sso)["code"]), DEVHUB_CLIENT, null, DEVHUB_CALLBACK)
        assertThat(response.statusCode()).isEqualTo(200)
        assertThat(decoder().decode(json.readTree(response.body())["id_token"].asString()).subject)
            .isEqualTo("google:fixture-user")
    }

    @Test
    fun `Devhub account selection validates registered redirect scope and PKCE before Google`() {
        login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid")
        val unregistered = get(accountSelection("redirect_uri" to "$DEVHUB_ORIGIN/other-callback"))
        assertThat(unregistered.statusCode()).isEqualTo(400)
        assertThat(unregistered.headers().firstValue("Location")).isEmpty()

        val invalidScope = redirect(get(accountSelection("scope" to "openid email")))
        assertThat(query(invalidScope)["error"]).isEqualTo("invalid_scope")
        val invalidPkce = redirect(get(accountSelection("code_challenge_method" to "plain")))
        assertThat(query(invalidPkce)["error"]).isEqualTo("invalid_request")

        val provider = redirect(get(accountSelection()))
        assertThat(provider.port).isEqualTo(google.port)
        assertThat(query(provider)["prompt"]).isEqualTo("select_account")
    }

    @Test
    fun `Portfolio can start account selection and share the new identity with Devhub`() {
        login(USER_CLIENT, USER_CALLBACK, "openid email")
        val fields = query(authorization(USER_CLIENT, USER_CALLBACK, "openid email")) + ("prompt" to "select_account")
        val provider = redirect(get(URI.create("$origin/oauth2/authorize?${form(fields)}")))
        assertThat(query(provider)["prompt"]).isEqualTo("select_account")
        google.subject = "portfolio-selected-user"
        val result = redirect(get(redirect(get(redirect(get(provider))))))
        assertThat(result.toString().substringBefore('?')).isEqualTo(USER_CALLBACK)
        val code = requireNotNull(query(result)["code"])
        val portfolioTokens = token(code, USER_CLIENT, USER_SECRET, USER_CALLBACK)
        assertThat(portfolioTokens.statusCode()).isEqualTo(200)
        val portfolioIdentity = decoder().decode(json.readTree(portfolioTokens.body())["id_token"].asString())
        assertThat(portfolioIdentity.subject).isEqualTo("google:portfolio-selected-user")

        val devhub = redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK)))
        assertThat(decoder().decode(devhubIdentity(requireNotNull(query(devhub)["code"]))).subject)
            .isEqualTo(portfolioIdentity.subject)
    }

    @Test
    fun `Devhub can silently exchange a new PKCE code for the same signed-in user`() {
        val hint = devhubIdentity(login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid"))
        val callback = redirect(get(devhubAuthorization(
            "prompt" to "none", "id_token_hint" to hint, "nonce" to "renew-nonce", "state" to "renew-state",
        )))
        assertThat(callback.toString().substringBefore('?')).isEqualTo(DEVHUB_CALLBACK)
        assertThat(query(callback)["state"]).isEqualTo("renew-state")
        val identity = decoder().decode(devhubIdentity(requireNotNull(query(callback)["code"])))
        assertThat(identity.subject).isEqualTo("google:fixture-user")
        assertThat(identity.getClaimAsString("nonce")).isEqualTo("renew-nonce")

        val malformed = redirect(get(devhubAuthorization("prompt" to "none", "id_token_hint" to "invalid")))
        assertThat(query(malformed)["error"]).isEqualTo("invalid_request")
    }

    @Test
    fun `registered clients recover from the persistent cookie after browser and issuer restart`() {
        val first = redirect(get(authorization(USER_CLIENT, USER_CALLBACK, "openid email")))
        val callback = redirect(get(redirect(get(first))))
        val signIn = get(callback)
        val cookieHeader = signIn.headers().allValues("Set-Cookie").single { it.startsWith("$SSO_COOKIE=") }
        assertThat(cookieHeader).contains("Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=604800")
            .doesNotContain("Domain=")
        val userCallback = redirect(get(redirect(signIn)))
        assertThat(token(requireNotNull(query(userCallback)["code"]), USER_CLIENT, USER_SECRET, USER_CALLBACK).statusCode())
            .isEqualTo(200)
        grantAdmin()

        // The old JVM's servlet session, authorization service, and Google client state are absent in this instance.
        SpringApplicationBuilder(AuthServerApplication::class.java, FixtureConfig::class.java)
            .profiles("local")
            .run(
                "--server.port=0", "--auth.issuer=$ISSUER", "--auth.api-audience=test-portfolio-api",
                "--auth.google.client-id=fixture-client", "--auth.google.client-secret=fixture-secret",
                "--auth.devhub-mcp.enabled=false",
                "--spring.datasource.url=${oracle.jdbcUrl}", "--spring.datasource.username=${oracle.username}",
                "--spring.datasource.password=${oracle.password}",
            ).use { restarted ->
                val webServer = requireNotNull((restarted as ServletWebServerApplicationContext).webServer)
                val otherOrigin = "http://127.0.0.1:${webServer.port}"
                for (path in listOf("oauth-authorization-server", "openid-configuration")) {
                    val discovery = json.readTree(get(URI.create("$otherOrigin/.well-known/$path")).body())
                    assertThat(discovery.has("registration_endpoint")).isFalse()
                    assertThat(discovery.path("scopes_supported").map { it.asString() }).doesNotContainAnyElementsOf(DevhubMcp.supportedScopes)
                }
                assertThat(registerOrca("http://127.0.0.1:49152/callback", otherOrigin).statusCode()).isGreaterThanOrEqualTo(300)
                // Compare against Spring's unmodified token and revoke chains on the disabled instance.
                for (client in listOf(USER_CLIENT, DEVHUB_CLIENT)) {
                    for (revoke in listOf(false, true)) {
                        val baseline = refresh("invalid", client, otherOrigin, revoke = revoke)
                        val enabled = refresh("invalid", client, revoke = revoke)
                        assertThat(enabled.statusCode()).isEqualTo(baseline.statusCode())
                        assertThat(enabled.body() == baseline.body()).isTrue()
                    }
                }
                val reopened = browserWith(requireNotNull(browserCookies.persistent), otherOrigin)
                for ((client, callbackUri, scope, secret) in listOf(
                    ClientFlow(USER_CLIENT, USER_CALLBACK, "openid email", USER_SECRET),
                    ClientFlow(ADMIN_CLIENT, ADMIN_CALLBACK, "openid", ADMIN_SECRET),
                    ClientFlow(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid", null),
                )) {
                    val result = redirect(get(silentAuthorization(client, callbackUri, scope, otherOrigin), browser = reopened))
                    assertThat(result.toString().substringBefore('?')).isEqualTo(callbackUri)
                    val newTokens = token(requireNotNull(query(result)["code"]), client, secret, callbackUri, tokenOrigin = otherOrigin)
                    assertThat(newTokens.statusCode()).isEqualTo(200)
                    val access = decoder(otherOrigin).decode(json.readTree(newTokens.body())["access_token"].asString())
                    assertThat(access.subject).isEqualTo("google:fixture-user")
                    assertThat(access.audience).containsExactly(if (client == DEVHUB_CLIENT) "devhub-api" else "test-portfolio-api")
                }

                jdbc.update("DELETE FROM auth_user_roles WHERE role_id = (SELECT id FROM auth_roles WHERE name = 'ADMIN')")
                val denied = redirect(get(silentAuthorization(ADMIN_CLIENT, ADMIN_CALLBACK, endpoint = otherOrigin), browser = reopened))
                assertThat(query(denied)["error"]).isEqualTo("access_denied")
                val devhub = redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK, endpoint = otherOrigin), browser = reopened))
                val devhubTokens = token(requireNotNull(query(devhub)["code"]), DEVHUB_CLIENT, null, DEVHUB_CALLBACK, tokenOrigin = otherOrigin)
                val devhubAccess = decoder(otherOrigin).decode(json.readTree(devhubTokens.body())["access_token"].asString())
                assertThat(devhubAccess.getClaimAsStringList("roles")).containsExactly("USER")
                jdbc.update("DELETE FROM auth_user_roles")
                val afterRevocation = browserWith(requireNotNull(browserCookies.persistent), otherOrigin)
                val allRevoked = redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK, endpoint = otherOrigin), browser = afterRevocation))
                assertThat(query(allRevoked)["error"]).isEqualTo("access_denied")
            }
    }

    @Test
    fun `persistent cookie rotates without extending its absolute deadline and has a bounded overlap`() {
        login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid")
        val original = requireNotNull(browserCookies.persistent)
        val expiresAt = jdbc.queryForObject("SELECT expires_at FROM auth_browser_sessions", Long::class.java)
        jdbc.update("UPDATE auth_browser_sessions SET rotate_after = 0")

        val request = HttpRequest.newBuilder(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK))
            .header("Accept", "text/html").build()
        val first = browserWith(original).sendAsync(request, HttpResponse.BodyHandlers.ofString())
        val second = browserWith(original).sendAsync(request, HttpResponse.BodyHandlers.ofString())
        val responses = listOf(first.get(10, TimeUnit.SECONDS), second.get(10, TimeUnit.SECONDS))
        responses.forEach { assertThat(query(redirect(it))["code"]).isNotBlank() }
        val replacement = responses.flatMap { it.headers().allValues("Set-Cookie") }.single { it.startsWith("$SSO_COOKIE=") }
        val newCookie = HttpCookie.parse(replacement).single()
        assertThat(newCookie.value).isNotEqualTo(original.value)
        assertThat(jdbc.queryForObject("SELECT expires_at FROM auth_browser_sessions", Long::class.java)).isEqualTo(expiresAt)

        jdbc.update("UPDATE auth_browser_sessions SET previous_until = 0")
        assertLoginRequired(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK), browser = browserWith(original))), "service-state")
        assertThat(query(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK), browser = browserWith(newCookie))))["code"])
            .isNotBlank()
    }

    @Test
    fun `central logout checks origin and header then revokes the cookie and unexchanged codes`() {
        val exchanged = login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid")
        val issued = token(exchanged, DEVHUB_CLIENT, null, DEVHUB_CALLBACK)
        val cookie = requireNotNull(browserCookies.persistent)
        val reopened = browserWith(cookie)
        val pending = requireNotNull(query(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK), browser = reopened)))["code"])

        assertThat(preflight("/session/logout", DEVHUB_ORIGIN, "POST", "X-Auth-Session").headers()
            .firstValue("Access-Control-Allow-Credentials")).hasValue("true")
        assertThat(logout("https://unregistered.youngwon.me", "logout", reopened).statusCode()).isEqualTo(403)
        assertThat(logout(null, "logout", reopened).statusCode()).isEqualTo(403)
        assertThat(logout(DEVHUB_ORIGIN, null, reopened).statusCode()).isEqualTo(403)
        assertThat(query(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK), browser = reopened)))["code"]).isNotBlank()

        val ended = logout(DEVHUB_ORIGIN, "logout", reopened)
        assertThat(ended.statusCode()).isEqualTo(204)
        assertThat(ended.headers().firstValue("Access-Control-Allow-Origin")).hasValue(DEVHUB_ORIGIN)
        assertThat(ended.headers().allValues("Set-Cookie")).anyMatch { it.startsWith("$SSO_COOKIE=") && "Max-Age=0" in it }
        assertThat(logout(DEVHUB_ORIGIN, "logout", reopened).statusCode()).isEqualTo(204)
        assertLoginRequired(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK), browser = browserWith(cookie))), "service-state")
        assertLoginRequired(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK))), "service-state")
        val invalid = token(pending, DEVHUB_CLIENT, null, DEVHUB_CALLBACK)
        assertThat(json.readTree(invalid.body())["error"].asString()).isEqualTo("invalid_grant")
        assertThat(decoder().decode(json.readTree(issued.body())["access_token"].asString()).expiresAt).isAfter(Instant.now())
    }

    @Test
    fun `idle and absolute expiry require interaction after browser reopen and allow a new login`() {
        for (deadline in listOf("idle_until", "expires_at")) {
            login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid")
            val expired = browserWith(requireNotNull(browserCookies.persistent))
            val pending = requireNotNull(query(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK))))["code"])
            jdbc.update("UPDATE auth_browser_sessions SET $deadline = 0")
            assertLoginRequired(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK), browser = expired)), "service-state")
            val invalid = token(pending, DEVHUB_CLIENT, null, DEVHUB_CALLBACK)
            assertThat(json.readTree(invalid.body())["error"].asString()).isEqualTo("invalid_grant")
        }
        assertThat(devhubIdentity(login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid"))).isNotBlank()
    }

    @Test
    fun `Devhub silent requests return login required when the issuer session is gone`() {
        val anonymous = redirect(get(devhubAuthorization("prompt" to "none", "state" to "no-session")))
        assertLoginRequired(anonymous, "no-session")
        val invalidPkce = redirect(get(devhubAuthorization("prompt" to "none", "code_challenge_method" to "plain")))
        assertThat(query(invalidPkce)["error"]).isEqualTo("invalid_request")

        val hint = devhubIdentity(login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid"))
        val logout = URI.create("$origin/connect/logout?${form(mapOf("id_token_hint" to hint))}")
        assertThat(get(logout).statusCode()).isBetween(200, 399)
        val absent = redirect(get(devhubAuthorization("prompt" to "none", "id_token_hint" to hint, "state" to "ended+session")))
        assertLoginRequired(absent, "ended+session")
    }

    @Test
    fun `Devhub silent requests with the previous account hint cannot authorize the newly selected account`() {
        val hint = devhubIdentity(login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid"))
        val previous = requireNotNull(browserCookies.persistent)
        val pending = requireNotNull(query(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK))))["code"])
        val provider = redirect(get(accountSelection()))
        google.subject = "selected-user"
        val resume = redirect(get(redirect(get(provider))))
        val changed = redirect(get(resume))
        val selectedIdentity = decoder().decode(devhubIdentity(requireNotNull(query(changed)["code"])))
        assertThat(selectedIdentity.subject).isEqualTo("google:selected-user")

        val mismatch = redirect(get(devhubAuthorization("prompt" to "none", "id_token_hint" to hint, "state" to "old+user")))
        assertLoginRequired(mismatch, "old+user")
        assertLoginRequired(redirect(get(silentAuthorization(DEVHUB_CLIENT, DEVHUB_CALLBACK), browser = browserWith(previous))), "service-state")
        assertThat(json.readTree(token(pending, DEVHUB_CLIENT, null, DEVHUB_CALLBACK).body())["error"].asString())
            .isEqualTo("invalid_grant")
        val userSso = redirect(get(authorization(USER_CLIENT, USER_CALLBACK, "openid email")))
        assertThat(query(userSso)["code"]).isNotBlank()
    }

    @Test
    fun `Devhub public client requires S256 PKCE and registered scope`() {
        val uri = authorization(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid")
        val noChallenge = URI.create("$origin/oauth2/authorize?${form(query(uri) - "code_challenge" - "code_challenge_method")}")
        assertThat(query(redirect(get(noChallenge)))["error"]).isEqualTo("invalid_request")
        val plainChallenge = URI.create("$origin/oauth2/authorize?${form(query(uri) + ("code_challenge_method" to "plain"))}")
        assertThat(query(redirect(get(plainChallenge)))["error"]).isEqualTo("invalid_request")
        assertThat(query(redirect(get(authorization(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid email"))))["error"])
            .isEqualTo("invalid_scope")
        val code = login(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid")
        val wrongCallback = authorization(DEVHUB_CLIENT, "$DEVHUB_ORIGIN/other-callback", "openid")
        val rejected = get(wrongCallback)
        assertThat(rejected.statusCode()).isEqualTo(400)
        assertThat(rejected.headers().firstValue("Location")).isEmpty()
        val response = token(code, DEVHUB_CLIENT, null, DEVHUB_CALLBACK, "b".repeat(64))
        assertThat(response.statusCode()).isGreaterThanOrEqualTo(400)
        assertThat(json.readTree(response.body()).has("access_token")).isFalse()
    }

    private val mcpCallback = "http://127.0.0.1:49152/callback"
    private val mcpClient = requireNotNull(DevhubMcp.clientId(mcpCallback))

    private fun mcpTokens(): tools.jackson.databind.JsonNode {
        google.subject = "configured-admin-sub"
        if (browserCookies.persistent == null) login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
        val code = requireNotNull(query(redirect(get(mcpAuthorization(mcpClient, mcpCallback))))["code"])
        val response = token(code, mcpClient, null, mcpCallback, resource = DevhubMcp.RESOURCE)
        assertThat(response.statusCode()).isEqualTo(200)
        return json.readTree(response.body())
    }

    private fun refresh(
        credential: String, client: String = mcpClient, endpoint: String = origin,
        resource: String? = DevhubMcp.RESOURCE, extra: String = "", revoke: Boolean = false,
    ): HttpResponse<String> {
        val fields = if (revoke) mapOf("client_id" to client, "token" to credential, "token_type_hint" to "refresh_token")
        else buildMap {
            put("client_id", client)
            put("grant_type", "refresh_token")
            put("refresh_token", credential)
            resource?.let { put("resource", it) }
        }
        val path = if (revoke) "revoke" else "token"
        val request = HttpRequest.newBuilder(URI.create("$endpoint/oauth2/$path"))
            .apply {
                if (client == USER_CLIENT) {
                    val basic = Base64.getEncoder().encodeToString("$USER_CLIENT:$USER_SECRET".toByteArray())
                    header("Authorization", "Basic $basic")
                }
            }
            .header("Content-Type", "application/x-www-form-urlencoded;charset=UTF-8")
            .POST(HttpRequest.BodyPublishers.ofString(form(fields) + extra)).build()
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString())
    }

    private fun decide(page: URI, client: String, scopes: Set<String>): HttpResponse<String> {
        val body = form(mapOf("client_id" to client, "state" to query(page).getValue("state"))) +
            scopes.joinToString("") { "&" + form(mapOf("scope" to it)) }
        val request = HttpRequest.newBuilder(URI.create("$origin/oauth2/authorize"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body)).build()
        return http.send(request, HttpResponse.BodyHandlers.ofString())
    }

    private val scrumResource = "https://devhub-api.youngwon.me/mcp/scrum"
    private val scrumScope = "devhub:scrums:read devhub:scrums:write"

    private fun scrumClient(scope: String = scrumScope): String {
        val response = registerOrca(mcpCallback, scope = scope)
        assertThat(response.statusCode()).isEqualTo(201)
        val registration = json.readTree(response.body())
        assertThat(registration["scope"].asString().split(" ")).containsExactlyInAnyOrderElementsOf(scope.split(" "))
        return registration["client_id"].asString()
    }

    private fun scrumRequest(client: String, scope: String = scrumScope, resource: String = scrumResource) =
        mcpAuthorization(client, mcpCallback, mapOf("scope" to scope, "resource" to resource))

    private fun scrumCode(client: String, scopes: Set<String> = DevhubMcp.scrumScopes): String {
        val page = redirect(get(scrumRequest(client, DevhubMcp.format(scopes))))
        assertThat(page.path).isEqualTo(McpConsent.PATH)
        val html = get(page).body()
        assertThat(html).contains(scrumResource, mcpCallback, "스크럼 회의와 진행 상황 조회", DevhubMcp.SCRUM_READ)
            .doesNotContain("초안", "공개", "devhub:drafts:")
        if (DevhubMcp.SCRUM_WRITE in scopes) {
            assertThat(html).contains("스크럼 회의 진행", DevhubMcp.SCRUM_WRITE)
        } else {
            assertThat(html).doesNotContain("스크럼 회의 진행", DevhubMcp.SCRUM_WRITE)
        }
        val callback = redirect(decide(page, client, scopes))
        assertThat(callback.toString().substringBefore('?')).isEqualTo(mcpCallback)
        assertThat(query(callback)["state"]).isEqualTo("service-state")
        return query(callback).getValue("code")
    }

    private fun checkScrumTokens(response: HttpResponse<String>, scope: String = scrumScope): String {
        assertThat(response.statusCode()).isEqualTo(200)
        val tokens = json.readTree(response.body())
        assertThat(tokens["scope"].asString().split(" ")).containsExactlyInAnyOrderElementsOf(scope.split(" "))
        assertThat(tokens.has("id_token")).isFalse()
        val jwt = decoder().decode(tokens["access_token"].asString())
        assertThat(jwt.audience).containsExactly(scrumResource)
        assertThat(jwt.subject).isEqualTo("google:configured-admin-sub")
        assertThat(jwt.getClaimAsStringList("roles")).containsExactly("ADMIN")
        assertThat(jwt.claims["scope"]).isEqualTo(scope)
        assertThat(Duration.between(jwt.issuedAt, jwt.expiresAt)).isEqualTo(Duration.ofHours(24))
        return tokens["refresh_token"].asString()
    }

    @Test
    fun `Scrum starts its own Google login and authorization codes stay bound to the registered client`() {
        val client = scrumClient()
        google.subject = "configured-admin-sub"
        var next = scrumRequest(client)
        repeat(5) { next = redirect(get(next)) }
        assertThat(next.path).isEqualTo(McpConsent.PATH)
        val callback = redirect(decide(next, client, DevhubMcp.scrumScopes))
        val code = query(callback).getValue("code")
        checkScrumTokens(token(code, client, null, mcpCallback, resource = scrumResource))

        val draft = query(redirect(get(mcpAuthorization(mcpClient, mcpCallback)))).getValue("code")
        val scrum = scrumCode(client)
        for (response in listOf(
            token(draft, client, null, mcpCallback, resource = scrumResource),
            token(scrum, mcpClient, null, mcpCallback, resource = DevhubMcp.RESOURCE),
        )) {
            assertThat(response.statusCode()).isIn(400, 401)
            assertThat(json.readTree(response.body()).has("access_token")).isFalse()
        }
    }

    @Test
    fun `Scrum registration and authorization isolate resources and require read for write`() {
        val client = scrumClient()
        val reader = scrumClient(DevhubMcp.SCRUM_READ)
        assertThat(client).isEqualTo(scrumClient("devhub:scrums:write devhub:scrums:read"))
        assertThat(client).isNotIn(reader, mcpClient)
        assertThat(reader).isNotEqualTo(mcpClient)
        val mixed = "$scrumScope ${DevhubMcp.SCOPE}"
        for (scope in listOf(mixed, DevhubMcp.SCRUM_WRITE)) {
            assertThat(registerOrca(mcpCallback, scope = scope).statusCode()).isEqualTo(400)
        }
        assertThat(registerOrca(mcpCallback, scope = scrumScope, resource = DevhubMcp.RESOURCE).statusCode()).isEqualTo(400)
        assertThat(registerOrca(mcpCallback, scope = null, resource = scrumResource).statusCode()).isEqualTo(400)
        google.subject = "configured-admin-sub"
        login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
        for (request in listOf(
            scrumRequest(mcpClient), scrumRequest(reader), mcpAuthorization(client, mcpCallback),
            scrumRequest(client, mixed), scrumRequest(client, DevhubMcp.SCRUM_WRITE),
        )) assertThat(query(redirect(get(request)))["error"]).isEqualTo("invalid_scope")
        for (request in listOf(
            scrumRequest(client, resource = DevhubMcp.RESOURCE), scrumRequest(mcpClient, DevhubMcp.SCOPE),
            URI.create("${scrumRequest(client)}&resource=${DevhubMcp.RESOURCE}"),
        )) assertThat(query(redirect(get(request)))["error"]).isEqualTo("invalid_target")
        val page = redirect(get(scrumRequest(client)))
        val denied = decide(page, client, setOf(DevhubMcp.SCRUM_WRITE))
        assertThat(query(redirect(denied))["error"]).isEqualTo("access_denied")
    }

    @Test
    fun `Scrum code exchange rotation narrowing and retries cannot cross draft grants`() {
        val draft = mcpTokens()["refresh_token"].asString()
        val client = scrumClient()
        val code = scrumCode(client)
        fun exchange(resource: String, extra: String = "") = token(code, client, null, mcpCallback, resource = resource, extra = extra)
        assertThat(exchange(DevhubMcp.RESOURCE).statusCode()).isEqualTo(400)
        assertThat(exchange(scrumResource, "&resource=${DevhubMcp.RESOURCE}").statusCode()).isEqualTo(400)
        assertThat(exchange(scrumResource, "&scope=${DevhubMcp.SCOPE}").statusCode()).isEqualTo(400)
        assertThat(token(code, client, null, mcpCallback, "b".repeat(64), resource = scrumResource).statusCode()).isIn(400, 401)
        val first = checkScrumTokens(exchange(scrumResource))
        assertThat(exchange(scrumResource).statusCode()).isEqualTo(400)
        fun renew(token: String, extra: String = "") = refresh(token, client, resource = scrumResource, extra = extra)
        for (response in listOf(
            refresh(first), refresh(first, client), renew(draft), refresh(draft, resource = scrumResource),
            refresh(draft, extra = "&scope=${DevhubMcp.SCRUM_READ}"), renew(first, "&scope=${DevhubMcp.SCOPE}"),
            renew(first, "&scope=${DevhubMcp.SCRUM_WRITE}"), renew(first, "&resource=${DevhubMcp.RESOURCE}"),
        )) assertThat(response.statusCode()).isEqualTo(400)
        val second = checkScrumTokens(renew(first))
        assertThat(second != first).isTrue()
        assertThat(checkScrumTokens(renew(first)) == second).isTrue()
        val narrow = "&scope=${DevhubMcp.SCRUM_READ}"
        val third = checkScrumTokens(renew(second, narrow), DevhubMcp.SCRUM_READ)
        assertThat(renew(second).statusCode()).isEqualTo(400)
        assertThat(checkScrumTokens(renew(second, narrow), DevhubMcp.SCRUM_READ) == third).isTrue()
        assertThat(renew(first).statusCode()).isEqualTo(400)
        assertThat(renew(third).statusCode()).isEqualTo(400)
        val original = json.readTree(refresh(draft).body())
        assertThat(decoder().decode(original["access_token"].asString()).audience).containsExactly(DevhubMcp.RESOURCE)
    }

    @Test
    fun `Scrum reauthorization requires new consent and cannot expand a previous approval`() {
        google.subject = "configured-admin-sub"
        login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
        val client = scrumClient()
        fun issue(code: String) = token(code, client, null, mcpCallback, resource = scrumResource)
        val read = checkScrumTokens(issue(scrumCode(client, setOf(DevhubMcp.SCRUM_READ))), DevhubMcp.SCRUM_READ)
        val write = checkScrumTokens(issue(scrumCode(client)))
        val extra = "&" + form(mapOf("scope" to scrumScope))
        assertThat(refresh(read, client, resource = scrumResource, extra = extra).statusCode()).isEqualTo(400)
        checkScrumTokens(refresh(read, client, resource = scrumResource), DevhubMcp.SCRUM_READ)
        val pending = scrumCode(client)
        jdbc.update("DELETE FROM auth_user_roles WHERE role_id = (SELECT id FROM auth_roles WHERE name = 'ADMIN')")
        assertThat(issue(pending).statusCode()).isEqualTo(400)
        assertThat(refresh(write, client, resource = scrumResource).statusCode()).isEqualTo(400)
        assertThat(query(redirect(get(scrumRequest(client))))["error"]).isEqualTo("access_denied")
    }

    @Test
    fun `Orca consent isolates old and new connections across retries and 49 hours idle`() {
        val old = mcpTokens()["refresh_token"].asString()
        val scopes = DevhubMcp.draftScopes
        val scope = scopes.reversed().joinToString(" ")
        val registration = json.readTree(registerOrca(mcpCallback, scope = scope).body())
        val client = registration["client_id"].asString()
        assertThat(client).isNotEqualTo(mcpClient)
        assertThat(registration["scope"].asString().split(" ")).containsExactlyInAnyOrderElementsOf(scopes)
        val fields = mapOf("scope" to scope)
        assertThat(query(redirect(get(mcpAuthorization(mcpClient, mcpCallback, fields))))["error"]).isEqualTo("invalid_scope")
        fun consent() = redirect(get(mcpAuthorization(client, mcpCallback, fields))).also {
            assertThat(it.path).isEqualTo(McpConsent.PATH)
            assertThat(query(it)).doesNotContainKey("code")
            val page = get(it)
            assertThat(page.statusCode()).isEqualTo(200)
            assertThat(page.body()).contains(mcpCallback, DevhubMcp.RESOURCE, "조회", "작성", "선택한 버전 공개", "허용", "취소")
        }
        val cancelled = consent()
        assertThat(query(redirect(decide(cancelled, client, emptySet())))["error"]).isEqualTo("access_denied")
        assertThat(decide(cancelled, client, scopes).statusCode()).isEqualTo(400)
        val page = consent()
        val code = query(redirect(decide(page, client, scopes))).getValue("code")
        val tokens = json.readTree(token(code, client, null, mcpCallback, resource = DevhubMcp.RESOURCE).body())
        fun checkScope(result: tools.jackson.databind.JsonNode, expected: Set<String>) {
            assertThat(result["scope"].asString().split(" ")).containsExactlyInAnyOrderElementsOf(expected)
            val jwt = decoder().decode(result["access_token"].asString())
            assertThat(jwt.getClaimAsString("scope").split(" ")).containsExactlyInAnyOrderElementsOf(expected)
        }
        checkScope(tokens, scopes)
        consent() // Reusing a port must never reuse approval.
        val current = tokens["refresh_token"].asString()
        jdbc.update("UPDATE auth_mcp_grants SET idle_until = idle_until - 49 * 3600")
        jdbc.update("DELETE FROM auth_browser_sessions")
        val extra = "&" + form(fields)
        assertThat(refresh(old, client).statusCode()).isEqualTo(400)
        assertThat(json.readTree(refresh(old, extra = extra).body())["error"].asString()).isEqualTo("invalid_scope")
        checkScope(json.readTree(refresh(old).body()), setOf(DevhubMcp.SCOPE))
        val renewed = json.readTree(refresh(current, client).body())
        checkScope(renewed, scopes)
        val retry = json.readTree(refresh(current, client, extra = extra).body())
        checkScope(retry, scopes)
        assertThat(retry["refresh_token"] == renewed["refresh_token"]).isTrue()
        val next = renewed["refresh_token"].asString()
        val narrow = json.readTree(refresh(next, client, extra = "&scope=devhub:drafts:read").body())
        checkScope(narrow, setOf(DevhubMcp.SCOPE))
        assertThat(refresh(next, client).statusCode()).isEqualTo(400)
        val last = narrow["refresh_token"].asString()
        assertThat(refresh(last, client, revoke = true).statusCode()).isEqualTo(200)
        assertThat(refresh(last, client).statusCode()).isEqualTo(400)
    }

    @Test
    fun `legacy DCR and V3 inserts remain read only while a broader client can request less`() {
        val legacy = json.readTree(registerOrca(mcpCallback, scope = null).body())
        assertThat(legacy["client_id"].asString()).isEqualTo(mcpClient)
        assertThat(legacy["scope"].asString()).isEqualTo(DevhubMcp.SCOPE)
        assertThat(registerOrca(mcpCallback, scope = "openid").statusCode()).isEqualTo(400)
        mcpTokens()
        val old = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { it.toByte() })
        val digest = MessageDigest.getInstance("SHA-256").digest(old.toByteArray())
        jdbc.update(
            """INSERT INTO auth_mcp_grants (grant_id, user_id, client_id, current_hash, idle_until)
               SELECT SYS_GUID(), user_id, client_id, ?, idle_until FROM auth_mcp_grants""", digest,
        )
        jdbc.update(
            """INSERT INTO auth_mcp_tokens (token_hash, grant_id)
               SELECT current_hash, grant_id FROM auth_mcp_grants WHERE current_hash = ?""", digest,
        )
        assertThat(refresh(old, extra = "&scope=devhub:drafts:write").statusCode()).isEqualTo(400)
        assertThat(json.readTree(refresh(old).body())["scope"].asString()).isEqualTo(DevhubMcp.SCOPE)

        val all = DevhubMcp.format(DevhubMcp.draftScopes)
        val client = json.readTree(registerOrca(mcpCallback, scope = all).body())["client_id"].asString()
        val subset = setOf(DevhubMcp.SCOPE, DevhubMcp.WRITE)
        val request = mcpAuthorization(client, mcpCallback, mapOf("scope" to DevhubMcp.format(subset)))
        val page = redirect(get(request))
        val html = get(page).body()
        assertThat(html.contains("비공개 초안 작성 및 수정") && html.contains(DevhubMcp.WRITE)).isTrue()
        assertThat(html.contains("선택한 버전 공개") || html.contains(DevhubMcp.PUBLISH)).isFalse()
        val code = query(redirect(decide(page, client, subset))).getValue("code")
        val tokens = json.readTree(token(code, client, null, mcpCallback, resource = DevhubMcp.RESOURCE).body())
        val credential = tokens["refresh_token"].asString()
        assertThat(refresh(credential, client, extra = "&scope=devhub:drafts:publish").statusCode()).isEqualTo(400)
        assertThat(json.readTree(refresh(credential, client).body())["scope"].asString()).isEqualTo(DevhubMcp.format(subset))
        val readCode = query(redirect(get(mcpAuthorization(client, mcpCallback)))).getValue("code")
        val read = json.readTree(token(readCode, client, null, mcpCallback, resource = DevhubMcp.RESOURCE).body())
        assertThat(read["scope"].asString()).isEqualTo(DevhubMcp.SCOPE)
    }

    @Test
    fun `consent cannot survive a new browser session for the same admin`() {
        google.subject = "configured-admin-sub"
        login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
        val scope = DevhubMcp.format(DevhubMcp.draftScopes)
        val client = json.readTree(registerOrca(mcpCallback, scope = scope).body())["client_id"].asString()
        val request = mcpAuthorization(client, mcpCallback, mapOf("scope" to scope))
        val stale = redirect(get(request))
        assertThat(get(stale).statusCode()).isEqualTo(200)
        jdbc.update("DELETE FROM auth_browser_sessions")
        login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
        assertThat(get(stale).statusCode()).isEqualTo(400)
        val denied = query(redirect(decide(stale, client, DevhubMcp.draftScopes)))
        assertThat(denied).containsEntry("error", "access_denied").doesNotContainKey("code")
        val fresh = redirect(get(request))
        assertThat(get(fresh).statusCode()).isEqualTo(200)
        val code = query(redirect(decide(fresh, client, DevhubMcp.draftScopes))).getValue("code")
        assertThat(token(code, client, null, mcpCallback, resource = DevhubMcp.RESOURCE).statusCode()).isEqualTo(200)
    }

    @Test
    fun `ordinary users and unrelated admins cannot open elevated MCP consent`() {
        val scope = DevhubMcp.format(DevhubMcp.draftScopes)
        val client = json.readTree(registerOrca(mcpCallback, scope = scope).body())["client_id"].asString()
        val request = mcpAuthorization(client, mcpCallback, mapOf("scope" to scope))
        val scrum = scrumRequest(scrumClient())
        login(USER_CLIENT, USER_CALLBACK, "openid email")
        assertThat(query(redirect(get(request)))["error"]).isEqualTo("access_denied")
        assertThat(query(redirect(get(scrum)))["error"]).isEqualTo("access_denied")
        grantAdmin()
        assertThat(query(redirect(get(request)))["error"]).isEqualTo("access_denied")
        assertThat(query(redirect(get(scrum)))["error"]).isEqualTo("access_denied")
    }

    @Test
    fun `MCP resumes after 49 hours on a new instance without cookies and rotates beyond the first deadline`() {
        val initial = mcpTokens()
        val access = decoder().decode(initial["access_token"].asString())
        val deadline = requireNotNull(access.issuedAt).plus(Duration.ofHours(24))
        assertThat(access.expiresAt).isEqualTo(deadline)
        val validator = org.springframework.security.oauth2.jwt.JwtTimestampValidator(Duration.ZERO)
        validator.setClock(java.time.Clock.fixed(deadline.plusSeconds(1), java.time.ZoneOffset.UTC))
        assertThat(validator.validate(access).hasErrors()).isTrue()
        jdbc.update("DELETE FROM auth_browser_sessions")
        jdbc.update("UPDATE auth_mcp_grants SET idle_until = idle_until - 49 * 3600")
        val first = initial["refresh_token"].asString()
        SpringApplicationBuilder(AuthServerApplication::class.java, FixtureConfig::class.java)
            .profiles("local")
            .run(
                "--server.port=0", "--auth.issuer=$ISSUER", "--auth.api-audience=test-portfolio-api",
                "--auth.google.client-id=fixture-client", "--auth.google.client-secret=fixture-secret",
                "--auth.devhub-mcp.enabled=true", "--auth.google.admin-subject=configured-admin-sub",
                "--spring.datasource.url=${oracle.jdbcUrl}", "--spring.datasource.username=${oracle.username}",
                "--spring.datasource.password=${oracle.password}",
            ).use { restarted ->
                val server = requireNotNull((restarted as ServletWebServerApplicationContext).webServer)
                val endpoint = "http://127.0.0.1:${server.port}"
                val response = refresh(first, endpoint = endpoint)
                assertThat(response.statusCode()).isEqualTo(200)
                assertThat(response.headers().firstValue("Cache-Control")).hasValue("no-store")
                val tokens = json.readTree(response.body())
                assertThat(tokens["expires_in"].asInt()).isEqualTo(86400)
                assertThat(tokens["token_type"].asString()).isEqualTo("Bearer")
                assertThat(tokens["scope"].asString()).isEqualTo(DevhubMcp.SCOPE)
                val renewed = decoder(endpoint).decode(tokens["access_token"].asString())
                assertThat(renewed.subject).isEqualTo(access.subject)
                assertThat(renewed.audience).containsExactly(DevhubMcp.RESOURCE)
                assertThat(renewed.claims["scope"]).isEqualTo(DevhubMcp.SCOPE)
                assertThat(renewed.getClaimAsStringList("roles")).containsExactly("ADMIN")
                assertThat(Duration.between(renewed.issuedAt, renewed.expiresAt)).isEqualTo(Duration.ofHours(24))
                val next = tokens["refresh_token"].asString()
                assertThat(first != next).isTrue()
                // Simulate losing the response at Orca's timeout and retrying on a different server.
                jdbc.update("UPDATE auth_mcp_grants SET retry_until = retry_until - 15")
                fun deadlines() = jdbc.queryForMap("SELECT idle_until, retry_until FROM auth_mcp_grants")
                val before = deadlines()
                val retryResponse = refresh(first)
                assertThat(retryResponse.statusCode()).isEqualTo(200)
                val retry = json.readTree(retryResponse.body())
                assertThat(retry["refresh_token"].asString() == next).isTrue()
                assertThat(retry["access_token"] == tokens["access_token"]).isTrue()
                assertThat(retry["expires_in"].asInt()).isBetween(86371, 86385)
                assertThat(deadlines()).isEqualTo(before)
                jdbc.update("UPDATE auth_mcp_grants SET idle_until = idle_until - 29 * 86400")
                val again = refresh(next, extra = "&scope=devhub%3Adrafts%3Aread")
                assertThat(again.statusCode()).isEqualTo(200)
                val latest = json.readTree(again.body())["refresh_token"].asString()
                assertThat(refresh(first).statusCode()).isEqualTo(400)
                assertThat(refresh(latest).statusCode()).isEqualTo(400)
            }
    }

    @Test
    fun `MCP refresh rejects client and parameter changes and revokes expired or unauthorized grants`() {
        val first = mcpTokens()["refresh_token"].asString()
        for (response in listOf(
            refresh(first, client = "devhub-mcp-orca-49153"),
            refresh(first, resource = null), refresh(first, resource = "$DEVHUB_ORIGIN/"),
            refresh(first, extra = "&resource=${DevhubMcp.RESOURCE}"), refresh(first, extra = "&scope=openid"),
            refresh(first, extra = "&client_id=$mcpClient"), refresh(first, extra = "&client_secret=invalid"),
        )) assertThat(response.statusCode()).isIn(400, 401)
        val revoked = refresh(first, revoke = true)
        assertThat(revoked.statusCode()).isEqualTo(200)
        assertThat(revoked.body()).isEmpty()
        assertThat(revoked.headers().firstValue("Content-Type")).isEmpty()
        assertThat(refresh(first).statusCode()).isEqualTo(400)
        val expired = mcpTokens()["refresh_token"].asString()
        jdbc.update("UPDATE auth_mcp_grants SET idle_until = idle_until - 30 * 86400")
        assertThat(refresh(expired).statusCode()).isEqualTo(400)
        val removed = mcpTokens()["refresh_token"].asString()
        jdbc.update("DELETE FROM auth_user_roles WHERE role_id = (SELECT id FROM auth_roles WHERE name = 'ADMIN')")
        assertThat(refresh(removed).statusCode()).isEqualTo(400)
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM auth_mcp_tokens", Int::class.java)).isZero()
    }

    @Test
    fun `a late retry or loss of admin during retry invalidates the successor`() {
        val first = mcpTokens()["refresh_token"].asString()
        val next = json.readTree(refresh(first).body())["refresh_token"].asString()
        jdbc.update("UPDATE auth_mcp_grants SET retry_until = retry_until - 30")
        assertThat(refresh(first).statusCode()).isEqualTo(400)
        assertThat(refresh(next).statusCode()).isEqualTo(400)

        val current = mcpTokens()["refresh_token"].asString()
        val rotated = json.readTree(refresh(current).body())["refresh_token"].asString()
        jdbc.update("DELETE FROM auth_user_roles WHERE role_id = (SELECT id FROM auth_roles WHERE name = 'ADMIN')")
        assertThat(refresh(current).statusCode()).isEqualTo(400)
        assertThat(refresh(rotated).statusCode()).isEqualTo(400)
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM auth_mcp_tokens", Int::class.java)).isZero()
    }

    @Test
    fun `concurrent MCP requests receive one identical usable successor`() {
        val first = mcpTokens()["refresh_token"].asString()
        val start = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val requests = List(2) { pool.submit<HttpResponse<String>> { start.await(); refresh(first) } }
            start.countDown()
            val results = requests.map { it.get(10, TimeUnit.SECONDS) }
            assertThat(results.map { it.statusCode() }).containsExactly(200, 200)
            val pairs = results.map { json.readTree(it.body()) }
            for (key in listOf("access_token", "refresh_token")) {
                assertThat(pairs.first()[key] == pairs.last()[key]).isTrue()
            }
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM auth_mcp_tokens", Int::class.java)).isEqualTo(2)
            assertThat(refresh(pairs.first()["refresh_token"].asString()).statusCode()).isEqualTo(200)
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun `code-only MCP registration cannot acquire refresh credentials`() {
        val grants = listOf("authorization_code")
        val registration = json.readTree(registerOrca(mcpCallback, grants = grants).body())
        val client = registration["client_id"].asString()
        assertThat(client).isNotEqualTo(mcpClient)
        assertThat(registration["grant_types"].map { it.asString() }).isEqualTo(grants)
        google.subject = "configured-admin-sub"
        login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
        val code = requireNotNull(query(redirect(get(mcpAuthorization(client, mcpCallback))))["code"])
        val result = token(code, client, null, mcpCallback, resource = DevhubMcp.RESOURCE)
        assertThat(result.statusCode()).isEqualTo(200)
        assertThat(json.readTree(result.body()).has("refresh_token")).isFalse()
        assertThat(registerOrca(mcpCallback, grants = listOf("refresh_token")).statusCode()).isEqualTo(400)
    }

    @Test
    fun `Orca registers its bound loopback callback and exchanges an SSO code for a narrow MCP token`() {
        val listener = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        listener.createContext("/callback") { exchange ->
            val body = exchange.requestURI.rawQuery.toByteArray(UTF_8)
            exchange.sendResponseHeaders(200, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        listener.start()
        try {
            val callback = "http://127.0.0.1:${listener.address.port}/callback"
            for (path in listOf("oauth-authorization-server", "openid-configuration")) {
                val discovery = json.readTree(get(URI.create("$origin/.well-known/$path")).body())
                assertThat(discovery["revocation_endpoint"].asString()).isEqualTo("$ISSUER/oauth2/revoke")
                assertThat(discovery["revocation_endpoint_auth_methods_supported"].map { it.asString() }).contains("none")
                assertThat(discovery["grant_types_supported"].map { it.asString() }).contains("refresh_token")
                assertThat(discovery["issuer"].asString()).isEqualTo(ISSUER)
                assertThat(discovery["registration_endpoint"].asString()).isEqualTo("$ISSUER${DevhubMcp.REGISTRATION_PATH}")
                assertThat(discovery["code_challenge_methods_supported"].map { it.asString() }).containsExactly("S256")
                assertThat(discovery["token_endpoint_auth_methods_supported"].map { it.asString() }).contains("none")
                assertThat(discovery["scopes_supported"].map { it.asString() }).containsAll(DevhubMcp.supportedScopes).doesNotContain("offline_access")
            }
            val registration = registerOrca(callback)
            assertThat(registration.statusCode()).isEqualTo(201)
            assertThat(registration.headers().firstValue("Cache-Control")).hasValue("no-store")
            assertThat(registeredRoles()).isEmpty()
            val client = json.readTree(registration.body())
            assertThat(client["redirect_uris"].map { it.asString() }).containsExactly(callback)
            assertThat(client["grant_types"].map { it.asString() }).containsExactly("authorization_code", "refresh_token")
            assertThat(client["token_endpoint_auth_method"].asString()).isEqualTo("none")
            assertThat(client["scope"].asString()).isEqualTo(DevhubMcp.SCOPE)
            assertThat(client.has("client_secret")).isFalse()

            google.subject = "configured-admin-sub"
            login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
            val browser = browserWith(requireNotNull(browserCookies.persistent))
            val address = redirect(get(mcpAuthorization(client["client_id"].asString(), callback), browser = browser))
            assertThat(address.toString().substringBefore('?')).isEqualTo(callback)
            val returned = get(address, browser = HttpClient.newHttpClient())
            assertThat(returned.statusCode()).isEqualTo(200)
            val parameters = parseForm(returned.body())
            assertThat(parameters["state"]).isEqualTo("service-state")

            val exchange = token(requireNotNull(parameters["code"]), client["client_id"].asString(), null, callback, resource = DevhubMcp.RESOURCE)
            assertThat(exchange.statusCode()).isEqualTo(200)
            val tokens = json.readTree(exchange.body())
            assertThat(tokens["expires_in"].asInt()).isBetween(86399, 86400)
            assertThat(tokens.has("id_token")).isFalse()
            assertThat(tokens.has("refresh_token")).isTrue()
            val access = decoder().decode(tokens["access_token"].asString())
            assertThat(Duration.between(access.issuedAt, access.expiresAt)).isEqualTo(Duration.ofHours(24))
            assertThat(access.subject).isEqualTo("google:configured-admin-sub")
            assertThat(access.audience).containsExactly(DevhubMcp.RESOURCE)
            assertThat(access.claims["scope"]).isEqualTo(DevhubMcp.SCOPE)
            assertThat(access.getClaimAsStringList("roles")).containsExactly("ADMIN")
        } finally {
            listener.stop(0)
        }
    }

    @Test
    fun `Orca authorization requires its exact callback S256 scope and one resource at both endpoints`() {
        val callback = "http://127.0.0.1:49152/callback"
        for (invalid in listOf("http://localhost:49152/callback", "$callback?next=/", "http://127.0.0.1:65536/callback")) {
            val response = registerOrca(invalid)
            assertThat(response.statusCode()).isEqualTo(400)
            assertThat(json.readTree(response.body())["error"].asString()).isEqualTo("invalid_redirect_uri")
        }
        val client = json.readTree(registerOrca(callback).body())["client_id"].asString()
        google.subject = "configured-admin-sub"
        login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
        val changedPort = get(mcpAuthorization(client, "http://127.0.0.1:49153/callback"))
        assertThat(changedPort.statusCode()).isEqualTo(400)
        assertThat(changedPort.headers().firstValue("Location")).isEmpty()
        for ((error, fields) in listOf(
            "invalid_request" to mapOf("code_challenge_method" to "plain"),
            "invalid_scope" to mapOf("scope" to "openid"),
            "invalid_scope" to mapOf("scope" to null),
            "invalid_target" to mapOf("resource" to null),
            "invalid_target" to mapOf("resource" to "${DevhubMcp.RESOURCE}/"),
        )) {
            assertThat(query(redirect(get(mcpAuthorization(client, callback, fields))))["error"]).isEqualTo(error)
        }
        val duplicate = URI.create("${mcpAuthorization(client, callback)}&${form(mapOf("resource" to DevhubMcp.RESOURCE))}")
        assertThat(query(redirect(get(duplicate)))["error"]).isEqualTo("invalid_target")

        val code = requireNotNull(query(redirect(get(mcpAuthorization(client, callback))))["code"])
        for (resource in listOf(null, "https://devhub-api.youngwon.me/")) {
            val response = token(code, client, null, callback, resource = resource)
            assertThat(response.statusCode()).isEqualTo(400)
            assertThat(json.readTree(response.body())["error"].asString()).isEqualTo("invalid_target")
        }
        val wrongVerifier = token(code, client, null, callback, "b".repeat(64), resource = DevhubMcp.RESOURCE)
        assertThat(json.readTree(wrongVerifier.body()).has("access_token")).isFalse()
        assertThat(token(code, client, null, callback, resource = DevhubMcp.RESOURCE).statusCode()).isEqualTo(200)
    }

    @Test
    fun `MCP authorization excludes other admins and rechecks the configured admin at exchange`() {
        val callback = "http://127.0.0.1:49152/callback"
        val client = json.readTree(registerOrca(callback).body())["client_id"].asString()
        val authorization = mcpAuthorization(client, callback)
        login(USER_CLIENT, USER_CALLBACK, "openid email")
        grantAdmin()
        assertThat(query(redirect(get(authorization)))["error"]).isEqualTo("access_denied")

        google.subject = "configured-admin-sub"
        google.email = "configured@example.test"
        val browser = HttpClient.newBuilder().cookieHandler(BrowserCookies()).build()
        var next = authorization
        repeat(5) { next = redirect(get(next, browser = browser)) }
        val code = requireNotNull(query(next)["code"])
        jdbc.update("DELETE FROM auth_user_roles WHERE role_id = (SELECT id FROM auth_roles WHERE name = 'ADMIN')")
        val response = token(code, client, null, callback, resource = DevhubMcp.RESOURCE)
        assertThat(response.statusCode()).isEqualTo(400)
        assertThat(json.readTree(response.body())["error"].asString()).isEqualTo("invalid_grant")
    }

    @Test
    fun `Devhub CORS is limited to the exact origin discovery JWKS and token endpoint`() {
        val discovery = get(URI.create("$origin/.well-known/openid-configuration"), DEVHUB_ORIGIN)
        assertThat(discovery.statusCode()).isEqualTo(200)
        assertThat(discovery.headers().firstValue("Access-Control-Allow-Origin")).hasValue(DEVHUB_ORIGIN)
        assertThat(json.readTree(discovery.body())["token_endpoint_auth_methods_supported"].map { it.asString() })
            .contains("none", "client_secret_basic")
        val oauthMetadata = get(URI.create("$origin/.well-known/oauth-authorization-server"))
        assertThat(oauthMetadata.statusCode()).isEqualTo(200)
        assertThat(json.readTree(oauthMetadata.body())["token_endpoint_auth_methods_supported"].map { it.asString() })
            .contains("none", "client_secret_basic")
        val jwks = get(URI.create("$origin/oauth2/jwks"), DEVHUB_ORIGIN)
        assertThat(jwks.statusCode()).isEqualTo(200)
        assertThat(jwks.headers().firstValue("Access-Control-Allow-Origin")).hasValue(DEVHUB_ORIGIN)
        val preflight = preflight("/oauth2/token", DEVHUB_ORIGIN, "POST")
        assertThat(preflight.statusCode()).isBetween(200, 299)
        assertThat(preflight.headers().firstValue("Access-Control-Allow-Origin")).hasValue(DEVHUB_ORIGIN)
        assertThat(preflight.headers().firstValue("Access-Control-Allow-Credentials")).isEmpty()
        for ((label, denied) in listOf(
            "different origin" to preflight("/oauth2/token", "http://localhost:5174", "POST"),
            "unsupported method" to preflight("/oauth2/token", DEVHUB_ORIGIN, "GET"),
        )) {
            assertThat(denied.statusCode()).describedAs(label).isEqualTo(403)
            assertThat(denied.headers().firstValue("Access-Control-Allow-Origin")).isEmpty()
        }
        val unrelated = preflight("/oauth2/authorize", DEVHUB_ORIGIN, "GET")
        assertThat(unrelated.headers().firstValue("Access-Control-Allow-Origin")).isEmpty()
    }

    @Test
    fun `configured Google subject receives ADMIN while the user client stays restricted`() {
        google.subject = "configured-admin-sub"
        val code = login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
        val admin = token(code, ADMIN_CLIENT, ADMIN_SECRET, ADMIN_CALLBACK)
        assertThat(admin.statusCode()).isEqualTo(200)
        val jwt = decoder().decode(json.readTree(admin.body())["access_token"].asString())
        assertThat(jwt.getClaimAsStringList("roles")).containsExactlyInAnyOrder("USER", "ADMIN")
        val userCode = requireNotNull(query(redirect(get(authorization(USER_CLIENT, USER_CALLBACK, "openid email"))))["code"])
        val user = token(userCode, USER_CLIENT, USER_SECRET, USER_CALLBACK)
        assertThat(user.statusCode()).isEqualTo(200)
        assertThat(decoder().decode(json.readTree(user.body())["access_token"].asString()).getClaimAsStringList("roles"))
            .containsExactly("USER")

        assertThat(users.registerGoogleUser(google.subject, google.email)).containsExactlyInAnyOrder("ADMIN", "USER")
        jdbc.update("DELETE FROM auth_user_roles WHERE role_id = (SELECT id FROM auth_roles WHERE name = 'ADMIN')")
        assertThat(users.registerGoogleUser(google.subject, google.email)).containsExactlyInAnyOrder("ADMIN", "USER")
        assertThat(users.registerGoogleUser("another-google-sub", google.email)).containsExactly("USER")
    }

    @Test
    fun `concurrent registration is unique and an email match does not inherit roles`() {
        val executor = Executors.newFixedThreadPool(2)
        try {
            val start = CountDownLatch(1)
            val registrations = List(2) {
                executor.submit<Set<String>> {
                    start.await()
                    users.registerGoogleUser("fixture-user", "member@example.test")
                }
            }
            start.countDown()
            registrations.forEach { assertThat(it.get(10, TimeUnit.SECONDS)).containsExactly("USER") }
        } finally {
            executor.shutdownNow()
        }
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM auth_users", Int::class.java)).isEqualTo(1)
        assertThat(registeredRoles()).containsExactly("USER")

        grantAdmin()
        assertThat(users.registerGoogleUser("different-sub", "member@example.test")).containsExactly("USER")
        assertThat(users.rolesFor("fixture-user")).containsExactlyInAnyOrder("USER", "ADMIN")
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM auth_users", Int::class.java)).isEqualTo(2)
    }

    @Test
    fun `an admin-role removal is enforced even for a previously issued code and signed-in session`() {
        login(USER_CLIENT, USER_CALLBACK, "openid email")
        grantAdmin()
        val adminCode = requireNotNull(query(redirect(get(authorization(ADMIN_CLIENT, ADMIN_CALLBACK, "openid"))))["code"])

        jdbc.update("DELETE FROM auth_user_roles WHERE role_id = (SELECT id FROM auth_roles WHERE name = 'ADMIN')")
        val denied = token(adminCode, ADMIN_CLIENT, ADMIN_SECRET, ADMIN_CALLBACK)
        assertThat(denied.statusCode()).isEqualTo(400)
        assertThat(json.readTree(denied.body())["error"].asString()).isEqualTo("invalid_grant")
        val next = redirect(get(authorization(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")))
        assertThat(query(next)["error"]).isEqualTo("access_denied")
    }

    @Test
    fun `an administrator can start login from the admin client with Google`() {
        jdbc.update("INSERT INTO auth_users (google_sub, email) VALUES (?, ?)", "fixture-user", "old@example.test")
        grantAdmin()
        google.email = "new@example.test"
        val code = login(ADMIN_CLIENT, ADMIN_CALLBACK, "openid")
        val response = token(code, ADMIN_CLIENT, ADMIN_SECRET, ADMIN_CALLBACK)
        assertThat(response.statusCode()).isEqualTo(200)
        val access = decoder().decode(json.readTree(response.body())["access_token"].asString())
        assertThat(access.getClaimAsStringList("roles")).containsExactly("ADMIN")
        assertThat(jdbc.queryForObject("SELECT email FROM auth_users", String::class.java)).isEqualTo("new@example.test")
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM auth_users", Int::class.java)).isEqualTo(1)
        val denied = redirect(get(authorization(USER_CLIENT, USER_CALLBACK, "openid email")))
        assertThat(query(denied)["error"]).isEqualTo("access_denied")
    }

    @Test
    fun `the issuer advertises public signing keys and requires PKCE`() {
        val discovery = get(URI.create("$origin/.well-known/openid-configuration"))
        assertThat(discovery.statusCode()).isEqualTo(200)
        val metadata = json.readTree(discovery.body())
        assertThat(metadata["issuer"].asString()).isEqualTo(ISSUER)
        assertThat(metadata["jwks_uri"].asString()).isEqualTo("$ISSUER/oauth2/jwks")
        assertThat(metadata["code_challenge_methods_supported"].map { it.asString() }).contains("S256")

        val jwks = get(URI.create("$origin/oauth2/jwks"))
        assertThat(jwks.statusCode()).isEqualTo(200)
        assertThat(JWKSet.parse(jwks.body()).keys).hasSize(1).allMatch { !it.isPrivate }

        val uri = authorization(USER_CLIENT, USER_CALLBACK, "openid email")
        val noChallenge = URI.create("$origin/oauth2/authorize?${form(query(uri) - "code_challenge" - "code_challenge_method")}")
        assertThat(query(redirect(get(noChallenge)))["error"]).isEqualTo("invalid_request")
        val code = login(USER_CLIENT, USER_CALLBACK, "openid email")
        val wrongVerifier = token(code, USER_CLIENT, USER_SECRET, USER_CALLBACK, "b".repeat(64))
        assertThat(wrongVerifier.statusCode()).isEqualTo(400)
        assertThat(json.readTree(wrongVerifier.body())["error"].asString()).isEqualTo("invalid_grant")
    }

    @Test
    fun `an unverified Google email cannot complete service login`() {
        google.subject = "configured-admin-sub"
        google.emailVerified = false
        try {
            val first = redirect(get(authorization("portfolio-user", USER_CALLBACK, "openid email")))
            val provider = redirect(get(first))
            val providerCallback = redirect(get(provider))
            val failure = redirect(get(providerCallback))
            assertThat(failure.path).isEqualTo("/login")
            assertThat(failure.query).contains("error")
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM auth_users", Int::class.java)).isZero()
        } finally {
            google.emailVerified = true
        }
    }

    private fun login(client: String, callback: String, scope: String): String {
        val first = redirect(get(authorization(client, callback, scope)))
        assertThat(first.path).isEqualTo("/oauth2/authorization/google")
        val provider = redirect(get(first))
        val providerCallback = redirect(get(provider))
        val resume = redirect(get(providerCallback))
        val result = redirect(get(resume))
        assertThat(result.toString().substringBefore('?')).isEqualTo(callback)
        return requireNotNull(query(result)["code"])
    }

    private fun registeredRoles() = jdbc.queryForList(
        "SELECT r.name FROM auth_roles r JOIN auth_user_roles ur ON ur.role_id = r.id",
        String::class.java,
    )

    private fun grantAdmin() {
        assertThat(jdbc.update(
            "INSERT INTO auth_user_roles (user_id, role_id) SELECT u.id, r.id FROM auth_users u CROSS JOIN auth_roles r WHERE u.google_sub = ? AND r.name = 'ADMIN'",
            "fixture-user",
        )).isEqualTo(1)
    }

    private fun decoder(endpoint: String = origin) = NimbusJwtDecoder.withJwkSetUri("$endpoint/oauth2/jwks").build().apply {
        setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER))
    }

    private fun authorization(client: String, callback: String, scope: String): URI {
        val fields = mapOf(
            "response_type" to "code",
            "client_id" to client,
            "redirect_uri" to callback,
            "scope" to scope,
            "state" to "service-state",
            "nonce" to "service-nonce",
            "code_challenge" to challenge(VERIFIER),
            "code_challenge_method" to "S256",
        )
        return URI.create("$origin/oauth2/authorize?${form(fields)}")
    }

    private fun registerOrca(
        callback: String, registrationOrigin: String = origin,
        grants: List<String> = listOf("authorization_code", "refresh_token"),
        scope: String? = DevhubMcp.SCOPE, resource: String? = null,
    ): HttpResponse<String> {
        val metadata = mapOf(
            "client_name" to "Orca",
            "redirect_uris" to listOf(callback),
            "grant_types" to grants,
            "response_types" to listOf("code"),
            "token_endpoint_auth_method" to "none",
            "scope" to scope,
            "resource" to resource,
        ).filterValues { it != null }
        val request = HttpRequest.newBuilder(URI.create("$registrationOrigin${DevhubMcp.REGISTRATION_PATH}"))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(metadata))).build()
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString())
    }

    private fun mcpAuthorization(client: String, callback: String, overrides: Map<String, String?> = emptyMap()): URI {
        val fields = query(authorization(client, callback, DevhubMcp.SCOPE)) - "nonce" + ("resource" to DevhubMcp.RESOURCE)
        val parameters = (fields + overrides).mapNotNull { (key, value) -> value?.let { key to it } }.toMap()
        return URI.create("$origin/oauth2/authorize?${form(parameters)}")
    }

    private fun accountSelection(vararg fields: Pair<String, String>): URI {
        return devhubAuthorization("prompt" to "select_account", *fields)
    }

    private fun devhubAuthorization(vararg fields: Pair<String, String>): URI {
        val request = query(authorization(DEVHUB_CLIENT, DEVHUB_CALLBACK, "openid"))
        return URI.create("$origin/oauth2/authorize?${form(request + fields)}")
    }

    private fun silentAuthorization(client: String, callback: String, scope: String = "openid", endpoint: String = origin): URI {
        val request = query(authorization(client, callback, scope)) + ("prompt" to "none")
        return URI.create("$endpoint/oauth2/authorize?${form(request)}")
    }

    private fun browserWith(cookie: HttpCookie, endpoint: String = origin): HttpClient {
        val cookies = BrowserCookies().apply { cookieStore.add(tlsUri(URI.create(endpoint)), cookie.clone() as HttpCookie) }
        return HttpClient.newBuilder().cookieHandler(cookies).build()
    }

    private data class ClientFlow(val client: String, val callback: String, val scope: String, val secret: String?)

    private fun devhubIdentity(code: String): String {
        val response = token(code, DEVHUB_CLIENT, null, DEVHUB_CALLBACK)
        assertThat(response.statusCode()).isEqualTo(200)
        return json.readTree(response.body())["id_token"].asString()
    }

    private fun assertLoginRequired(callback: URI, state: String) {
        assertThat(callback.toString().substringBefore('?')).isEqualTo(DEVHUB_CALLBACK)
        assertThat(query(callback)).containsExactlyInAnyOrderEntriesOf(mapOf("error" to "login_required", "state" to state))
    }

    private fun token(
        code: String, client: String, secret: String?, callback: String,
        verifier: String = VERIFIER, requestOrigin: String? = null, tokenOrigin: String = origin,
        resource: String? = null, extra: String = "",
    ): HttpResponse<String> {
        val fields = mutableMapOf(
            "grant_type" to "authorization_code",
            "code" to code,
            "redirect_uri" to callback,
            "code_verifier" to verifier,
        )
        resource?.let { fields["resource"] = it }
        val request = HttpRequest.newBuilder(URI.create("$tokenOrigin/oauth2/token"))
            .header("Content-Type", "application/x-www-form-urlencoded")
        if (secret == null) {
            fields["client_id"] = client
        } else {
            val credentials = Base64.getEncoder().encodeToString("$client:$secret".toByteArray(UTF_8))
            request.header("Authorization", "Basic $credentials")
        }
        requestOrigin?.let { request.header("Origin", it) }
        return http.send(request.POST(HttpRequest.BodyPublishers.ofString(form(fields) + extra)).build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun get(uri: URI, requestOrigin: String? = null, browser: HttpClient = http): HttpResponse<String> {
        val request = HttpRequest.newBuilder(uri).header("Accept", "text/html")
        requestOrigin?.let { request.header("Origin", it) }
        return browser.send(request.GET().build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun logout(requestOrigin: String?, header: String?, browser: HttpClient): HttpResponse<String> {
        val request = HttpRequest.newBuilder(URI.create("$origin/session/logout")).POST(HttpRequest.BodyPublishers.noBody())
        requestOrigin?.let { request.header("Origin", it) }
        header?.let { request.header("X-Auth-Session", it) }
        return browser.send(request.build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun preflight(path: String, requestOrigin: String, method: String, header: String = "Content-Type"): HttpResponse<String> =
        http.send(
            HttpRequest.newBuilder(URI.create("$origin$path"))
                .header("Origin", requestOrigin)
                .header("Access-Control-Request-Method", method)
                .header("Access-Control-Request-Headers", header)
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
                .build(),
            HttpResponse.BodyHandlers.ofString(),
        )

    private fun redirect(response: HttpResponse<String>): URI {
        assertThat(response.statusCode()).isEqualTo(302)
        return response.uri().resolve(response.headers().firstValue("Location").orElseThrow())
    }

    // The real ingress terminates TLS. The embedded Tomcat fixture carries the same Secure cookie over loopback.
    private class BrowserCookies : CookieManager() {
        val persistent: HttpCookie?
            get() = cookieStore.cookies.singleOrNull { it.name == SSO_COOKIE }

        override fun get(uri: URI, requestHeaders: Map<String, List<String>>): Map<String, List<String>> =
            super.get(tlsUri(uri), requestHeaders)

        override fun put(uri: URI, responseHeaders: Map<String, List<String>>) = super.put(tlsUri(uri), responseHeaders)
    }

    @TestConfiguration
    class FixtureConfig {
        @Bean(destroyMethod = "close")
        fun googleProviderFixture() = GoogleProviderFixture()

        @Bean
        @Primary
        fun fixtureRegistration(provider: GoogleProviderFixture): ClientRegistrationRepository {
            val registration = ClientRegistration.withRegistrationId("google")
                .clientId("fixture-client")
                .clientSecret("fixture-secret")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .scope("openid", "email")
                .authorizationUri(provider.origin + "/authorize")
                .tokenUri(provider.origin + "/token")
                .jwkSetUri(provider.origin + "/jwks")
                .issuerUri(provider.origin)
                .userInfoUri(provider.origin + "/userinfo")
                .userNameAttributeName("sub")
                .clientName("Google fixture")
                .clientSettings(ClientRegistration.ClientSettings.builder().requireProofKey(true).build())
                .build()
            return InMemoryClientRegistrationRepository(registration)
        }
    }

    companion object {
        @Container
        @JvmStatic
        val oracle = OracleContainer(DockerImageName.parse("gvenzl/oracle-free:slim-faststart"))
            .withStartupTimeout(Duration.ofMinutes(4))

        @JvmStatic
        @DynamicPropertySource
        fun database(registry: DynamicPropertyRegistry) {
            registry.add("spring.datasource.url", oracle::getJdbcUrl)
            registry.add("spring.datasource.username", oracle::getUsername)
            registry.add("spring.datasource.password", oracle::getPassword)
        }

        private const val ISSUER = "https://issuer.example.test"
        private const val SSO_COOKIE = "__Host-youngwon-sso"
        private const val USER_CLIENT = "portfolio-user"
        private const val ADMIN_CLIENT = "portfolio-admin"
        private const val USER_SECRET = "local-user-client-secret"
        private const val ADMIN_SECRET = "local-client-secret"
        private const val USER_CALLBACK = "http://127.0.0.1:3000/account/auth/callback"
        private const val ADMIN_CALLBACK = "http://127.0.0.1:9001/callback"
        private const val DEVHUB_CLIENT = "devhub-web"
        private const val DEVHUB_ORIGIN = "http://localhost:5173"
        private const val DEVHUB_CALLBACK = "http://localhost:5173/auth/callback"
        private const val VERIFIER = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

        private fun tlsUri(uri: URI): URI = URI.create("https://${uri.rawAuthority}${uri.rawPath}")
    }
}

class GoogleProviderFixture : AutoCloseable {
    private val key = RSAKeyGenerator(2048).keyID("fixture-google").generate()
    private val codes = ConcurrentHashMap<String, Map<String, String>>()
    private val json = JsonMapper.builder().build()
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    val port = server.address.port
    val origin = "http://127.0.0.1:$port"
    @Volatile
    var emailVerified = true
    @Volatile
    var email = "member@example.test"
    @Volatile
    var subject = "fixture-user"
    @Volatile
    var cancelSelection = false
    private val profile
        get() = mapOf(
            "sub" to subject,
            "email" to email,
            "email_verified" to emailVerified,
            "roles" to listOf("ADMIN"),
        )

    init {
        server.createContext("/authorize") { exchange ->
            val request = query(exchange.requestURI)
            val result = if (cancelSelection && request["prompt"] == "select_account") {
                "error" to "access_denied"
            } else {
                val code = UUID.randomUUID().toString()
                codes[code] = request
                "code" to code
            }
            val callback = requireNotNull(request["redirect_uri"])
            exchange.responseHeaders.add("Location", "$callback?${form(mapOf(result, "state" to requireNotNull(request["state"])))}")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/token") { exchange ->
            val parameters = parseForm(exchange.requestBody.bufferedReader().use { it.readText() })
            val request = codes.remove(parameters["code"] ?: "")
            val verifier = parameters["code_verifier"]
            if (request == null || verifier == null || challenge(verifier) != request["code_challenge"] ||
                parameters["client_id"] != "fixture-client" || parameters["client_secret"] != "fixture-secret" ||
                parameters["redirect_uri"] != request["redirect_uri"]) {
                exchange.respond(400, json.writeValueAsString(mapOf("error" to "invalid_grant")))
            } else {
                val now = Instant.now()
                val claims = JWTClaimsSet.Builder()
                    .issuer(origin)
                    .audience("fixture-client")
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plusSeconds(300)))
                    .claim("nonce", request["nonce"])
                profile.forEach { (name, value) -> claims.claim(name, value) }
                val idToken = SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.keyID).build(), claims.build())
                idToken.sign(RSASSASigner(key))
                exchange.respond(200, json.writeValueAsString(mapOf(
                    "id_token" to idToken.serialize(),
                    "access_token" to "fixture-google-access-token",
                    "token_type" to "Bearer",
                    "expires_in" to 300,
                    "scope" to "openid email",
                )))
            }
        }
        server.createContext("/jwks") { it.respond(200, JWKSet(key.toPublicJWK()).toString()) }
        server.createContext("/userinfo") { it.respond(200, json.writeValueAsString(profile)) }
        server.start()
    }

    override fun close() = server.stop(0)

    private fun HttpExchange.respond(status: Int, body: String) {
        val bytes = body.toByteArray(UTF_8)
        responseHeaders.add("Content-Type", "application/json")
        sendResponseHeaders(status, bytes.size.toLong())
        responseBody.use { it.write(bytes) }
    }
}

private fun challenge(verifier: String): String = Base64.getUrlEncoder().withoutPadding()
    .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(UTF_8)))

private fun form(fields: Map<String, String>): String =
    fields.entries.joinToString("&") { (name, value) -> "$name=${URLEncoder.encode(value, UTF_8)}" }

private fun query(uri: URI): Map<String, String> = parseForm(uri.rawQuery ?: "")

private fun parseForm(value: String): Map<String, String> = value.split('&')
    .filter { it.contains('=') }
    .associate { field ->
        val (name, content) = field.split('=', limit = 2)
        URLDecoder.decode(name, UTF_8) to URLDecoder.decode(content, UTF_8)
    }
