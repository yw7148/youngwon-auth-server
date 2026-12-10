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
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.context.TestConfiguration
import org.springframework.boot.test.web.server.LocalServerPort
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
    private val http = HttpClient.newBuilder().cookieHandler(CookieManager()).build()
    private val json = JsonMapper.builder().build()

    @BeforeEach
    fun resetUsers() {
        jdbc.update("DELETE FROM auth_user_roles")
        jdbc.update("DELETE FROM auth_users")
        google.emailVerified = true
        google.subject = "fixture-user"
        google.email = "member@example.test"
    }

    @Test
    fun `Google login issues only USER tokens from our issuer and reuses its session`() {
        val first = redirect(get(authorization("portfolio-user", USER_CALLBACK, "openid email")))
        assertThat(first.path).isEqualTo("/oauth2/authorization/google")
        val provider = redirect(get(first))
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

    private fun decoder() = NimbusJwtDecoder.withJwkSetUri("$origin/oauth2/jwks").build().apply {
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

    private fun token(
        code: String, client: String, secret: String?, callback: String,
        verifier: String = VERIFIER, requestOrigin: String? = null,
    ): HttpResponse<String> {
        val fields = mutableMapOf(
            "grant_type" to "authorization_code",
            "code" to code,
            "redirect_uri" to callback,
            "code_verifier" to verifier,
        )
        val request = HttpRequest.newBuilder(URI.create("$origin/oauth2/token"))
            .header("Content-Type", "application/x-www-form-urlencoded")
        if (secret == null) {
            fields["client_id"] = client
        } else {
            val credentials = Base64.getEncoder().encodeToString("$client:$secret".toByteArray(UTF_8))
            request.header("Authorization", "Basic $credentials")
        }
        requestOrigin?.let { request.header("Origin", it) }
        return http.send(request.POST(HttpRequest.BodyPublishers.ofString(form(fields))).build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun get(uri: URI, requestOrigin: String? = null): HttpResponse<String> {
        val request = HttpRequest.newBuilder(uri).header("Accept", "text/html")
        requestOrigin?.let { request.header("Origin", it) }
        return http.send(request.GET().build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun preflight(path: String, requestOrigin: String, method: String): HttpResponse<String> =
        http.send(
            HttpRequest.newBuilder(URI.create("$origin$path"))
                .header("Origin", requestOrigin)
                .header("Access-Control-Request-Method", method)
                .header("Access-Control-Request-Headers", "Content-Type")
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
                .build(),
            HttpResponse.BodyHandlers.ofString(),
        )

    private fun redirect(response: HttpResponse<String>): URI {
        assertThat(response.statusCode()).isEqualTo(302)
        return response.uri().resolve(response.headers().firstValue("Location").orElseThrow())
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

        @JvmStatic
        @DynamicPropertySource
        fun database(registry: DynamicPropertyRegistry) {
            registry.add("spring.datasource.url", oracle::getJdbcUrl)
            registry.add("spring.datasource.username", oracle::getUsername)
            registry.add("spring.datasource.password", oracle::getPassword)
        }

        private const val ISSUER = "https://issuer.example.test"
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
            val code = UUID.randomUUID().toString()
            codes[code] = request
            val callback = requireNotNull(request["redirect_uri"])
            exchange.responseHeaders.add("Location", "$callback?${form(mapOf("code" to code, "state" to requireNotNull(request["state"])))}")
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
