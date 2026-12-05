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
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.context.TestConfiguration
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Import
import org.springframework.context.annotation.Primary
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.test.context.ActiveProfiles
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
import java.util.Base64
import java.util.Date
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = [
        "auth.issuer=https://issuer.example.test",
        "auth.api-audience=test-portfolio-api",
        "auth.google.client-id=fixture-client",
        "auth.google.client-secret=fixture-secret",
    ],
)
@ActiveProfiles("local")
@Import(GoogleLoginFlowTests.FixtureConfig::class)
class GoogleLoginFlowTests @Autowired constructor(
    @LocalServerPort port: Int,
    private val google: GoogleProviderFixture,
) {
    private val origin = "http://127.0.0.1:$port"
    private val http = HttpClient.newBuilder().cookieHandler(CookieManager()).build()
    private val json = JsonMapper.builder().build()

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
        val decoder = NimbusJwtDecoder.withJwkSetUri("$origin/oauth2/jwks").build()
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER))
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

        val sso = redirect(get(authorization("portfolio-user", USER_CALLBACK, "openid email")))
        assertThat(sso.toString().substringBefore('?')).isEqualTo(USER_CALLBACK)
        assertThat(query(sso)["code"]).isNotBlank()

        val denied = redirect(get(authorization("portfolio-admin", ADMIN_CALLBACK, "openid")))
        assertThat(denied.toString().substringBefore('?')).isEqualTo(ADMIN_CALLBACK)
        assertThat(query(denied)["error"]).isEqualTo("access_denied")
    }

    @Test
    fun `an unverified Google email cannot complete service login`() {
        google.emailVerified = false
        try {
            val first = redirect(get(authorization("portfolio-user", USER_CALLBACK, "openid email")))
            val provider = redirect(get(first))
            val providerCallback = redirect(get(provider))
            val failure = redirect(get(providerCallback))
            assertThat(failure.path).isEqualTo("/login")
            assertThat(failure.query).contains("error")
        } finally {
            google.emailVerified = true
        }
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

    private fun token(code: String, client: String, secret: String, callback: String): HttpResponse<String> {
        val credentials = Base64.getEncoder().encodeToString("$client:$secret".toByteArray(UTF_8))
        val body = form(mapOf(
            "grant_type" to "authorization_code",
            "code" to code,
            "redirect_uri" to callback,
            "code_verifier" to VERIFIER,
        ))
        val request = HttpRequest.newBuilder(URI.create("$origin/oauth2/token"))
            .header("Authorization", "Basic $credentials")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build()
        return http.send(request, HttpResponse.BodyHandlers.ofString())
    }

    private fun get(uri: URI): HttpResponse<String> = http.send(
        HttpRequest.newBuilder(uri).header("Accept", "text/html").GET().build(),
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
        private const val ISSUER = "https://issuer.example.test"
        private const val USER_CALLBACK = "http://127.0.0.1:3000/account/auth/callback"
        private const val ADMIN_CALLBACK = "http://127.0.0.1:9001/callback"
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
    private val profile
        get() = mapOf(
            "sub" to "fixture-user",
            "email" to "member@example.test",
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
