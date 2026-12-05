package me.youngwon.auth

import com.nimbusds.jose.jwk.JWKSet
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.test.context.ActiveProfiles
import tools.jackson.databind.json.JsonMapper
import java.net.CookieManager
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.Base64

@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = ["auth.issuer=https://issuer.example.test", "auth.api-audience=test-portfolio-api"],
)
@ActiveProfiles("local")
class OidcFlowTests(@LocalServerPort port: Int) {
    private val origin = "http://127.0.0.1:$port"
    private val http = HttpClient.newBuilder().cookieHandler(CookieManager()).build()
    private val json = JsonMapper.builder().build()

    @Test
    fun `PKCE login issues ID and access tokens verifiable with the advertised keys`() {
        val discovery = get(URI.create("$origin/.well-known/openid-configuration"))
        assertThat(discovery.statusCode()).isEqualTo(200)
        val metadata = json.readTree(discovery.body())
        assertThat(metadata["issuer"].asString()).isEqualTo(ISSUER)
        assertThat(metadata["jwks_uri"].asString()).isEqualTo("$ISSUER/oauth2/jwks")
        assertThat(metadata["code_challenge_methods_supported"].map { it.asString() }).contains("S256")

        val jwks = get(protocolUri(metadata["jwks_uri"].asString()))
        assertThat(jwks.statusCode()).isEqualTo(200)
        val keys = JWKSet.parse(jwks.body()).keys
        assertThat(keys).hasSize(1).allMatch { !it.isPrivate }

        val code = loginAndGetCode(protocolUri(metadata["authorization_endpoint"].asString()))
        val tokenResponse = exchangeCode(protocolUri(metadata["token_endpoint"].asString()), code, VERIFIER)
        assertThat(tokenResponse.statusCode()).isEqualTo(200)
        val tokens = json.readTree(tokenResponse.body())
        assertThat(tokens["token_type"].asString()).isEqualToIgnoringCase("Bearer")

        val decoder = NimbusJwtDecoder.withJwkSetUri(protocolUri(metadata["jwks_uri"].asString()).toString())
            .build()
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(ISSUER))
        val accessToken = decoder.decode(tokens["access_token"].asString())
        val idToken = decoder.decode(tokens["id_token"].asString())

        assertThat(accessToken.headers["kid"]).isEqualTo(keys.single().keyID)
        assertThat(accessToken.issuer.toString()).isEqualTo(ISSUER)
        assertThat(accessToken.audience).containsExactly("test-portfolio-api")
        assertThat(accessToken.subject).isEqualTo("admin")
        assertThat(accessToken.getClaimAsStringList("roles")).containsExactly("ADMIN")
        assertThat(accessToken.expiresAt).isAfter(Instant.now())
        assertThat(Duration.between(accessToken.issuedAt, accessToken.expiresAt)).isEqualTo(Duration.ofMinutes(5))

        assertThat(idToken.audience).containsExactly(CLIENT_ID)
        assertThat(idToken.subject).isEqualTo(accessToken.subject)
        assertThat(idToken.getClaimAsString("nonce")).isEqualTo(NONCE)
        assertThat(idToken.claims).doesNotContainKey("roles")
    }

    @Test
    fun `authorization requires a challenge and rejects a different verifier`() {
        val authorize = URI.create("$origin/oauth2/authorize")
        val withoutChallenge = get(URI.create("$authorize?${form(authorizationParameters())}"))
        assertThat(query(redirect(withoutChallenge), "error")).isEqualTo("invalid_request")

        val code = loginAndGetCode(authorize)
        val invalidExchange = exchangeCode(URI.create("$origin/oauth2/token"), code, "b".repeat(64))
        assertThat(invalidExchange.statusCode()).isEqualTo(400)
        assertThat(json.readTree(invalidExchange.body())["error"].asString()).isEqualTo("invalid_grant")
    }

    @Test
    fun `local administrator cannot authorize the regular user client`() {
        val authorize = URI.create("$origin/oauth2/authorize")
        loginAndGetCode(authorize)
        val challenge = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(VERIFIER.toByteArray(UTF_8)))
        val parameters = authorizationParameters() + mapOf(
            "client_id" to "portfolio-user",
            "redirect_uri" to "http://127.0.0.1:3000/account/auth/callback",
            "scope" to "openid email",
            "code_challenge" to challenge,
            "code_challenge_method" to "S256",
        )
        val denied = redirect(get(URI.create("$authorize?${form(parameters)}")))
        assertThat(query(denied, "error")).isEqualTo("access_denied")
    }

    private fun loginAndGetCode(authorize: URI): String {
        val challenge = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(VERIFIER.toByteArray(UTF_8)))
        val parameters = authorizationParameters() + mapOf(
            "code_challenge" to challenge,
            "code_challenge_method" to "S256",
        )
        val loginPageUri = redirect(get(URI.create("$authorize?${form(parameters)}")))
        assertThat(loginPageUri.path).isEqualTo("/login")
        val loginPage = get(loginPageUri)
        assertThat(loginPage.statusCode()).isEqualTo(200)
        val csrf = requireNotNull(Regex("""name="_csrf"[^>]*value="([^"]+)"""").find(loginPage.body())) {
            "The login page must include a CSRF token."
        }.groupValues[1]
        val login = post(
            loginPageUri,
            mapOf("username" to "admin", "password" to "local-admin-password", "_csrf" to csrf),
        )
        val callback = redirect(get(redirect(login)))
        assertThat(callback.toString().substringBefore('?')).isEqualTo(REDIRECT_URI)
        assertThat(query(callback, "state")).isEqualTo(STATE)
        return query(callback, "code")
    }

    private fun exchangeCode(token: URI, code: String, verifier: String): HttpResponse<String> {
        val credentials = Base64.getEncoder().encodeToString("$CLIENT_ID:local-client-secret".toByteArray(UTF_8))
        return post(
            token,
            mapOf(
                "grant_type" to "authorization_code",
                "code" to code,
                "redirect_uri" to REDIRECT_URI,
                "code_verifier" to verifier,
            ),
            authorization = "Basic $credentials",
        )
    }

    private fun authorizationParameters() = mapOf(
        "response_type" to "code",
        "client_id" to CLIENT_ID,
        "redirect_uri" to REDIRECT_URI,
        "scope" to "openid",
        "state" to STATE,
        "nonce" to NONCE,
    )

    private fun get(uri: URI): HttpResponse<String> = http.send(
        HttpRequest.newBuilder(uri).header("Accept", "text/html").GET().build(),
        HttpResponse.BodyHandlers.ofString(),
    )

    private fun post(uri: URI, fields: Map<String, String>, authorization: String? = null): HttpResponse<String> {
        val request = HttpRequest.newBuilder(uri).header("Content-Type", "application/x-www-form-urlencoded")
        authorization?.let { request.header("Authorization", it) }
        return http.send(
            request.POST(HttpRequest.BodyPublishers.ofString(form(fields))).build(),
            HttpResponse.BodyHandlers.ofString(),
        )
    }

    private fun redirect(response: HttpResponse<String>): URI {
        assertThat(response.statusCode()).isEqualTo(302)
        return response.uri().resolve(response.headers().firstValue("Location").orElseThrow())
    }

    private fun protocolUri(advertisedUri: String): URI = URI.create(origin + URI.create(advertisedUri).rawPath)

    private fun query(uri: URI, name: String): String = uri.rawQuery.split('&')
        .map { it.split('=', limit = 2) }
        .first { it[0] == name }[1]
        .let { URLDecoder.decode(it, UTF_8) }

    private fun form(fields: Map<String, String>): String =
        fields.entries.joinToString("&") { (name, value) -> "$name=${URLEncoder.encode(value, UTF_8)}" }

    companion object {
        private const val ISSUER = "https://issuer.example.test"
        private const val CLIENT_ID = "portfolio-admin"
        private const val REDIRECT_URI = "http://127.0.0.1:9001/callback"
        private const val VERIFIER = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        private const val STATE = "test-state"
        private const val NONCE = "test-nonce"
    }
}
