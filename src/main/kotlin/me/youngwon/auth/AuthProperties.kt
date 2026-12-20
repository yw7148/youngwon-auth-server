package me.youngwon.auth

import org.springframework.core.env.Environment
import org.springframework.stereotype.Component
import java.net.URI

@Component
class AuthProperties(environment: Environment) {
    init {
        // Reject a blank port before the embedded server can select its default.
        environment.requireNonBlank("server.port")
        environment.requireNonBlank("spring.datasource.url")
        environment.requireNonBlank("spring.datasource.username")
        environment.requireNonBlank("spring.datasource.password")
    }

    val issuer = environment.requireNonBlank("auth.issuer")
    val apiAudience = environment.requireNonBlank("auth.api-audience")

    val client = Client(
        id = environment.requireNonBlank("auth.client.id"),
        secret = environment.requireNonBlank("auth.client.secret"),
        redirectUri = environment.requireNonBlank("auth.client.redirect-uri"),
    )

    val userClient = Client(
        id = environment.requireNonBlank("auth.user-client.id"),
        secret = environment.requireNonBlank("auth.user-client.secret"),
        redirectUri = environment.requireNonBlank("auth.user-client.redirect-uri"),
    )

    val devhub: DevhubClient? = if (environment.getRequiredProperty("auth.devhub.enabled", Boolean::class.javaObjectType)) {
        DevhubClient(
            id = environment.requireNonBlank("auth.devhub.client-id"),
            redirectUri = environment.requireNonBlank("auth.devhub.redirect-uri"),
            apiAudience = environment.requireNonBlank("auth.devhub.api-audience"),
            origin = environment.requireNonBlank("auth.devhub.origin"),
        ).also { validateDevhub(it, environment.matchesProfiles("local")) }
    } else {
        null
    }

    val adminGoogleSubject = environment.getProperty("auth.google.admin-subject", "").trim()
    val devhubMcpEnabled = environment.getProperty("auth.devhub-mcp.enabled", Boolean::class.javaObjectType, false)

    val google: Google = run {
        val id = environment.getRequiredProperty("auth.google.client-id")
        val secret = environment.getRequiredProperty("auth.google.client-secret")
        require(id.isNotBlank() && secret.isNotBlank()) { "Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET." }
        Google(id, secret)
    }

    init {
        require(client.id != userClient.id) { "Administrator and user client IDs must differ." }
        devhub?.let {
            require(it.id != client.id && it.id != userClient.id) { "Devhub client ID must differ from Portfolio client IDs." }
            require(it.apiAudience != apiAudience) { "Devhub API audience must differ from the Portfolio API audience." }
        }
        if (devhubMcpEnabled) {
            require(adminGoogleSubject.isNotBlank()) { "Set AUTH_ADMIN_GOOGLE_SUB to enable DevHub MCP." }
            require(listOfNotNull(client.id, userClient.id, devhub?.id).none(DevhubMcp::isClient)) {
                "The DevHub MCP client ID prefix is reserved."
            }
            val mcpAudiences = setOf(DevhubMcp.RESOURCE, DevhubMcp.SCRUM_RESOURCE)
            require(apiAudience !in mcpAudiences && devhub?.apiAudience !in mcpAudiences) {
                "The DevHub MCP audience is reserved."
            }
        }
    }

    val signingKey = SigningKey(
        location = environment.getRequiredProperty("auth.signing-key.location"),
        password = environment.getRequiredProperty("auth.signing-key.password"),
        alias = environment.requireNonBlank("auth.signing-key.alias"),
    )

    class Client(val id: String, val secret: String, val redirectUri: String)

    class DevhubClient(val id: String, val redirectUri: String, val apiAudience: String, val origin: String)

    class Google(val clientId: String, val clientSecret: String)

    class SigningKey(val location: String, val password: String, val alias: String)

    private fun Environment.requireNonBlank(name: String): String =
        getRequiredProperty(name).also { require(it.isNotBlank()) { "$name must not be blank." } }

    private fun validateDevhub(client: DevhubClient, local: Boolean) {
        val origin = URI.create(client.origin)
        val localHttp = local && origin.scheme == "http" && origin.host in setOf("localhost", "127.0.0.1", "[::1]")
        require(
            (origin.scheme == "https" || localHttp) && origin.host != null &&
                origin.rawUserInfo == null && origin.rawPath.isNullOrEmpty() &&
                origin.rawQuery == null && origin.rawFragment == null,
        ) { "AUTH_DEVHUB_ORIGIN must be an exact HTTPS origin (local HTTP loopback is allowed)." }

        val redirect = URI.create(client.redirectUri)
        require(
            redirect.scheme == origin.scheme && redirect.rawAuthority == origin.rawAuthority &&
                !redirect.rawPath.isNullOrBlank() && redirect.rawQuery == null && redirect.rawFragment == null,
        ) { "AUTH_DEVHUB_CLIENT_REDIRECT_URI must be a callback URL on AUTH_DEVHUB_ORIGIN." }
    }
}
