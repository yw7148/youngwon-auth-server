package me.youngwon.auth

import org.springframework.core.env.Environment
import org.springframework.stereotype.Component

@Component
class AuthProperties(environment: Environment) {
    init {
        // Reject a blank port before the embedded server can select its default.
        environment.requireNonBlank("server.port")
    }

    val issuer = environment.requireNonBlank("auth.issuer")
    val apiAudience = environment.requireNonBlank("auth.api-audience")

    val admin = Admin(
        username = environment.requireNonBlank("auth.admin.username"),
        password = environment.requireNonBlank("auth.admin.password"),
    )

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

    val google: Google? = run {
        val id = environment.getRequiredProperty("auth.google.client-id")
        val secret = environment.getRequiredProperty("auth.google.client-secret")
        if (environment.matchesProfiles("local") && id.isBlank() && secret.isBlank()) {
            null
        } else {
            require(id.isNotBlank() && secret.isNotBlank()) { "Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET." }
            Google(id, secret)
        }
    }

    init {
        require(client.id != userClient.id) { "Administrator and user client IDs must differ." }
        require(!admin.username.startsWith("google:")) { "The google: subject namespace is reserved." }
    }

    val signingKey = SigningKey(
        location = environment.getRequiredProperty("auth.signing-key.location"),
        password = environment.getRequiredProperty("auth.signing-key.password"),
        alias = environment.requireNonBlank("auth.signing-key.alias"),
    )

    class Admin(val username: String, val password: String)

    class Client(val id: String, val secret: String, val redirectUri: String)

    class Google(val clientId: String, val clientSecret: String)

    class SigningKey(val location: String, val password: String, val alias: String)

    private fun Environment.requireNonBlank(name: String): String =
        getRequiredProperty(name).also { require(it.isNotBlank()) { "$name must not be blank." } }
}
