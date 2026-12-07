package me.youngwon.auth

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer
import org.springframework.boot.test.context.assertj.AssertableApplicationContext
import org.springframework.boot.test.context.runner.ApplicationContextRunner
import org.springframework.core.env.StandardEnvironment

class AuthPropertiesTests {
    private val context = ApplicationContextRunner()
        .withInitializer {
            it.environment.propertySources.remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME)
            it.environment.propertySources.remove(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME)
            ConfigDataApplicationContextInitializer().initialize(it)
        }
        .withUserConfiguration(AuthProperties::class.java)

    @Test
    fun `non-local configuration requires every environment variable`() {
        requiredValues.keys.forEach { missing ->
            withValues(requiredValues - missing) {
                assertThat(it).hasFailed()
                assertThat(it.startupFailure).hasStackTraceContaining("Could not resolve placeholder '$missing'")
            }
        }
    }

    @Test
    fun `non-local configuration rejects a blank server port`() {
        withValues(requiredValues + ("SERVER_PORT" to "")) {
            assertThat(it).hasFailed()
            assertThat(it.startupFailure).hasRootCauseMessage("server.port must not be blank.")
        }
    }

    @Test
    fun `non-local configuration rejects blank Google credentials`() {
        withValues(requiredValues + ("GOOGLE_CLIENT_SECRET" to "")) {
            assertThat(it).hasFailed()
            assertThat(it.startupFailure).hasRootCauseMessage("Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.")
        }
    }

    private fun withValues(
        values: Map<String, String>,
        assertions: (AssertableApplicationContext) -> Unit,
    ) {
        val properties = values.map { (name, value) -> "$name=$value" }.toTypedArray()
        context.withPropertyValues(*properties).run(assertions)
    }

    private val requiredValues = mapOf(
        "SERVER_PORT" to "9000",
        "AUTH_ISSUER_URI" to "https://issuer.example.test",
        "AUTH_API_AUDIENCE" to "test-api",
        "AUTH_DB_URL" to "jdbc:oracle:thin:@localhost:1521/FREEPDB1",
        "AUTH_DB_USER" to "auth_server",
        "AUTH_DB_PASSWORD" to "test-db-password",
        "AUTH_CLIENT_ID" to "test-client",
        "AUTH_CLIENT_SECRET" to "test-secret",
        "AUTH_CLIENT_REDIRECT_URI" to "https://client.example.test/callback",
        "AUTH_USER_CLIENT_ID" to "test-user-client",
        "AUTH_USER_CLIENT_SECRET" to "test-user-secret",
        "AUTH_USER_CLIENT_REDIRECT_URI" to "https://client.example.test/account/callback",
        "GOOGLE_CLIENT_ID" to "test-google-client",
        "GOOGLE_CLIENT_SECRET" to "test-google-secret",
        "AUTH_SIGNING_KEY_LOCATION" to "file:/test/auth.p12",
        "AUTH_SIGNING_KEY_PASSWORD" to "test-keystore-password",
        "AUTH_SIGNING_KEY_ALIAS" to "test-key",
    )
}
