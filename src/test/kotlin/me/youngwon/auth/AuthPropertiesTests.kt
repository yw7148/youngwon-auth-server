package me.youngwon.auth

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer
import org.springframework.boot.test.context.assertj.AssertableApplicationContext
import org.springframework.boot.test.context.runner.ApplicationContextRunner
import org.springframework.core.env.StandardEnvironment
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository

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

    @Test
    fun `Devhub is disabled by default outside local profile`() {
        withValues(requiredValues) {
            assertThat(it).hasNotFailed()
            val properties = it.getBean(AuthProperties::class.java)
            assertThat(properties.devhub).isNull()
            assertThat(properties.devhubMcpEnabled).isFalse()
            val security = SecurityConfig(
                properties, mock(AuthUserRepository::class.java), mock(BrowserSessions::class.java),
                mock(BrowserSessionRepository::class.java), mock(ClientRegistrationRepository::class.java),
            )
            val clients = security.registeredClients(security.passwordEncoder())
            assertThat(clients.findByClientId("devhub-web")).isNull()
            assertThat(clients.findByClientId("devhub-mcp-orca-49152")).isNull()
            assertThat(clients.findByClientId("test-client")).isNotNull()
            assertThat(clients.findByClientId("test-user-client")).isNotNull()
        }
    }

    @Test
    fun `DevHub MCP requires a configured personal admin and keeps its audience separate`() {
        val enabled = requiredValues + ("AUTH_DEVHUB_MCP_ENABLED" to "true")
        withValues(enabled) {
            assertThat(it).hasFailed()
            assertThat(it.startupFailure).hasRootCauseMessage("Set AUTH_ADMIN_GOOGLE_SUB to enable DevHub MCP.")
        }
        val configured = enabled + ("AUTH_ADMIN_GOOGLE_SUB" to "fixture-admin")
        for (resource in listOf(DevhubMcp.RESOURCE, DevhubMcp.SCRUM_RESOURCE)) {
            for (setting in listOf("AUTH_API_AUDIENCE", "AUTH_DEVHUB_API_AUDIENCE")) {
                withValues(configured + devhubValues + (setting to resource)) {
                    assertThat(it).hasFailed()
                    assertThat(it.startupFailure).hasRootCauseMessage("The DevHub MCP audience is reserved.")
                }
            }
        }
        withValues(configured) {
            assertThat(it).hasNotFailed()
            assertThat(it.getBean(AuthProperties::class.java).devhubMcpEnabled).isTrue()
        }
    }

    @Test
    fun `enabled Devhub requires a client ID callback and exact origin`() {
        listOf("AUTH_DEVHUB_CLIENT_ID", "AUTH_DEVHUB_CLIENT_REDIRECT_URI", "AUTH_DEVHUB_ORIGIN").forEach { missing ->
            withValues(requiredValues + (devhubValues - missing)) {
                assertThat(it).hasFailed()
                assertThat(it.startupFailure).hasStackTraceContaining("Could not resolve placeholder '$missing'")
            }
        }
        withValues(requiredValues + devhubValues) {
            assertThat(it).hasNotFailed()
            val devhub = requireNotNull(it.getBean(AuthProperties::class.java).devhub)
            assertThat(devhub.id).isEqualTo("devhub-web")
            assertThat(devhub.apiAudience).isEqualTo("devhub-api")
            assertThat(devhub.origin).isEqualTo("https://devhub.youngwon.me")
        }
    }

    @Test
    fun `Devhub configuration rejects an invalid origin callback or duplicate client and audience`() {
        val invalid = listOf(
            "AUTH_DEVHUB_ORIGIN" to "https://devhub.youngwon.me/",
            "AUTH_DEVHUB_ORIGIN" to "http://localhost:5173",
            "AUTH_DEVHUB_CLIENT_REDIRECT_URI" to "https://unregistered.example.test/auth/callback",
            "AUTH_DEVHUB_CLIENT_ID" to "test-user-client",
            "AUTH_DEVHUB_API_AUDIENCE" to "test-api",
        )
        invalid.forEach { setting ->
            withValues(requiredValues + devhubValues + setting) {
                assertThat(it).hasFailed()
            }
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

    private val devhubValues = mapOf(
        "AUTH_DEVHUB_ENABLED" to "true",
        "AUTH_DEVHUB_CLIENT_ID" to "devhub-web",
        "AUTH_DEVHUB_CLIENT_REDIRECT_URI" to "https://devhub.youngwon.me/auth/callback",
        "AUTH_DEVHUB_ORIGIN" to "https://devhub.youngwon.me",
    )
}
