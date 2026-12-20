package me.youngwon.auth

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.http.CacheControl
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RestController
import tools.jackson.core.JacksonException
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.io.InputStream
import java.time.Duration

internal object DevhubMcp {
    val accessLifetime = Duration.ofHours(24)
    val refreshLifetime = Duration.ofDays(30)
    const val REGISTRATION_PATH = "/oauth2/register/devhub-mcp"
    const val RESOURCE_PARAMETER = "resource"
    const val RESOURCE = "https://devhub-api.youngwon.me/mcp"
    const val SCRUM_RESOURCE = "$RESOURCE/scrum"
    const val SCOPE = "devhub:drafts:read"
    const val WRITE = "devhub:drafts:write"
    const val PUBLISH = "devhub:drafts:publish"
    const val SCRUM_READ = "devhub:scrums:read"
    const val SCRUM_WRITE = "devhub:scrums:write"
    private val draftCodes = mapOf(SCOPE to "r", WRITE to "w", PUBLISH to "p")
    private val scrumCodes = mapOf(SCRUM_READ to "s", SCRUM_WRITE to "m")
    private val scopeCodes = draftCodes + scrumCodes
    val draftScopes = draftCodes.keys
    val scrumScopes = scrumCodes.keys
    val supportedScopes = scopeCodes.keys

    // A registration, consent or grant always identifies exactly one resource, even when narrowed.
    fun resourceFor(values: Set<String>): String? = when {
        values.isEmpty() -> null
        draftScopes.containsAll(values) -> RESOURCE
        SCRUM_READ in values && scrumScopes.containsAll(values) -> SCRUM_RESOURCE
        else -> null
    }

    fun parse(value: String): Set<String>? = value.split(' ').toSet().takeIf { resourceFor(it) != null }
    fun format(values: Set<String>): String = supportedScopes.filter { it in values }.joinToString(" ")

    const val INVALID_TARGET = "invalid_target"
    private const val CLIENT_ID_PREFIX = "devhub-mcp-orca-"
    private const val PORT_PATTERN = "[1-9][0-9]{0,4}"
    private val callbackPattern = Regex("http://127\\.0\\.0\\.1:($PORT_PATTERN)/callback")
    private const val CODE_ONLY = "-code"
    private val clientPattern = Regex("$CLIENT_ID_PREFIX($PORT_PATTERN)(-(?:[rwp]{1,3}|sm?))?(?:$CODE_ONLY)?")

    fun isClient(clientId: String): Boolean = clientId.startsWith(CLIENT_ID_PREFIX)

    // Existing port-based IDs always mean read-only. Encode other registrations in canonical order.
    fun clientId(callback: String, refresh: Boolean = true, requested: Set<String> = setOf(SCOPE)): String? =
        port(callbackPattern, callback)?.let {
            if (resourceFor(requested) == null) return null
            val codes = scopeCodes.filterKeys(requested::contains).values.joinToString("")
            val suffix = if (codes == "r") "" else "-$codes"
            "$CLIENT_ID_PREFIX$it$suffix" + if (refresh) "" else CODE_ONLY
        }

    fun registeredClient(clientId: String): RegisteredClient? = port(clientPattern, clientId)?.let { port ->
        val callback = "http://127.0.0.1:$port/callback"
        val codes = clientPattern.matchEntire(clientId)!!.groupValues[2].ifEmpty { "r" }
        val allowed = scopeCodes.filterValues { it in codes }.keys
        if (clientId(callback, !clientId.endsWith(CODE_ONLY), allowed) != clientId) return null
        RegisteredClient.withId(clientId)
            .clientId(clientId)
            .clientName("Orca")
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .apply { if (!clientId.endsWith(CODE_ONLY)) authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN) }
            .redirectUri(callback)
            .scopes { it.addAll(allowed) }
            .clientSettings(ClientSettings.builder().requireProofKey(true).build())
            .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(accessLifetime)
                .refreshTokenTimeToLive(refreshLifetime).reuseRefreshTokens(false).build())
            .build()
    }

    private fun port(pattern: Regex, value: String): Int? =
        pattern.matchEntire(value)?.groupValues?.get(1)?.toInt()?.takeIf { it in 1..65535 }
}

@RestController
@ConditionalOnProperty(name = ["auth.devhub-mcp.enabled"], havingValue = "true")
internal class DevhubMcpRegistration(private val json: JsonMapper) {
    @PostMapping(DevhubMcp.REGISTRATION_PATH, consumes = [MediaType.APPLICATION_JSON_VALUE])
    fun register(body: InputStream): ResponseEntity<Map<String, Any>> {
        val bytes = body.readNBytes(MAX_METADATA_BYTES + 1)
        if (bytes.size > MAX_METADATA_BYTES) return error("invalid_client_metadata")
        val request = try {
            json.readTree(bytes)
        } catch (_: JacksonException) {
            return error("invalid_client_metadata")
        }
        val callback = request.strings("redirect_uris")?.singleOrNull() ?: return error("invalid_redirect_uri")
        val authorizationCode = AuthorizationGrantType.AUTHORIZATION_CODE.value
        val grants = request.strings("grant_types")?.sorted()
        val refresh = grants == listOf(authorizationCode, AuthorizationGrantType.REFRESH_TOKEN.value)
        val scopes = if (!request.has("scope")) setOf(DevhubMcp.SCOPE)
            else request.path("scope").takeIf { it.isString }?.asString()?.let(DevhubMcp::parse)
                ?: return error("invalid_client_metadata")
        request[DevhubMcp.RESOURCE_PARAMETER]?.let { resource ->
            if (!resource.isString || resource.asString() != DevhubMcp.resourceFor(scopes)) {
                return error("invalid_client_metadata")
            }
        }
        val clientId = DevhubMcp.clientId(callback, refresh, scopes) ?: return error("invalid_redirect_uri")
        if ((!refresh && grants != listOf(authorizationCode)) ||
            request.path("token_endpoint_auth_method").asString() != ClientAuthenticationMethod.NONE.value ||
            request.strings("response_types") != listOf("code")
        ) return error("invalid_client_metadata")

        return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore()).body(mapOf(
            "client_id" to clientId,
            "client_name" to "Orca",
            "redirect_uris" to listOf(callback),
            "grant_types" to requireNotNull(grants),
            "response_types" to listOf("code"),
            "token_endpoint_auth_method" to ClientAuthenticationMethod.NONE.value,
            "scope" to DevhubMcp.format(scopes),
        ))
    }

    private fun JsonNode.strings(name: String): List<String>? = path(name)
        .takeIf { it.isArray && it.all(JsonNode::isString) }
        ?.map(JsonNode::asString)

    private fun error(code: String): ResponseEntity<Map<String, Any>> =
        ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(mapOf("error" to code))

    companion object {
        private const val MAX_METADATA_BYTES = 4096
    }
}
