package me.youngwon.auth

import jakarta.servlet.http.HttpServletResponse
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.http.MediaType
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.util.HtmlUtils
import java.security.Principal

internal fun OAuth2Authorization.sameBrowserSession(current: Authentication): Boolean {
    val original = getAttribute<Authentication>(Principal::class.java.name)?.principal as? BrowserIdentity ?: return false
    val active = current.principal as? BrowserIdentity ?: return false
    return principalName == current.name && original.sessionId == active.sessionId
}

// A loopback port can be reused by another app. Never remember approval by client ID.
internal object ConnectionConsent : OAuth2AuthorizationConsentService {
    override fun save(authorizationConsent: OAuth2AuthorizationConsent) = Unit
    override fun remove(authorizationConsent: OAuth2AuthorizationConsent) = Unit
    override fun findById(registeredClientId: String, principalName: String): OAuth2AuthorizationConsent? = null
}

@RestController
@ConditionalOnProperty(name = ["auth.devhub-mcp.enabled"], havingValue = "true")
internal class McpConsent(private val authorizations: OAuth2AuthorizationService) {
    companion object {
        const val PATH = "/oauth2/devhub-consent"
    }

    @GetMapping(PATH, produces = [MediaType.TEXT_HTML_VALUE])
    fun page(@RequestParam state: String, principal: Authentication, response: HttpServletResponse): String {
        // Only Spring's pending authorization determines the callback and permissions shown.
        val pending = authorizations.findByToken(state, OAuth2TokenType("state"))
        val request = pending?.getAttribute<OAuth2AuthorizationRequest>(OAuth2AuthorizationRequest::class.java.name)
        val resource = request?.scopes?.let(DevhubMcp::resourceFor)
        if (resource == null || !pending.sameBrowserSession(principal) || !DevhubMcp.isClient(request.clientId)) {
            response.status = 400
            return "승인 요청이 만료되었습니다. 앱에서 다시 연결해 주세요."
        }
        response.setHeader("Cache-Control", "no-store")
        response.setHeader("Referrer-Policy", "no-referrer")
        response.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
        val labels = mapOf(
            DevhubMcp.SCOPE to "비공개 초안 조회",
            DevhubMcp.WRITE to "비공개 초안 작성 및 수정",
            DevhubMcp.PUBLISH to "선택한 버전 공개",
            DevhubMcp.SCRUM_READ to "스크럼 회의와 진행 상황 조회",
            DevhubMcp.SCRUM_WRITE to "스크럼 회의 진행 및 기록 수정",
        )
        val permissions = labels.filterKeys(request.scopes::contains)
        fun field(name: String, value: String) =
            """<input type="hidden" name="$name" value="${HtmlUtils.htmlEscape(value)}">"""
        val common = field("client_id", request.clientId) + field("state", state)
        return """
            <!doctype html><html lang="ko"><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>DevHub MCP 연결 승인</title>
            <style>
              body { margin: 10vh auto; max-width: 30rem; padding: 0 1.5rem; color: #172335;
                     font: 1rem/1.6 system-ui, sans-serif; overflow-wrap: anywhere }
              h1 { font-size: 1.45rem }
              p { color: #48586d; margin: .4rem 0 }
              ul { margin: 1.5rem 0; padding-left: 1.4rem }
              form { display: inline-block; margin-right: .5rem }
              button { border: 0; border-radius: .5rem; background: #e9eef5; color: inherit;
                       padding: .6rem 1.5rem; cursor: pointer; font: inherit }
              form:first-of-type button { background: #164bb0; color: white }
            </style>
            <main><h1>DevHub MCP 연결을 허용할까요?</h1>
            <p>대상 · $resource</p>
            <p>요청 앱 · ${HtmlUtils.htmlEscape(requireNotNull(request.redirectUri))} (신원 미확인)</p>
            <ul>${permissions.values.joinToString("") { "<li>$it</li>" }}</ul>
            <form method="post" action="/oauth2/authorize">$common
            ${permissions.keys.joinToString("") { field("scope", it) }}<button>허용</button></form>
            <form method="post" action="/oauth2/authorize">$common<button>취소</button></form>
            </main></html>
        """.trimIndent()
    }
}
