package me.youngwon.auth

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService
import org.springframework.security.oauth2.client.registration.ClientRegistration
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.oidc.OidcScopes
import org.springframework.security.oauth2.core.oidc.user.OidcUser
import java.io.Serializable

@Configuration
class GoogleLoginConfig(
    private val properties: AuthProperties,
    private val users: AuthUserRepository,
) {
    @Bean
    fun googleRegistrations(): ClientRegistrationRepository {
        val google = properties.google
        val registration = ClientRegistration.withRegistrationId("google")
            .clientId(google.clientId)
            .clientSecret(google.clientSecret)
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("${properties.issuer}/login/oauth2/code/google")
            .scope(OidcScopes.OPENID, OidcScopes.EMAIL)
            .authorizationUri("https://accounts.google.com/o/oauth2/v2/auth")
            .tokenUri("https://oauth2.googleapis.com/token")
            .jwkSetUri("https://www.googleapis.com/oauth2/v3/certs")
            .issuerUri("https://accounts.google.com")
            .userInfoUri("https://openidconnect.googleapis.com/v1/userinfo")
            .userNameAttributeName("sub")
            .clientName("Google")
            .clientSettings(ClientRegistration.ClientSettings.builder().requireProofKey(true).build())
            .build()
        return InMemoryClientRegistrationRepository(registration)
    }

    @Bean
    fun googleUserService(): OAuth2UserService<OidcUserRequest, OidcUser> {
        val delegate = OidcUserService()
        return OAuth2UserService { request ->
            val user = delegate.loadUser(request)
            if (user.emailVerified != true || user.email.isNullOrBlank()) {
                throw OAuth2AuthenticationException(OAuth2Error("invalid_user"), "A verified Google email is required.")
            }
            if (user.subject.isNullOrBlank()) {
                throw OAuth2AuthenticationException(OAuth2Error("invalid_user"), "A valid Google subject is required.")
            }
            GoogleUser(user, users.registerGoogleUser(user.subject, user.email))
        }
    }
}

class GoogleUser(private val user: OidcUser, private val roles: Set<String>) : OidcUser by user, Serializable {
    override fun getName(): String = "google:${user.subject}"

    override fun getAuthorities(): Collection<GrantedAuthority> =
        roles.map { SimpleGrantedAuthority("ROLE_$it") }
}
