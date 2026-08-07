package com.surendra.oidc.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;

/**
 * Browser login via the Authorization Code flow with PKCE — the "BFF"
 * (Backend-For-Frontend) pattern.
 * <p>
 * The server completes the code exchange and keeps the tokens in its own session;
 * the browser only ever receives a session cookie. Tokens are therefore never
 * readable from JavaScript, which is the main reason to prefer this over letting
 * a single-page app hold them.
 * <p>
 * Registered at {@code @Order(1)} so it claims the login endpoints before the
 * catch-all API chain sees them. Its {@code securityMatcher} is what keeps the two
 * chains from fighting: this one handles browser traffic, everything else falls
 * through to the stateless API chain.
 * <p>
 * Gated on the {@code oidc} profile rather than on bean presence, because a
 * {@code SecurityFilterChain} either exists or does not — there is no way to
 * "return no chain" from a {@code @Bean} method the way the API chain can simply
 * skip calling {@code oauth2ResourceServer}.
 */
@Configuration(proxyBeanMethods = false)
@Profile("oidc")
public class BrowserLoginSecurityConfig {

	@Bean
	@Order(1)
	SecurityFilterChain browserLoginFilterChain(HttpSecurity http, ClientRegistrationRepository clients,
			GrantedAuthoritiesMapper authoritiesMapper) throws Exception {
		return http
			.securityMatcher("/ui/**", "/login/**", "/oauth2/**", "/logout")
			// Session-based and cookie-authenticated, so CSRF protection is back on
			// — the exact opposite call from the stateless API chain, for the exact
			// reason CSRF exists. XSRF-TOKEN is readable by JS on purpose so a
			// front-end can echo it back in a header.
			.csrf((csrf) -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()))
			.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated())
			.oauth2Login((login) -> login
				.authorizationEndpoint((endpoint) -> endpoint
					.authorizationRequestResolver(pkceResolver(clients)))
				.userInfoEndpoint((userInfo) -> userInfo.userAuthoritiesMapper(authoritiesMapper))
				.defaultSuccessUrl("/ui/me", true))
			.logout((logout) -> logout.logoutSuccessUrl("/ui/me"))
			.build();
	}

	/**
	 * Enables PKCE for this confidential client.
	 * <p>
	 * Spring Security turns PKCE on automatically for <em>public</em> clients only,
	 * on the reasoning that a confidential client already proves itself with a
	 * secret. The realm here sets {@code pkce.code.challenge.method=S256}, so
	 * Keycloak rejects an authorization request without a {@code code_challenge} —
	 * omit this resolver and login fails at the IdP with an error that says nothing
	 * about PKCE.
	 * <p>
	 * Worth doing regardless of what the IdP enforces: PKCE is what stops an
	 * intercepted authorization code from being redeemed by someone else.
	 */
	private static OAuth2AuthorizationRequestResolver pkceResolver(ClientRegistrationRepository clients) {
		DefaultOAuth2AuthorizationRequestResolver resolver =
				new DefaultOAuth2AuthorizationRequestResolver(clients, "/oauth2/authorization");
		resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
		return resolver;
	}
}
