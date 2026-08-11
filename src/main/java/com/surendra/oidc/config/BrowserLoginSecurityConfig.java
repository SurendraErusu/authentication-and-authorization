package com.surendra.oidc.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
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
			// /console/** is claimed here rather than left to the API chain so the
			// console can report the browser-session identity — a stateless chain
			// would never restore it, and the page would always say "not signed in".
			.securityMatcher("/ui/**", "/console", "/console/**", "/login/**", "/oauth2/**", "/logout")
			// Session-based and cookie-authenticated, so CSRF protection is back on
			// — the exact opposite call from the stateless API chain, for the exact
			// reason CSRF exists. XSRF-TOKEN is readable by JS on purpose so a
			// front-end can echo it back in a header.
			.csrf((csrf) -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()))
			.authorizeHttpRequests((requests) -> requests
				// The landing page after logout must be reachable while logged out.
				// Sending a logged-out user to a protected page is what makes a
				// working logout look broken — see rpInitiatedLogout below.
				.requestMatchers("/ui/logged-out").permitAll()
				// Public on purpose: the console must be usable before you have
				// signed in, since demonstrating the signed-out state is half its job.
				.requestMatchers("/console", "/console/**").permitAll()
				.anyRequest().authenticated())
			.oauth2Login((login) -> login
				.authorizationEndpoint((endpoint) -> endpoint
					.authorizationRequestResolver(pkceResolver(clients)))
				.userInfoEndpoint((userInfo) -> userInfo.userAuthoritiesMapper(authoritiesMapper))
				.defaultSuccessUrl("/ui/me", true))
			.logout((logout) -> logout.logoutSuccessHandler(rpInitiatedLogout(clients)))
			.build();
	}

	/**
	 * Ends the session at the <em>identity provider</em>, not just here.
	 * <p>
	 * Single sign-on creates two sessions: one in this application and one in
	 * Keycloak. {@code logoutSuccessUrl("/ui/me")} only ends the first, and the
	 * result looks like a broken button — the app session dies, {@code /ui/me}
	 * demands authentication, Keycloak still holds a valid SSO cookie so it
	 * returns a fresh authorization code without prompting, and the user lands
	 * back on the page apparently still logged in. Nothing failed; the user
	 * simply never logged out of the IdP.
	 * <p>
	 * {@link OidcClientInitiatedLogoutSuccessHandler} redirects to the
	 * {@code end_session_endpoint} from the provider's discovery document,
	 * carrying the {@code id_token_hint} so Keycloak knows whose session to end.
	 * The {@code post_logout_redirect_uri} must be registered on the client in the
	 * realm, or Keycloak refuses to redirect back.
	 */
	private static LogoutSuccessHandler rpInitiatedLogout(ClientRegistrationRepository clients) {
		OidcClientInitiatedLogoutSuccessHandler handler = new OidcClientInitiatedLogoutSuccessHandler(clients);
		handler.setPostLogoutRedirectUri("{baseUrl}/ui/logged-out");
		return handler;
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
