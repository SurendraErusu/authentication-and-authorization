package com.surendra.oidc.web;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import com.surendra.oidc.config.AppProperties;
import com.surendra.oidc.config.BrowserLoginSecurityConfig;
import com.surendra.oidc.config.JwtClaimsConfig;
import com.surendra.oidc.security.AppAuthorizationManager;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Logging out has to end <em>both</em> sessions, and the proof is the redirect
 * target.
 * <p>
 * A local-only logout is not a visibly broken feature — the app session really
 * does die. It only looks broken one hop later, when the IdP's surviving SSO
 * cookie mints a fresh authorization code without prompting and the user lands
 * back where they started. That is impossible to assert on directly, so the test
 * pins the thing that distinguishes the two designs: whether the browser is sent
 * to the provider's {@code end_session_endpoint} carrying an {@code id_token_hint}.
 */
@WebMvcTest(UiController.class)
@Import({ BrowserLoginSecurityConfig.class, JwtClaimsConfig.class, AppAuthorizationManager.class })
@EnableConfigurationProperties(AppProperties.class)
@ActiveProfiles("oidc")
@TestPropertySource(properties = {
		// A jwk-set-uri gives the resource server a lazily-built decoder, so the
		// oidc profile can be active here without anything reaching for a live IdP.
		"spring.security.oauth2.resourceserver.jwt.jwk-set-uri=http://localhost:1/certs",
		"app.authz.allowed-authorities=ROLE_maintainer" })
class BrowserLogoutTest {

	private static final String END_SESSION_ENDPOINT = "http://idp.example/logout";

	@Autowired
	private MockMvc mockMvc;

	@Test
	@DisplayName("the post-logout landing page is reachable without a session")
	void loggedOutPageIsPublic() throws Exception {
		mockMvc.perform(get("/ui/logged-out"))
				.andExpect(status().isOk());
	}

	@Test
	@DisplayName("logout redirects to the IdP end_session_endpoint, not back into the app")
	void logoutEndsTheIdpSessionToo() throws Exception {
		mockMvc.perform(post("/logout").with(authentication(oidcLogin())).with(csrf()))
				.andExpect(status().is3xxRedirection())
				// id_token_hint is what tells Keycloak whose session to end. Without
				// it the endpoint would have to ask the user to confirm.
				.andExpect(header().string("Location",
						org.hamcrest.Matchers.startsWith(END_SESSION_ENDPOINT + "?id_token_hint=")))
				.andExpect(header().string("Location",
						org.hamcrest.Matchers.containsString(
								"post_logout_redirect_uri=http://localhost/ui/logged-out")));
	}

	private static OAuth2AuthenticationToken oidcLogin() {
		OidcIdToken idToken = new OidcIdToken("id-token-value", Instant.now(), Instant.now().plusSeconds(300),
				Map.of("sub", "a8f136eb", "preferred_username", "alice"));
		OidcUser user = new DefaultOidcUser(List.of(new SimpleGrantedAuthority("ROLE_maintainer")), idToken,
				"preferred_username");
		return new OAuth2AuthenticationToken(user, user.getAuthorities(), "keycloak");
	}

	@TestConfiguration(proxyBeanMethods = false)
	static class StubProvider {

		/**
		 * Stands in for the registration Boot would build from the discovery
		 * document. {@code end_session_endpoint} lives in the provider metadata,
		 * which is exactly where the logout handler looks for it.
		 */
		@Bean
		ClientRegistrationRepository clientRegistrationRepository() {
			return new InMemoryClientRegistrationRepository(ClientRegistration.withRegistrationId("keycloak")
					.clientId("issue-service")
					.clientSecret("test-only")
					.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
					.redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
					.scope("openid")
					.authorizationUri("http://idp.example/auth")
					.tokenUri("http://idp.example/token")
					.userNameAttributeName("preferred_username")
					.providerConfigurationMetadata(Map.of("end_session_endpoint", END_SESSION_ENDPOINT))
					.build());
		}
	}
}
