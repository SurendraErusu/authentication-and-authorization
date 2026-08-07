package com.surendra.oidc.web;

import java.time.Instant;
import java.util.List;

import com.surendra.oidc.config.ApiSecurityConfig;
import com.surendra.oidc.config.AppProperties;
import com.surendra.oidc.config.JwtClaimsConfig;
import com.surendra.oidc.domain.IssueStore;
import com.surendra.oidc.security.ApiAccessDeniedHandler;
import com.surendra.oidc.security.AppAuthorizationManager;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import static org.hamcrest.Matchers.startsWith;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The bearer-token half of the matrix, asserted to match the Basic half in
 * {@link IssueControllerAuthTest} row for row.
 * <p>
 * Identities are built by running real {@link Jwt} objects through the real
 * {@link JwtClaimsConfig} converter, rather than with the {@code jwt()} request
 * post-processor. That is not incidental: {@code jwt()} names the principal from
 * the {@code sub} claim, whereas the converter is configured to use
 * {@code preferred_username}. Using the shortcut would have quietly tested a
 * principal name the application never actually sees, and the service-account
 * allow-list — which matches on exactly that name — would have been asserted
 * against fiction.
 */
@WebMvcTest(IssueController.class)
@Import({ ApiSecurityConfig.class, AppAuthorizationManager.class, IssueStore.class, JwtClaimsConfig.class,
		ApiAccessDeniedHandler.class })
@EnableConfigurationProperties(AppProperties.class)
@TestPropertySource(properties = {
		"app.authz.allowed-users=triage-bot",
		"app.authz.allowed-authorities=ROLE_maintainer" })
class BearerTokenAuthTest {

	private static final String BODY = """
			{"title":"Flaky assertion in the nightly build"}""";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private JwtAuthenticationConverter jwtAuthenticationConverter;

	/** Present only to switch the resource server on; real tokens are never decoded. */
	@MockitoBean
	private JwtDecoder jwtDecoder;

	@Test
	@DisplayName("GET stays public even with the resource server enabled")
	void anonymousReadStillAllowed() throws Exception {
		mockMvc.perform(get("/api/v1/issues"))
				.andExpect(status().isOk());
	}

	@Test
	@DisplayName("token carrying the allow-listed role may write")
	void allowListedRoleCreated() throws Exception {
		mockMvc.perform(write().with(authentication(identity("alice", List.of("maintainer")))))
				.andExpect(status().isCreated());
	}

	@Test
	@DisplayName("valid token without the role is 403 — identical to the Basic path")
	void validTokenWrongRoleForbidden() throws Exception {
		mockMvc.perform(write().with(authentication(identity("bob", List.of("reporter")))))
				.andExpect(status().isForbidden())
				// A 403 must not invite the client to retry with other credentials.
				.andExpect(header().doesNotExist(HttpHeaders.WWW_AUTHENTICATE));
	}

	@Test
	@DisplayName("service account is allow-listed by preferred_username with no roles at all")
	void serviceAccountByNameCreated() throws Exception {
		mockMvc.perform(write().with(authentication(identity("triage-bot", List.of()))))
				.andExpect(status().isCreated());
	}

	@Test
	@DisplayName("no credentials offers both Basic and Bearer challenges")
	void missingCredentialsOffersBothChallenges() throws Exception {
		mockMvc.perform(write())
				.andExpect(status().isUnauthorized())
				.andExpect(header().stringValues(HttpHeaders.WWW_AUTHENTICATE,
						"Basic realm=\"issue-api\", charset=\"UTF-8\"",
						"Bearer realm=\"issue-api\""));
	}

	@Test
	@DisplayName("a rejected bearer token is answered in Bearer, never Basic")
	void badBearerTokenAnsweredInBearer() throws Exception {
		given(this.jwtDecoder.decode(anyString())).willThrow(new BadJwtException("signature mismatch"));

		mockMvc.perform(write().header(HttpHeaders.AUTHORIZATION, "Bearer not-a-real-token"))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, startsWith("Bearer ")));
	}

	/** Builds the Authentication the application would really construct for this user. */
	private Authentication identity(String username, List<String> roles) {
		Jwt jwt = Jwt.withTokenValue("token")
				.header("alg", "RS256")
				.claim("sub", "a8f136eb-30d9-40fd-a40c-0bb96ffb1fac")
				.claim("preferred_username", username)
				.claim("roles", roles)
				.issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300))
				.build();
		return this.jwtAuthenticationConverter.convert(jwt);
	}

	private static MockHttpServletRequestBuilder write() {
		return post("/api/v1/issues").contentType(MediaType.APPLICATION_JSON).content(BODY);
	}
}
