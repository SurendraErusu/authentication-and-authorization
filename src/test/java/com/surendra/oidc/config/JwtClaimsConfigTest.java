package com.surendra.oidc.config;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.surendra.oidc.security.AppAuthorizationManager;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests the OIDC-to-authorities adapter — the only genuinely new logic that
 * phases 4 and 5 added.
 * <p>
 * The assertions are deliberately written against the <em>literal string</em>
 * {@code ROLE_maintainer} rather than against a constant, because the value
 * being tested is agreement with a separate subsystem (the LDAP authorities
 * populator). A shared constant would let both sides drift together and still
 * pass.
 */
class JwtClaimsConfigTest {

	/** Exactly what DefaultLdapAuthoritiesPopulator produces for group maintainer. */
	private static final String LDAP_EQUIVALENT_AUTHORITY = "ROLE_maintainer";

	private final JwtClaimsConfig config = new JwtClaimsConfig();

	@Test
	@DisplayName("bearer token: roles claim becomes the same authority LDAP produces")
	void jwtRolesBecomeAuthorities() {
		JwtAuthenticationConverter converter = this.config.jwtAuthenticationConverter();

		AbstractAuthenticationToken token = converter.convert(jwt("alice", List.of("maintainer")));

		assertThat(authorities(token)).contains(LDAP_EQUIVALENT_AUTHORITY);
	}

	@Test
	@DisplayName("bearer token: principal is preferred_username, not the opaque sub")
	void jwtPrincipalIsUsername() {
		JwtAuthenticationConverter converter = this.config.jwtAuthenticationConverter();

		AbstractAuthenticationToken token = converter.convert(jwt("triage-bot", List.of()));

		// If this were `sub`, the allow-list would need a UUID in it.
		assertThat(token.getName()).isEqualTo("triage-bot");
	}

	@Test
	@DisplayName("browser login: roles claim in the ID token becomes the same authority")
	void oidcLoginRolesBecomeAuthorities() {
		GrantedAuthoritiesMapper mapper = this.config.oidcAuthoritiesMapper();

		var mapped = mapper.mapAuthorities(List.of(new OidcUserAuthority(idToken(List.of("maintainer")))));

		assertThat(mapped.stream().map(GrantedAuthority::getAuthority)).contains(LDAP_EQUIVALENT_AUTHORITY);
	}

	@Test
	@DisplayName("browser login: a user with no roles yields no extra authorities, and does not blow up")
	void oidcLoginWithoutRolesClaim() {
		GrantedAuthoritiesMapper mapper = this.config.oidcAuthoritiesMapper();

		// Keycloak omits the claim entirely rather than sending an empty array.
		var mapped = mapper.mapAuthorities(List.of(new OidcUserAuthority(idToken(null))));

		assertThat(mapped.stream().map(GrantedAuthority::getAuthority))
				.doesNotContain(LDAP_EQUIVALENT_AUTHORITY);
	}

	@Test
	@DisplayName("the allow-list reaches the same verdict for an LDAP identity and a JWT identity")
	void sameVerdictAcrossMechanisms() {
		AppAuthorizationManager authorization = new AppAuthorizationManager(
				new AppProperties(new AppProperties.Authz(Set.of("triage-bot"), Set.of(LDAP_EQUIVALENT_AUTHORITY))));

		Authentication fromLdap = UsernamePasswordAuthenticationToken.authenticated("alice", "n/a",
				List.of(new SimpleGrantedAuthority(LDAP_EQUIVALENT_AUTHORITY)));
		Authentication fromJwt = this.config.jwtAuthenticationConverter()
				.convert(jwt("alice", List.of("maintainer")));

		assertThat(authorization.isAuthorized(fromLdap)).isTrue();
		assertThat(authorization.isAuthorized(fromJwt)).isTrue();
		assertThat(fromLdap.getName()).isEqualTo(fromJwt.getName());
	}

	private static Jwt jwt(String username, List<String> roles) {
		return Jwt.withTokenValue("token")
				.header("alg", "RS256")
				.claim("sub", "a8f136eb-30d9-40fd-a40c-0bb96ffb1fac")
				.claim("preferred_username", username)
				.claim("roles", roles)
				.issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300))
				.build();
	}

	private static OidcIdToken idToken(List<String> roles) {
		Map<String, Object> claims = (roles != null)
				? Map.of("sub", "a8f136eb", "preferred_username", "alice", "roles", roles)
				: Map.of("sub", "a8f136eb", "preferred_username", "alice");
		return new OidcIdToken("token", Instant.now(), Instant.now().plusSeconds(300), claims);
	}

	private static List<String> authorities(AbstractAuthenticationToken token) {
		return token.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList();
	}
}
