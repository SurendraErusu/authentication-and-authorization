package com.surendra.oidc.security;

import java.util.List;
import java.util.Set;

import com.surendra.oidc.config.AppProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for the allow-list, with no HTTP and no directory involved.
 * <p>
 * Every case is expressed purely in terms of a principal name and a set of
 * authorities, because that is genuinely all the rule depends on. The fact that
 * these tests need no LDAP server and no IdP is the evidence that authorization
 * here is decoupled from authentication.
 */
class AppAuthorizationManagerTest {

	private final AppAuthorizationManager manager = new AppAuthorizationManager(
			new AppProperties(new AppProperties.Authz(Set.of("triage-bot"), Set.of("ROLE_maintainer"))));

	@Test
	@DisplayName("null authentication is denied")
	void nullAuthenticationDenied() {
		assertThat(manager.isAuthorized(null)).isFalse();
	}

	@Test
	@DisplayName("anonymous is denied even though it carries an authority")
	void anonymousDenied() {
		Authentication anonymous = new AnonymousAuthenticationToken("key", "anonymousUser",
				AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
		assertThat(manager.isAuthorized(anonymous)).isFalse();
	}

	@Test
	@DisplayName("authentication flagged unauthenticated is denied regardless of authorities")
	void unauthenticatedDenied() {
		TestingAuthenticationToken token = new TestingAuthenticationToken("alice", "n/a", "ROLE_maintainer");
		token.setAuthenticated(false);
		assertThat(manager.isAuthorized(token)).isFalse();
	}

	@Test
	@DisplayName("allow-listed group grants access")
	void allowedAuthorityGranted() {
		assertThat(manager.isAuthorized(authenticated("alice", "ROLE_maintainer"))).isTrue();
	}

	@Test
	@DisplayName("authenticated user with no matching group is denied")
	void authenticatedButNotAllowListedDenied() {
		assertThat(manager.isAuthorized(authenticated("bob", "ROLE_reporter"))).isFalse();
	}

	@Test
	@DisplayName("service account is granted by principal name with no authorities at all")
	void allowedUserGrantedByName() {
		assertThat(manager.isAuthorized(authenticated("triage-bot"))).isTrue();
	}

	@Test
	@DisplayName("the same authority grants access whatever token type carries it")
	void identicalDecisionAcrossTokenTypes() {
		// This is the property the whole project is built to demonstrate. In phase 4
		// a JwtAuthenticationToken carrying ROLE_maintainer must land here and
		// produce exactly this same answer, with this class unmodified.
		Authentication fromLdap = authenticated("alice", "ROLE_maintainer");
		Authentication fromToken = new TestingAuthenticationToken("alice", "jwt", "ROLE_maintainer");

		assertThat(manager.isAuthorized(fromLdap))
				.isEqualTo(manager.isAuthorized(fromToken))
				.isTrue();
	}

	private static Authentication authenticated(String name, String... authorities) {
		return UsernamePasswordAuthenticationToken.authenticated(name, "n/a",
				List.of(authorities).stream().map(SimpleGrantedAuthority::new).toList());
	}
}
