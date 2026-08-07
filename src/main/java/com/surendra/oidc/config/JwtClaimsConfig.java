package com.surendra.oidc.config;

import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;

/**
 * Translates OIDC identity into the two things {@code AppAuthorizationManager}
 * understands: a principal name and a set of authorities.
 * <p>
 * <b>This class is the entire adapter between OIDC and the existing
 * authorization rule.</b> Everything downstream of here already worked in phase 2
 * against LDAP. Getting these two beans right is what makes the allow-list
 * portable across authentication mechanisms rather than tied to one.
 * <p>
 * The target is exact string equality with the LDAP side: the group
 * {@code maintainer} became {@code ROLE_maintainer}, so the OIDC role
 * {@code maintainer} must become {@code ROLE_maintainer} too — same prefix,
 * same case. Anything else silently forks the allow-list into per-mechanism
 * entries, which is the failure mode this design exists to avoid.
 */
@Configuration(proxyBeanMethods = false)
public class JwtClaimsConfig {

	/** Keycloak emits realm roles here because of the protocol mapper in the realm export. */
	private static final String ROLES_CLAIM = "roles";

	private static final String ROLE_PREFIX = "ROLE_";

	/**
	 * Bearer-token path (phase 4).
	 * <p>
	 * Two non-defaults matter. The authorities claim is {@code roles} rather than
	 * the default {@code scope}/{@code scp} — scopes describe what a <em>client</em>
	 * may do, roles describe what a <em>user</em> is, and conflating them is a
	 * common modelling error. The principal name is {@code preferred_username}
	 * rather than the default {@code sub}, which is an opaque UUID that would make
	 * the service-account allow-list unreadable and unstable.
	 */
	@Bean
	JwtAuthenticationConverter jwtAuthenticationConverter() {
		JwtGrantedAuthoritiesConverter authorities = new JwtGrantedAuthoritiesConverter();
		authorities.setAuthoritiesClaimName(ROLES_CLAIM);
		authorities.setAuthorityPrefix(ROLE_PREFIX);

		JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
		converter.setJwtGrantedAuthoritiesConverter(authorities);
		converter.setPrincipalClaimName("preferred_username");
		return converter;
	}

	/**
	 * Browser-login path (phase 5).
	 * <p>
	 * A separate mechanism is needed because {@code oauth2Login} never touches the
	 * converter above: it builds an {@link OidcUserAuthority} from the ID token and
	 * would otherwise hand the user nothing but {@code OIDC_USER} and raw
	 * {@code SCOPE_*} authorities. The role claim has to be dug out of the ID token
	 * explicitly.
	 * <p>
	 * This asymmetry is easy to miss: bearer tokens work, browser login appears to
	 * work — the user is logged in and named correctly — and then every write
	 * returns 403 because the roles never became authorities.
	 */
	@Bean
	GrantedAuthoritiesMapper oidcAuthoritiesMapper() {
		return (authorities) -> {
			Set<GrantedAuthority> mapped = new HashSet<>(authorities);
			authorities.stream()
					.filter(OidcUserAuthority.class::isInstance)
					.map(OidcUserAuthority.class::cast)
					.forEach((authority) -> mapped.addAll(rolesFrom(authority)));
			return mapped;
		};
	}

	private static Collection<GrantedAuthority> rolesFrom(OidcUserAuthority authority) {
		List<String> roles = authority.getIdToken().getClaimAsStringList(ROLES_CLAIM);
		if (roles == null) {
			// Keycloak omits the claim entirely for a user with no realm roles,
			// rather than sending an empty array.
			return Set.of();
		}
		return roles.stream()
				.map((role) -> (GrantedAuthority) new SimpleGrantedAuthority(ROLE_PREFIX + role))
				.toList();
	}
}
