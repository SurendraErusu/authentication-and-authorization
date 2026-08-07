package com.surendra.oidc.config;

import java.util.Set;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Everything this application owns that is not provided by Spring Security itself.
 * <p>
 * Deliberately tiny. LDAP connection details live under {@code spring.ldap.*} and
 * OIDC details will live under {@code spring.security.oauth2.*} — framework
 * namespaces, not ours. What is genuinely application-specific is only the
 * allow-list.
 */
@ConfigurationProperties(prefix = "app")
public record AppProperties(@DefaultValue Authz authz) {

	/**
	 * @param allowedUsers principal names permitted to write, regardless of group.
	 * Use for service accounts.
	 * @param allowedAuthorities authorities (LDAP groups or OIDC roles) permitted
	 * to write.
	 */
	public record Authz(@DefaultValue Set<String> allowedUsers,
			@DefaultValue Set<String> allowedAuthorities) {
	}
}
