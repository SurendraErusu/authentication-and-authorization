package com.surendra.oidc.security;

import java.util.function.Supplier;

import com.surendra.oidc.config.AppProperties;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

/**
 * The allow-list: the only authorization logic this application owns.
 * <p>
 * <b>Read this class as the thesis of the whole project.</b> It never asks how the
 * caller authenticated. It sees a {@link Authentication} with a name and a set of
 * {@link GrantedAuthority}, and that is all it needs — whether those authorities
 * came from an LDAP {@code memberOf} lookup or an OIDC {@code roles} claim.
 * <p>
 * Concretely: this file is written in phase 2 (Basic/LDAP only) and is expected to
 * still be byte-for-byte identical after phase 4 adds bearer-token auth and phase 5
 * adds browser login. If you ever have to edit it to make OIDC work, the
 * authentication layer has leaked into the authorization layer.
 * <p>
 * Note the Spring Security 7 shape: {@code AuthorizationManager} now has a single
 * abstract method {@code authorize(...)} returning {@link AuthorizationResult}. The
 * old {@code check(...)} method — which every tutorial written before 2025 uses —
 * has been removed, not merely deprecated.
 */
@Component
public class AppAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

	private final AppProperties properties;

	public AppAuthorizationManager(AppProperties properties) {
		this.properties = properties;
	}

	@Override
	public AuthorizationResult authorize(Supplier<? extends Authentication> authentication,
			RequestAuthorizationContext context) {
		return new AuthorizationDecision(isAuthorized(authentication.get()));
	}

	/**
	 * Exposed separately from {@link #authorize} so the same rule can back method
	 * security ({@code @PreAuthorize("@appAuthorizationManager.isAuthorized(authentication)")})
	 * and diagnostics, not just URL rules.
	 */
	public boolean isAuthorized(Authentication authentication) {
		if (authentication == null || !authentication.isAuthenticated()) {
			return false;
		}
		// Anonymous carries ROLE_ANONYMOUS and would otherwise sail through an
		// authority check if someone ever allow-listed a broad authority.
		if (authentication instanceof AnonymousAuthenticationToken) {
			return false;
		}
		// Path 1: named service accounts, matched on principal name.
		if (properties.authz().allowedUsers().contains(authentication.getName())) {
			return true;
		}
		// Path 2: group / role membership. LDAP groups and OIDC role claims both
		// arrive here as GrantedAuthority and are compared identically.
		return authentication.getAuthorities().stream()
				.map(GrantedAuthority::getAuthority)
				.anyMatch(properties.authz().allowedAuthorities()::contains);
	}
}
