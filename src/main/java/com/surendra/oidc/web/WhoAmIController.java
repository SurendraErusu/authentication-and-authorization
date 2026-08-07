package com.surendra.oidc.web;

import java.util.List;
import java.util.Map;

import com.surendra.oidc.security.AppAuthorizationManager;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Diagnostic endpoint — the single most useful thing in this project for
 * understanding what is going on.
 * <p>
 * Call it with Basic auth and you get {@code UsernamePasswordAuthenticationToken}.
 * Call it in phase 4 with a bearer token and you get {@code JwtAuthenticationToken}.
 * Call it in phase 5 from a browser and you get {@code OAuth2AuthenticationToken}.
 * <b>The {@code authorities} and {@code authorized} fields come out identical.</b>
 * That equivalence is what lets one allow-list serve three authentication mechanisms.
 */
@RestController
public class WhoAmIController {

	private final AppAuthorizationManager authorizationManager;

	public WhoAmIController(AppAuthorizationManager authorizationManager) {
		this.authorizationManager = authorizationManager;
	}

	@GetMapping("/api/v1/whoami")
	public Map<String, Object> whoAmI(Authentication authentication) {
		List<String> authorities = authentication.getAuthorities().stream()
				.map(GrantedAuthority::getAuthority)
				.sorted()
				.toList();
		return Map.of(
				"name", authentication.getName(),
				"authenticationType", authentication.getClass().getSimpleName(),
				"principalType", authentication.getPrincipal().getClass().getSimpleName(),
				"authorities", authorities,
				"authorized", authorizationManager.isAuthorized(authentication));
	}
}
