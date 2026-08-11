package com.surendra.oidc.web;

import java.util.List;

import com.surendra.oidc.security.AppAuthorizationManager;

import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * The page you land on after logging in through Keycloak.
 * <p>
 * Exists to make the browser flow observable: it shows the ID token claims and
 * the authorities they produced, so the mapping done in {@link com.surendra.oidc.config.JwtClaimsConfig}
 * can be checked by eye rather than inferred from a 403.
 */
@Controller
@Profile("oidc")
public class UiController {

	private final AppAuthorizationManager authorizationManager;

	public UiController(AppAuthorizationManager authorizationManager) {
		this.authorizationManager = authorizationManager;
	}

	@GetMapping("/ui/me")
	public String me(Authentication authentication, Model model) {
		List<String> authorities = authentication.getAuthorities().stream()
				.map(GrantedAuthority::getAuthority)
				.sorted()
				.toList();

		model.addAttribute("name", authentication.getName());
		model.addAttribute("authenticationType", authentication.getClass().getSimpleName());
		model.addAttribute("authorities", authorities);
		model.addAttribute("authorized", this.authorizationManager.isAuthorized(authentication));

		if (authentication.getPrincipal() instanceof OidcUser user) {
			model.addAttribute("email", user.getEmail());
			model.addAttribute("subject", user.getSubject());
			model.addAttribute("issuer", String.valueOf(user.getIssuer()));
			model.addAttribute("roles", user.getIdToken().getClaimAsStringList("roles"));
		}
		return "me";
	}

	/**
	 * Where Keycloak sends the browser back to once it has ended its own session.
	 * <p>
	 * Deliberately public. If this page required authentication the logout would
	 * still have worked, but the redirect would immediately start a fresh login —
	 * which is indistinguishable, from the outside, from a logout that did nothing.
	 */
	@GetMapping("/ui/logged-out")
	public String loggedOut() {
		return "logged-out";
	}
}
