package com.surendra.oidc.web;

import java.util.List;
import java.util.Map;

import com.surendra.oidc.security.AppAuthorizationManager;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;

/**
 * A single page that drives every authentication mechanism in this project, so
 * the behaviour can be compared without curl, DevTools or three browser windows.
 * <p>
 * Deliberately <b>public and read-only about itself</b>: it owns no privileged
 * operation. Every request it makes is an ordinary HTTP call to the same API any
 * other client would use, issued from the browser so the real status codes and
 * response headers are visible. The page proves nothing on its own — it just
 * makes the existing behaviour observable.
 * <p>
 * Available with or without the {@code oidc} profile. Without it, the bearer and
 * browser-login sections disable themselves, which is itself worth seeing: the
 * app really does degrade to Basic-only rather than half-failing.
 */
@Controller
public class ConsoleController {

	private static final String REGISTRATION_ID = "keycloak";

	private final AppAuthorizationManager authorizationManager;

	/**
	 * Absent unless the {@code oidc} profile created it — the same bean-presence
	 * test {@code ApiSecurityConfig} uses to decide whether bearer auth exists.
	 */
	private final ObjectProvider<ClientRegistrationRepository> clientRegistrations;

	private final RestClient http = RestClient.create();

	public ConsoleController(AppAuthorizationManager authorizationManager,
			ObjectProvider<ClientRegistrationRepository> clientRegistrations) {
		this.authorizationManager = authorizationManager;
		this.clientRegistrations = clientRegistrations;
	}

	@GetMapping("/console")
	public String console(Model model) {
		model.addAttribute("oidcEnabled", registration() != null);
		return "console";
	}

	/**
	 * Reports the <em>browser session</em> identity, which is not the same thing as
	 * the API identity. Served by whichever chain claims {@code /console/**}: the
	 * session-aware browser chain under the {@code oidc} profile, the stateless API
	 * chain otherwise — which is exactly why it answers "not signed in" there.
	 */
	@GetMapping("/console/session")
	@ResponseBody
	public Map<String, Object> session(Authentication authentication) {
		boolean signedIn = authentication != null && authentication.isAuthenticated()
				&& !(authentication instanceof AnonymousAuthenticationToken);
		if (!signedIn) {
			return Map.of("signedIn", false);
		}
		List<String> authorities = authentication.getAuthorities().stream()
				.map(GrantedAuthority::getAuthority)
				.sorted()
				.toList();
		return Map.of("signedIn", true,
				"name", authentication.getName(),
				"authenticationType", authentication.getClass().getSimpleName(),
				"authorities", authorities,
				"authorized", this.authorizationManager.isAuthorized(authentication));
	}

	/**
	 * Obtains an access token from the IdP on the page's behalf, so the console can
	 * demonstrate the bearer path.
	 * <p>
	 * This is a <b>development convenience, not a production pattern</b>, and it is
	 * worth being precise about why it is acceptable here rather than waving at it.
	 * It performs the Resource Owner Password Credentials grant — the caller must
	 * supply a valid username and password, so the endpoint mints nothing that
	 * Keycloak's own public token endpoint would not mint for the same credentials.
	 * What it avoids is putting the confidential client's secret into page source.
	 * <p>
	 * The password grant is deprecated in OAuth 2.1 precisely because it teaches
	 * clients to handle passwords. It exists in this realm to make the scripted
	 * matrix possible; a real service would not enable it.
	 */
	@PostMapping("/console/token")
	@ResponseBody
	public ResponseEntity<Map<String, Object>> token(@RequestBody Map<String, String> credentials) {
		ClientRegistration registration = registration();
		if (registration == null) {
			return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
					.body(Map.of("error", "OIDC is not configured. Start the app with the 'oidc' profile."));
		}

		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		form.add("grant_type", "password");
		form.add("client_id", registration.getClientId());
		form.add("client_secret", registration.getClientSecret());
		form.add("username", credentials.getOrDefault("username", ""));
		form.add("password", credentials.getOrDefault("password", ""));
		form.add("scope", "openid");

		try {
			Map<String, Object> response = this.http.post()
					.uri(registration.getProviderDetails().getTokenUri())
					.contentType(MediaType.APPLICATION_FORM_URLENCODED)
					.body(form)
					.retrieve()
					.body(new ParameterizedTypeReference<Map<String, Object>>() {
					});
			Object accessToken = (response != null) ? response.get("access_token") : null;
			if (accessToken == null) {
				return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
						.body(Map.of("error", "The token endpoint returned no access_token."));
			}
			return ResponseEntity.ok(Map.of("access_token", accessToken));
		}
		catch (RestClientResponseException ex) {
			// Surfaced verbatim: Keycloak's own error text is more useful than
			// anything this layer could invent ("invalid_grant" for a bad password,
			// "Account is not fully set up" for a missing required action).
			return ResponseEntity.status(ex.getStatusCode())
					.body(Map.of("error", ex.getResponseBodyAsString()));
		}
		catch (RestClientException ex) {
			return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
					.body(Map.of("error", "Could not reach the identity provider: " + ex.getMessage()));
		}
	}

	private ClientRegistration registration() {
		ClientRegistrationRepository repository = this.clientRegistrations.getIfAvailable();
		return (repository != null) ? repository.findByRegistrationId(REGISTRATION_ID) : null;
	}
}
