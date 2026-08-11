package com.surendra.oidc.config;

import com.surendra.oidc.security.ApiAccessDeniedHandler;
import com.surendra.oidc.security.ApiAuthenticationEntryPoint;
import com.surendra.oidc.security.AppAuthorizationManager;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

/**
 * The stateless API chain: HTTP Basic always, bearer tokens when OIDC is configured.
 * <p>
 * Registered last, so it acts as the catch-all for anything the browser chain in
 * {@link BrowserLoginSecurityConfig} does not claim.
 * <p>
 * The {@code authorizeHttpRequests} block is unchanged from phase 2, when the only
 * way in was a password. Adding a whole second authentication mechanism did not
 * require touching a single access rule — which is the outcome the design was
 * aiming for.
 */
@Configuration(proxyBeanMethods = false)
public class ApiSecurityConfig {

	/**
	 * Bearer support is switched on by the <em>presence of a {@link JwtDecoder}
	 * bean</em>, not by an {@code if} on a property.
	 * <p>
	 * Spring Boot only creates that bean when
	 * {@code spring.security.oauth2.resourceserver.jwt.issuer-uri} is set, which only
	 * happens in the {@code oidc} profile. So the condition is a genuine "is a
	 * working token validator available", and the app degrades cleanly to
	 * Basic-only when Keycloak is not running — no placeholder config, no failed
	 * startup, no code path that can be enabled without a real IdP behind it.
	 */
	@Bean
	@Order(Ordered.LOWEST_PRECEDENCE)
	SecurityFilterChain apiSecurityFilterChain(HttpSecurity http, AppAuthorizationManager authorizationManager,
			ApiAccessDeniedHandler accessDeniedHandler, ObjectProvider<JwtDecoder> jwtDecoderProvider,
			ObjectProvider<JwtAuthenticationConverter> jwtAuthenticationConverterProvider) throws Exception {

		JwtDecoder jwtDecoder = jwtDecoderProvider.getIfAvailable();
		boolean bearerEnabled = jwtDecoder != null;
		ApiAuthenticationEntryPoint entryPoint = new ApiAuthenticationEntryPoint(bearerEnabled);

		http
			// Stateless: every request carries its own credentials, so there is no
			// session cookie for a cross-site request to ride on. The browser chain
			// does keep CSRF, because there it genuinely applies.
			.csrf((csrf) -> csrf.disable())
			.sessionManagement((session) -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
			.authorizeHttpRequests((requests) -> requests
				// The diagnostic console. A public page that owns no privileged
				// operation: it only issues ordinary API calls from the browser.
				// Reached here only when the oidc profile is off, since the browser
				// chain claims it otherwise.
				.requestMatchers("/console", "/console/**").permitAll()
				.requestMatchers(HttpMethod.GET, "/api/v1/issues/**").permitAll()
				.requestMatchers(HttpMethod.GET, "/api/v1/whoami").authenticated()
				.requestMatchers("/api/v1/issues/**").access(authorizationManager)
				.anyRequest().authenticated())
			.httpBasic((basic) -> basic.authenticationEntryPoint(entryPoint))
			.exceptionHandling((exceptions) -> exceptions
				.authenticationEntryPoint(entryPoint)
				.accessDeniedHandler(accessDeniedHandler));

		if (bearerEnabled) {
			http.oauth2ResourceServer((oauth2) -> oauth2
				.authenticationEntryPoint(entryPoint)
				.accessDeniedHandler(accessDeniedHandler)
				.jwt((jwt) -> jwt
					.decoder(jwtDecoder)
					.jwtAuthenticationConverter(jwtAuthenticationConverterProvider.getObject())));
		}

		return http.build();
	}
}
