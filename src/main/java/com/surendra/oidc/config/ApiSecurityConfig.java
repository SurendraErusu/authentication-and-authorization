package com.surendra.oidc.config;

import com.surendra.oidc.security.AppAuthorizationManager;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * The hand-written security chain. Phase 2 state: HTTP Basic against LDAP only.
 * <p>
 * Phase 4 adds {@code .oauth2ResourceServer(...)} to this same chain, and phase 5
 * adds a second, higher-priority chain for browser login. The
 * {@code authorizeHttpRequests} block below is expected to survive both untouched.
 */
@Configuration(proxyBeanMethods = false)
public class ApiSecurityConfig {

	@Bean
	SecurityFilterChain apiSecurityFilterChain(HttpSecurity http, AppAuthorizationManager authorizationManager)
			throws Exception {
		return http
			// Stateless API: there is no session to fixate and no browser form to
			// forge from, and every caller presents credentials on every request.
			// Phase 5's browser chain will re-enable CSRF for exactly that reason.
			.csrf(csrf -> csrf.disable())
			.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
			.authorizeHttpRequests(requests -> requests
				// Reads are public — proves that "authenticated" and "authorized"
				// are separate axes rather than one switch.
				.requestMatchers(HttpMethod.GET, "/api/v1/issues/**").permitAll()
				// Any authenticated identity may inspect itself.
				.requestMatchers(HttpMethod.GET, "/api/v1/whoami").authenticated()
				// Writes must pass the allow-list. Note .access() takes the
				// AuthorizationManager bean directly.
				.requestMatchers("/api/v1/issues/**").access(authorizationManager)
				.anyRequest().authenticated())
			.httpBasic(Customizer.withDefaults())
			.build();
	}
}
