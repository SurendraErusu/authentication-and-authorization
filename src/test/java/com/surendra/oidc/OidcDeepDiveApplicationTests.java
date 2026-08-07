package com.surendra.oidc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

@SpringBootTest
@TestPropertySource(properties = "spring.ldap.embedded.port=0")
class OidcDeepDiveApplicationTests {

	/**
	 * More than a smoke test: {@code spring-boot-starter-security-oauth2-client}
	 * and {@code -oauth2-resource-server} are both on the classpath here, and the
	 * context still starts because no {@code spring.security.oauth2.*} property is
	 * set. Add a blank or placeholder {@code issuer-uri} and this test fails at
	 * startup — Spring tries to fetch the OpenID discovery document eagerly.
	 */
	@Test
	@DisplayName("context loads with OAuth2 starters present but unconfigured")
	void contextLoads() {
	}
}
