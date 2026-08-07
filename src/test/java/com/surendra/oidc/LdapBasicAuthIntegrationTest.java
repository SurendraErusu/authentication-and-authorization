package com.surendra.oidc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.resttestclient.TestRestTemplate;
import org.springframework.boot.resttestclient.autoconfigure.AutoConfigureTestRestTemplate;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end over real HTTP against the real embedded directory: credentials are
 * verified by an actual LDAP bind, and group membership is resolved by an actual
 * subtree search.
 * <p>
 * The slice test above proves the <em>rules</em>; this proves the <em>wiring</em>.
 * Both are needed — a passing slice test with a broken ContextSource base would
 * have hidden the misconfiguration that made every login fail.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureTestRestTemplate
@TestPropertySource(properties = "spring.ldap.embedded.port=0")
class LdapBasicAuthIntegrationTest {

	@Autowired
	private TestRestTemplate restTemplate;

	@Test
	@DisplayName("anonymous read is public")
	void anonymousReadIsPublic() {
		assertThat(restTemplate.getForEntity("/api/v1/issues", String.class).getStatusCode())
				.isEqualTo(HttpStatus.OK);
	}

	@Test
	@DisplayName("bad password is rejected by the directory bind")
	void badPasswordRejected() {
		assertThat(write(restTemplate.withBasicAuth("alice", "wrong-password")).getStatusCode())
				.isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	@Test
	@DisplayName("unknown user is rejected")
	void unknownUserRejected() {
		assertThat(write(restTemplate.withBasicAuth("nosuchuser", "password")).getStatusCode())
				.isEqualTo(HttpStatus.UNAUTHORIZED);
	}

	@Test
	@DisplayName("bob binds successfully but has no allow-listed group: 403")
	void validCredentialsWithoutGroupForbidden() {
		assertThat(write(restTemplate.withBasicAuth("bob", "password")).getStatusCode())
				.isEqualTo(HttpStatus.FORBIDDEN);
	}

	@Test
	@DisplayName("alice's LDAP group becomes ROLE_maintainer and grants the write")
	void groupMembershipGrantsWrite() {
		assertThat(write(restTemplate.withBasicAuth("alice", "password")).getStatusCode())
				.isEqualTo(HttpStatus.CREATED);
	}

	@Test
	@DisplayName("service account is granted by name despite belonging to no group")
	void serviceAccountGrantedByName() {
		assertThat(write(restTemplate.withBasicAuth("triage-bot", "password")).getStatusCode())
				.isEqualTo(HttpStatus.CREATED);
	}

	@Test
	@DisplayName("the LDAP group surfaces as a plain GrantedAuthority")
	void ldapGroupSurfacesAsAuthority() {
		ResponseEntity<String> response = restTemplate.withBasicAuth("alice", "password")
				.getForEntity("/api/v1/whoami", String.class);

		assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
		// Phase 4 will assert this exact same authority string arrives from a JWT.
		assertThat(response.getBody()).contains("ROLE_maintainer").contains("\"authorized\":true");
	}

	private ResponseEntity<String> write(TestRestTemplate template) {
		HttpHeaders headers = new HttpHeaders();
		headers.setContentType(MediaType.APPLICATION_JSON);
		return template.exchange("/api/v1/issues", HttpMethod.POST,
				new HttpEntity<>("{\"title\":\"integration-test-issue\"}", headers), String.class);
	}
}
