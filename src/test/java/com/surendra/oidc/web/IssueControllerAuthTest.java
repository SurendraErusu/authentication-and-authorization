package com.surendra.oidc.web;

import com.surendra.oidc.config.ApiSecurityConfig;
import com.surendra.oidc.config.AppProperties;
import com.surendra.oidc.domain.IssueStore;
import com.surendra.oidc.security.ApiAccessDeniedHandler;
import com.surendra.oidc.security.AppAuthorizationManager;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The status-code matrix — the part worth pinning down in tests, because the
 * 401/403 boundary is exactly what regresses when someone edits a filter chain.
 * <p>
 * 401 means "I do not know who you are"; 403 means "I know who you are and the
 * answer is no". Collapsing them (a common mistake) leaves clients unable to
 * tell "retry with credentials" from "stop retrying".
 * <p>
 * No LDAP server runs here: {@code @WebMvcTest} loads only the web slice, and
 * identities are injected directly as name + authorities. That is deliberate —
 * this test asserts authorization rules, and would be testing two things at once
 * if it also had to authenticate. The security chain under test is imported
 * explicitly because slices do not pick up arbitrary {@code @Configuration}.
 */
@WebMvcTest(IssueController.class)
@Import({ ApiSecurityConfig.class, AppAuthorizationManager.class, IssueStore.class, ApiAccessDeniedHandler.class })
@EnableConfigurationProperties(AppProperties.class)
@TestPropertySource(properties = {
		"app.authz.allowed-users=triage-bot",
		"app.authz.allowed-authorities=ROLE_maintainer" })
class IssueControllerAuthTest {

	private static final String BODY = """
			{"title":"Flaky assertion in the nightly build"}""";

	@Autowired
	private MockMvc mockMvc;

	@Test
	@DisplayName("GET is public: anonymous read succeeds")
	void anonymousReadAllowed() throws Exception {
		mockMvc.perform(get("/api/v1/issues"))
				.andExpect(status().isOk());
	}

	@Test
	@DisplayName("anonymous write is 401 — authentication is missing")
	void anonymousWriteUnauthorized() throws Exception {
		mockMvc.perform(write())
				.andExpect(status().isUnauthorized());
	}

	@Test
	@DisplayName("authenticated but not allow-listed is 403 — not 401")
	void authenticatedNotAllowListedForbidden() throws Exception {
		mockMvc.perform(write().with(user("bob").authorities(new SimpleGrantedAuthority("ROLE_reporter"))))
				.andExpect(status().isForbidden());
	}

	@Test
	@DisplayName("allow-listed group grants the write")
	void allowListedGroupCreated() throws Exception {
		mockMvc.perform(write().with(user("alice").authorities(new SimpleGrantedAuthority("ROLE_maintainer"))))
				.andExpect(status().isCreated());
	}

	@Test
	@DisplayName("allow-listed service account grants the write with no group at all")
	void allowListedServiceAccountCreated() throws Exception {
		mockMvc.perform(write().with(user("triage-bot").authorities()))
				.andExpect(status().isCreated());
	}

	private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder write() {
		return post("/api/v1/issues").contentType(MediaType.APPLICATION_JSON).content(BODY);
	}
}
