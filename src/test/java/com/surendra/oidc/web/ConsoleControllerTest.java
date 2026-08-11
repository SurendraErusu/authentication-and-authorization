package com.surendra.oidc.web;

import com.surendra.oidc.config.ApiSecurityConfig;
import com.surendra.oidc.config.AppProperties;
import com.surendra.oidc.security.ApiAccessDeniedHandler;
import com.surendra.oidc.security.AppAuthorizationManager;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The console is a public diagnostic page, and these tests pin the two properties
 * that keep it honest.
 * <p>
 * It must be reachable with no credentials — a login-gated page cannot demonstrate
 * what being logged out looks like. And with no {@code oidc} profile it must
 * degrade rather than pretend: no {@code ClientRegistrationRepository} bean exists,
 * so the token helper reports that plainly instead of failing obscurely.
 */
@WebMvcTest(ConsoleController.class)
@Import({ ApiSecurityConfig.class, AppAuthorizationManager.class, ApiAccessDeniedHandler.class })
@EnableConfigurationProperties(AppProperties.class)
@TestPropertySource(properties = "app.authz.allowed-authorities=ROLE_maintainer")
class ConsoleControllerTest {

	@Autowired
	private MockMvc mockMvc;

	@Test
	@DisplayName("the console loads with no credentials at all")
	void consoleIsPublic() throws Exception {
		mockMvc.perform(get("/console"))
				.andExpect(status().isOk())
				.andExpect(content().string(org.hamcrest.Matchers.containsString("test console")));
	}

	@Test
	@DisplayName("session endpoint reports 'not signed in' rather than refusing")
	void sessionEndpointIsPublic() throws Exception {
		mockMvc.perform(get("/console/session"))
				.andExpect(status().isOk())
				.andExpect(content().string(org.hamcrest.Matchers.containsString("\"signedIn\":false")));
	}

	@Test
	@DisplayName("without the oidc profile the token helper says so, and does not pretend")
	void tokenHelperDegradesWhenOidcIsAbsent() throws Exception {
		mockMvc.perform(post("/console/token")
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"username\":\"alice\",\"password\":\"password\"}"))
				.andExpect(status().isServiceUnavailable())
				.andExpect(content().string(org.hamcrest.Matchers.containsString("oidc")));
	}
}
