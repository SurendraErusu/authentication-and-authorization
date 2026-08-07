package com.surendra.oidc.security;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

/**
 * Returns 403 with a body that says the request was understood and refused.
 * <p>
 * Critically it emits <b>no</b> {@code WWW-Authenticate} header. Adding one here
 * is a frequent bug: it invites the client to retry with different credentials,
 * when the credentials were fine and the identity simply is not on the
 * allow-list. Clients then loop, and browsers pop a login box that cannot help.
 */
@Component
public class ApiAccessDeniedHandler implements AccessDeniedHandler {

	@Override
	public void handle(HttpServletRequest request, HttpServletResponse response,
			AccessDeniedException accessDeniedException) throws IOException {

		response.setStatus(HttpStatus.FORBIDDEN.value());
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.getWriter().write("""
				{"status":403,"error":"Forbidden",\
				"message":"Authenticated, but not permitted to perform this operation."}""");
	}
}
