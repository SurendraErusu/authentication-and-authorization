package com.surendra.oidc.security;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * Returns 401 and tells the caller <em>how</em> to authenticate.
 * <p>
 * Once a service accepts two credential types, the stock entry points stop being
 * adequate: {@code BasicAuthenticationEntryPoint} always demands Basic, and
 * {@code BearerTokenAuthenticationEntryPoint} always demands Bearer, so whichever
 * is registered last misleads half the callers.
 * <p>
 * The rule here is to answer in the dialect the caller opened with. Someone who
 * sent an expired bearer token is told {@code Bearer} with an {@code error} code
 * they can act on; a script that sent nothing is offered every mechanism actually
 * available. Getting this wrong is not cosmetic — an HTTP client that is told
 * {@code Basic} will prompt for a password when the real fix was to refresh a token.
 */
public class ApiAuthenticationEntryPoint implements AuthenticationEntryPoint {

	private final boolean bearerEnabled;

	public ApiAuthenticationEntryPoint(boolean bearerEnabled) {
		this.bearerEnabled = bearerEnabled;
	}

	@Override
	public void commence(HttpServletRequest request, HttpServletResponse response,
			AuthenticationException authenticationException) throws IOException {

		String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
		boolean attemptedBearer = authorization != null
				&& authorization.regionMatches(true, 0, "Bearer ", 0, "Bearer ".length());

		if (attemptedBearer) {
			// RFC 6750: the caller has a token and it did not work. Do not offer
			// Basic here — it would send them looking for a password they do not have.
			response.setHeader(HttpHeaders.WWW_AUTHENTICATE,
					"Bearer realm=\"issue-api\", error=\"invalid_token\", "
							+ "error_description=\"The access token is missing, expired or invalid\"");
		}
		else if (this.bearerEnabled) {
			// Nothing presented and both mechanisms are live. RFC 7235 allows
			// several challenges; let the caller pick.
			response.addHeader(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"issue-api\", charset=\"UTF-8\"");
			response.addHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer realm=\"issue-api\"");
		}
		else {
			response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"issue-api\", charset=\"UTF-8\"");
		}

		response.setStatus(HttpStatus.UNAUTHORIZED.value());
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.getWriter().write("""
				{"status":401,"error":"Unauthorized",\
				"message":"Authentication is required. Send HTTP Basic credentials or a bearer token."}""");
	}
}
