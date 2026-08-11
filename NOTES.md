# Things that cost real time

Field notes from building [this project](README.md). Every one was hit while
building, not recalled from memory — these are the parts worth writing about.

**1. `spring.ldap.embedded.base-dn` does not set `spring.ldap.base`.**
Boot's embedded-LDAP autoconfiguration sets `spring.ldap.urls` for you but leaves
the context source base empty. `userDnPatterns("uid={0},ou=people")` then resolves
to `uid=alice,ou=people` with no `dc=example,dc=com` suffix, every bind fails, and
**nothing is logged at default level** — you just get 401 for valid credentials.

**2. `AuthorizationManager.check()` no longer exists in Spring Security 7.**
The interface is now a single `authorize(Supplier<? extends Authentication>, T)`
returning `AuthorizationResult`. Removed, not deprecated.

**3. Authorities now include authentication factors.**
`FACTOR_PASSWORD` for Basic, `FACTOR_BEARER` for tokens, alongside the real roles.
New in Security 7 and visible in every `whoami` response.

**4. Group names get upper-cased by default, OIDC claims do not.**
`DefaultLdapAuthoritiesPopulator` turns group `maintainer` into
`ROLE_MAINTAINER`, while the OIDC role `maintainer` becomes
`ROLE_maintainer`. Two spellings of one concept means two allow-list entries
forever. `setConvertToUpperCase(false)` normalises them. This had to be decided in
phase 2, before OIDC existed.

**5. Spring Boot 4 split its modules aggressively.**
`spring-boot-starter-web` is now `-webmvc`; OAuth2 starters are
`spring-boot-starter-security-oauth2-client`; `TestRestTemplate` moved to
`spring-boot-resttestclient` **and** needs `spring-boot-restclient` for
`RestTemplateBuilder`. Missing the second fails with "Failed to deduce bean type",
which names neither module.

**6. OAuth2 starters on the classpath are inert; a populated `issuer-uri` is not.**
Both starters are dependencies from phase 1 and the app boots fine, because no
`spring.security.oauth2.*` property is set. Set a blank or placeholder `issuer-uri`
and startup fails — Spring eagerly fetches `/.well-known/openid-configuration`.
This is why OIDC config lives in `application-oidc.yml` behind a profile.
`OidcDeepDiveApplicationTests` pins the behaviour.

**7. Keycloak's `roles` are not where you first look.**
Realm roles land in `realm_access.roles` — *nested*, and in the access token only,
not the ID token. A protocol mapper in the realm export flattens them to a
top-level `roles` claim present in both, which is what makes one claim name work
for the bearer path and the browser path alike.

**8. `oauth2Login` ignores your `JwtAuthenticationConverter` entirely.**
It builds an `OidcUserAuthority` from the ID token and needs a separate
`GrantedAuthoritiesMapper`. The failure mode is nasty: login succeeds, the user is
named correctly, and every write returns 403 because the roles never became
authorities.

**9. PKCE is off by default for confidential clients.**
Spring enables it automatically only for public clients. The realm sets
`pkce.code.challenge.method=S256`, so Keycloak rejects an authorization request
with no `code_challenge` — and the error does not mention PKCE. Fixed with
`OAuth2AuthorizationRequestCustomizers.withPkce()`.

**10. Keycloak's `VERIFY_PROFILE` required action blocks logins for incomplete users.**
A user imported without an email authenticates and then fails with
`Account is not fully set up` — which reads like a password problem and is not.

**11. `preferred_username`, not `sub`.**
The default JWT principal name is `sub`, an opaque UUID. Leave it and the
service-account allow-list needs UUIDs in it. This also bit the *tests*: the
`jwt()` request post-processor names principals from `sub`, so the bearer tests
build identities through the real converter instead — otherwise they would have
asserted against a principal name the application never produces.

**12. A local-only logout is invisible, not broken.**
`logout().logoutSuccessUrl("/ui/me")` genuinely destroys the app session — and the
user still ends up logged in. SSO creates *two* sessions; ending the app's leaves
Keycloak's cookie alive, so the next protected page gets a fresh authorization
code with no prompt. It looks like a dead button, and the temptation is to go
hunting in the wrong place entirely. The fix is
`OidcClientInitiatedLogoutSuccessHandler`, which redirects to the provider's
`end_session_endpoint` with an `id_token_hint`. Two details bite: the
`post_logout_redirect_uri` must be registered on the client in the realm or
Keycloak refuses to redirect back, and that landing page must be `permitAll()` —
send a logged-out user to a protected page and the redirect starts a fresh login,
reproducing the original symptom exactly.

**13. The CSRF cookie value is not the CSRF token value.**
With `CookieCsrfTokenRepository`, the obvious thing — read `XSRF-TOKEN` from
`document.cookie`, send it back in `X-XSRF-TOKEN` — **fails**. Spring Security
XOR-masks the token per response as BREACH mitigation, so the value rendered into
the page differs from the raw value in the cookie every time. A page must send the
rendered `${_csrf.token}`, not the cookie. The failure is doubly confusing because
a rejected CSRF token surfaces as a bare **401**, which sends you hunting through
authentication config for a problem that lives in the CSRF filter.

**14. The browser re-attaches cached Basic credentials, and lies to your test.**
Type a password into an origin once and the browser caches it for the rest of the
session, re-attaching it to any credentialed request without prompting. So the
"does a session cookie authenticate the API?" test returns **200**, and the design
looks broken in the safe direction — it appears the stateless chain honours
sessions. The only visible trace is `FACTOR_PASSWORD` in the response body, which
is the wrong factor entirely. Every anonymous or session-only test has to run in a
private window, and `/console` now detects the case and says so rather than
reporting a false pass.

