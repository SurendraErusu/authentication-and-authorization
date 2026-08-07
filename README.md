# OIDC deep dive — Basic/LDAP and OIDC on one authorization rule

A hands-on companion project for a Medium series on OAuth 2.0, OIDC and JWT.

The service itself is a deliberately boring issue tracker: anyone may read the
issues, only certain identities may open or close one. The domain is throwaway.
The security wiring around it is the subject.

The premise is the one most engineers actually face: **you already have a working
service with HTTP Basic authentication, and you need to add OIDC without breaking
it.** Not a greenfield "hello OIDC" demo.

The claim this project exists to demonstrate:

> Authentication (who are you) and authorization (what may you do) are separate
> concerns. Get the separation right and a service can support LDAP passwords,
> bearer tokens and browser SSO simultaneously, with **one** authorization rule
> that never learns which is which.

The evidence is not an argument, it is a diff:

```console
$ git diff <phase-2-commit> HEAD -- src/main/java/com/surendra/oidc/security/AppAuthorizationManager.java
$                                     # no output
```

That file was written when the only way in was an LDAP password. Two more
authentication mechanisms were added on top of it without a single character
changing.

## Status — all phases complete

| Phase | Contents |
|---|---|
| 0 | Toolchain: Java 25, Maven, Docker (colima) |
| 1 | Domain + REST API, no security |
| 2 | HTTP Basic against embedded LDAP, allow-list, 401/403 semantics |
| 3 | Keycloak 26.4 realm in Docker, imported from committed JSON |
| 4 | Bearer JWT resource server, `roles` claim → authorities |
| 5 | Browser login, Authorization Code + PKCE, BFF pattern |
| 6 | `WWW-Authenticate` negotiation between Basic and Bearer |

Java 25 · Spring Boot 4.1.0 · Spring Security 7.1.0 · Keycloak 26.4 · Maven

Everything is hand-written. There is no shared auth starter and no
auto-configuration hiding the filter chain — the whole point is to see the wiring.

## Run it

```bash
# Basic/LDAP only — no Docker needed
./mvnw spring-boot:run
./scripts/auth-matrix.sh

# With OIDC
docker compose -f docker/docker-compose.yml up -d          # Keycloak on :8081
./mvnw spring-boot:run -Dspring-boot.run.profiles=oidc
./scripts/oidc-matrix.sh          # runs the matrix twice, diffs Basic vs Bearer
./scripts/browser-login.sh alice  # drives the full redirect flow from the shell

./mvnw test                       # 31 tests
```

Then open <http://localhost:8080/ui/me> in a browser to do the login by hand.
Keycloak admin console is at <http://localhost:8081> (`admin` / `admin`).

Nothing is hosted. Every URL above is a local process on your own machine.

## The three identities

The same three users exist in **both** the LDAP directory and the Keycloak realm,
with the same passwords (`password`) and the same group/role names — so any user
can be tested through any mechanism and the answer must not change.

| User | LDAP group | Keycloak realm role | Allow-listed by name | Write result |
|---|---|---|---|---|
| `alice` | `maintainer` | `maintainer` | no | **201** — via group/role |
| `bob` | none | `reporter` | no | **403** — authenticates fine, not authorized |
| `triage-bot` | none | none | yes | **201** — service-account path |

`bob` is the important one. A design that returns 401 for him has collapsed
authentication into authorization.

## The two chains

```
                          ┌─ /ui/**, /login/**, /oauth2/**  ─→  BrowserLoginSecurityConfig  @Order(1)
                          │                                     session + CSRF, oauth2Login, PKCE
   incoming request  ─────┤                                     tokens stay server-side
                          │
                          └─ everything else                ─→  ApiSecurityConfig  @Order(LOWEST)
                                                                stateless, no CSRF
                                                                HTTP Basic  ─┐
                                                                Bearer JWT  ─┤
                                                                             ↓
                                                            AppAuthorizationManager
                                                            (name + authorities, nothing else)
```

Bearer support switches on from the **presence of a `JwtDecoder` bean**, not an
`if` on a property. Boot only creates that bean when an `issuer-uri` is set, which
only happens in the `oidc` profile — so the app degrades cleanly to Basic-only
when Keycloak is not running, and there is no code path that can be enabled
without a real IdP behind it.

## What each piece is for

| File | Why it exists |
|---|---|
| [`AppAuthorizationManager`](src/main/java/com/surendra/oidc/security/AppAuthorizationManager.java) | The allow-list. The only authorization logic the app owns. Unchanged since phase 2. |
| [`ApiSecurityConfig`](src/main/java/com/surendra/oidc/config/ApiSecurityConfig.java) | Stateless chain: Basic always, Bearer when a `JwtDecoder` exists. |
| [`BrowserLoginSecurityConfig`](src/main/java/com/surendra/oidc/config/BrowserLoginSecurityConfig.java) | Authorization Code + PKCE, session-based, CSRF on. |
| [`JwtClaimsConfig`](src/main/java/com/surendra/oidc/config/JwtClaimsConfig.java) | The entire OIDC→authorities adapter. Two beans, because bearer and browser login need separate ones. |
| [`LdapAuthenticationConfig`](src/main/java/com/surendra/oidc/config/LdapAuthenticationConfig.java) | Binds Basic credentials against the directory; maps groups to authorities. |
| [`ApiAuthenticationEntryPoint`](src/main/java/com/surendra/oidc/security/ApiAuthenticationEntryPoint.java) | Answers 401 in the dialect the caller opened with. |
| [`WhoAmIController`](src/main/java/com/surendra/oidc/web/WhoAmIController.java) | Prints the live `Authentication` type and authorities. The best teaching tool here. |
| [`realm-export.json`](docker/keycloak/realm-export.json) | The whole IdP as a committed file. `down -v` then `up` reproduces it exactly. |

## Things that cost real time (article material)

Every one of these was hit while building, not recalled from memory.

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
New in Security 7 and visible in every `whoami` response below.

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

## Tests

```
AppAuthorizationManagerTest    7   the allow-list, no HTTP, no directory
JwtClaimsConfigTest            5   claims → authorities, asserted equal to the LDAP strings
IssueControllerAuthTest        5   status-code matrix, Basic
BearerTokenAuthTest            6   the same matrix, Bearer, plus challenge negotiation
LdapBasicAuthIntegrationTest   7   real HTTP, real LDAP bind, real group search
OidcDeepDiveApplicationTests   1   boots with OAuth2 starters present but unconfigured
                              31
```

The split is deliberate: slice tests prove the *rules*, integration tests prove the
*wiring*. Gotcha #1 above passed every slice test and failed in reality.
