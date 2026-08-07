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

The evidence is [`AppAuthorizationManager`](src/main/java/com/surendra/oidc/security/AppAuthorizationManager.java):
written in phase 2 against LDAP only, and expected to be byte-for-byte identical
after phases 4 and 5 add OIDC. If it ever needs editing, the design failed.

## Status

| Phase | Contents | State |
|---|---|---|
| 0 | Toolchain: Java 25, Maven, Docker (colima) | done |
| 1 | Domain + REST API, no security | done |
| 2 | HTTP Basic against embedded LDAP, allow-list, 401/403 semantics | done |
| 3 | Keycloak realm in Docker | not started |
| 4 | Bearer JWT resource server, claims → authorities | not started |
| 5 | Browser login (Authorization Code + PKCE) | not started |
| 6 | `WWW-Authenticate` negotiation between Basic and Bearer | not started |

## Stack

Java 25 · Spring Boot 4.1.0 · Spring Security 7.1.0 · Maven · UnboundID in-memory LDAP

Everything is hand-written. There is no shared auth starter and no
auto-configuration hiding the filter chain — the whole point is to see the wiring.

## Run it

```bash
./mvnw spring-boot:run          # starts app on :8080 and embedded LDAP on :8389
./scripts/auth-matrix.sh        # exercises every auth path
./mvnw test                     # 20 tests
```

No Docker needed until phase 3.

## The directory

Three users, all with password `password`, chosen to make the 401/403 boundary
observable:

| User | In `maintainer` group | Allow-listed by name | Write result |
|---|---|---|---|
| `alice` | yes | no | **201** — via group |
| `bob` | no | no | **403** — authenticates fine, not authorized |
| `triage-bot` | no | yes | **201** — service-account path |

`bob` is the important one. A design that returns 401 for him has collapsed
authentication into authorization.

## What each piece is for

| File | Why it exists |
|---|---|
| [`AppAuthorizationManager`](src/main/java/com/surendra/oidc/security/AppAuthorizationManager.java) | The allow-list. The only authorization logic the app owns. Identity-source agnostic by construction. |
| [`ApiSecurityConfig`](src/main/java/com/surendra/oidc/config/ApiSecurityConfig.java) | The filter chain. Public GETs, allow-listed writes. |
| [`LdapAuthenticationConfig`](src/main/java/com/surendra/oidc/config/LdapAuthenticationConfig.java) | Binds Basic credentials against the directory; maps groups to authorities. |
| [`WhoAmIController`](src/main/java/com/surendra/oidc/web/WhoAmIController.java) | Prints the live `Authentication` type and authorities. The best teaching tool here. |
| [`users.ldif`](src/main/resources/ldap/users.ldif) | The directory contents. |

## Things that cost real time (article material)

Every one of these was hit while building phase 2, not recalled from memory.

**1. `spring.ldap.embedded.base-dn` does not set `spring.ldap.base`.**
Boot's embedded-LDAP autoconfiguration sets `spring.ldap.urls` for you but leaves
the context source base empty. `userDnPatterns("uid={0},ou=people")` then resolves
to `uid=alice,ou=people` with no `dc=example,dc=com` suffix, every bind fails, and
**nothing is logged at default level** — you just get 401 for valid credentials.
Set `spring.ldap.base` explicitly.

**2. `AuthorizationManager.check()` no longer exists in Spring Security 7.**
The interface is now a single `authorize(Supplier<? extends Authentication>, T)`
returning `AuthorizationResult`. Removed, not deprecated. Every tutorial predating
2025 shows the old signature.

**3. Authorities now include authentication factors.**
An LDAP-authenticated principal carries `FACTOR_PASSWORD` alongside its groups.
Harmless here, but relevant if you ever allow-list broadly or assert on the full
authority set.

**4. Group names get upper-cased by default.**
`DefaultLdapAuthoritiesPopulator` turns group `maintainer` into
`ROLE_MAINTAINER`, while an OIDC `roles` claim of `maintainer` naturally
becomes `ROLE_maintainer`. Two spellings of one concept means two allow-list
entries forever. `setConvertToUpperCase(false)` normalises them now, before OIDC
arrives.

**5. Spring Boot 4 split its modules aggressively.**
`spring-boot-starter-web` is now `-webmvc`; OAuth2 starters are
`spring-boot-starter-security-oauth2-client`; `TestRestTemplate` moved to
`spring-boot-resttestclient` **and** needs `spring-boot-restclient` for
`RestTemplateBuilder`. Missing the second one fails with "Failed to deduce bean
type", which names neither module.

**6. OAuth2 starters on the classpath are inert; a populated `issuer-uri` is not.**
Both OAuth2 starters are already dependencies here and the app boots fine, because
no `spring.security.oauth2.*` property is set. Set a blank or placeholder
`issuer-uri` and startup fails — Spring eagerly fetches
`<issuer>/.well-known/openid-configuration` to build the
`ClientRegistrationRepository` and `JwtDecoder`. This is why phase 4's config will
live in `application-oidc.yml` behind a profile rather than in `application.yml`.
`OidcDeepDiveApplicationTests` pins this behaviour.

## Tests

```
AppAuthorizationManagerTest    7   the allow-list, no HTTP, no directory
IssueControllerAuthTest        5   status-code matrix, web slice, injected identities
LdapBasicAuthIntegrationTest   7   real HTTP, real LDAP bind, real group search
OidcDeepDiveApplicationTests   1   boots with OAuth2 starters present but unconfigured
```

The split is deliberate: the slice test proves the *rules*, the integration test
proves the *wiring*. Gotcha #1 above passed the slice test and failed in reality.
