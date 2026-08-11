# OIDC deep dive — Basic/LDAP and OIDC on one authorization rule

Companion project for a Medium series on OAuth 2.0, OIDC and JWT. Java 25 ·
Spring Boot 4.1 · Spring Security 7.1 · Keycloak 26.4.

The premise is the one engineers actually face — **you already have a working
service behind HTTP Basic, and you need to add OIDC without breaking it** — not a
greenfield "hello OIDC" demo. The domain is a throwaway issue tracker; the security
wiring is the subject.

## The claim

> Authentication (who are you) and authorization (what may you do) are separate
> concerns. Get the separation right and one service can support LDAP passwords,
> bearer tokens and browser SSO **simultaneously**, with one authorization rule
> that never learns which is which.

Think of a building: the guard checks your ID, a separate list on the wall says who
may enter the server room, and the guard does not care *how* you proved who you are.
Most systems tangle the two, so swapping badges for fingerprints means rebuilding
the permission list — which is where holes get introduced.

The evidence is not an argument, it is a diff:

```console
$ git diff <phase-2-commit> HEAD -- src/main/java/com/surendra/oidc/security/AppAuthorizationManager.java
$                                     # no output
```

That file was written when the only way in was an LDAP password. Two more
authentication mechanisms were added on top of it without one character changing.

| Phase | | Phase | |
|---|---|---|---|
| 0–1 | Toolchain, domain, REST API | 5 | Browser login, Auth Code + PKCE, BFF |
| 2 | HTTP Basic vs embedded LDAP, 401/403 | 6 | `WWW-Authenticate` negotiation |
| 3 | Keycloak realm from committed JSON | 7 | RP-initiated logout |
| 4 | Bearer JWT, `roles` claim → authorities | 8 | Test console at `/console` |

Everything is hand-written — no shared auth starter, no autoconfiguration hiding the
filter chain. Nothing is hosted; every URL here is a local process.

---

# Setup

**Needs:** Java 25 · Docker (for the OIDC half only) · a real browser.
Maven is committed as `./mvnw`. Ports **8080** app · **8081** Keycloak · **8389** LDAP.

```bash
# A · Basic/LDAP only — no Docker. LDAP is embedded and in-memory.
./mvnw spring-boot:run

# B · the full thing
docker compose -f docker/docker-compose.yml up -d
curl -sf localhost:8081/realms/oidc-demo/.well-known/openid-configuration | head -c 60   # wait for 200
./mvnw spring-boot:run -Dspring-boot.run.profiles=oidc

./mvnw test                        # 36 tests, no Docker required
docker compose -f docker/docker-compose.yml down -v
```

Keycloak needs ~15s to import the realm. Admin console <http://localhost:8081>
(`admin`/`admin`); it is rebuilt from [`realm-export.json`](docker/keycloak/realm-export.json)
on every boot, so the IdP is reproducible rather than clicked together.

**Enabling OIDC is a config flip, not a code change.** No file in `src/main/java`
differs between A and B: activating the profile creates the
`ClientRegistrationRepository` and `JwtDecoder` beans, and *their presence* switches
the OIDC paths on.

*Port 8081 taken?* Change `KC_HTTP_PORT`, `KC_HOSTNAME` and `ports` in
[docker-compose.yml](docker/docker-compose.yml), and both `issuer-uri` values in
[application-oidc.yml](src/main/resources/application-oidc.yml).

---

# Testing

> ### ⚠️ Use a real browser — Chrome, Firefox or Safari.
> **Not** the VS Code Simple Browser or an IDE preview pane. Those do not implement
> native HTTP Basic dialogs, so a `401` renders as raw JSON and the tests below look
> like failures when the server is behaving perfectly.

## Start here: **<http://localhost:8080/console>**

One page. Pick an identity, pick how it proves itself, fire a request — every call is
real HTTP from your browser, so the status codes and headers are genuine. The result
panel shows the status, a verdict in plain English, the challenge header and the body.

| # | Set | Press | Observe | Why it matters |
|---|---|---|---|---|
| 1 | `nobody` + no credentials | `GET /issues` | **200** | The service is not simply locked. Authorization is per operation, not per app. |
| 2 | `nobody` + no credentials | `POST /issues` | **401** with **two** challenges: `Basic` *and* `Bearer` | 401 = "I don't know who you are". Two challenge lines advertise every door that exists, so clients stop guessing. In mode A only `Basic` appears — no `JwtDecoder` bean to honour the other. |
| 3 | `bob` + Basic | `POST /issues` | **403**, and **no** `WWW-Authenticate` | bob typed the right password and is still refused. **A 401 here means authentication has collapsed into authorization** — the bug this project exists to prevent. The absent header matters too: a 403 carrying one makes clients retry forever. |
| 4 | `alice` + Basic, then `alice` + Bearer | `GET /whoami` twice | see below | The payoff. |
| 5 | — | **Run the matrix** | three rows, all `match` | The whole project, one click. |
| 6 | — | Browser session panel | see below | SSO, PKCE, BFF, logout. |

### Test 4 — the payoff, side by side

| | HTTP Basic | Bearer token |
|---|---|---|
| `authenticationType` | `UsernamePasswordAuthenticationToken` | `JwtAuthenticationToken` |
| `principalType` | `LdapUserDetailsImpl` | `JwtAuthenticatedPrincipal` |
| authorities | `FACTOR_PASSWORD`, **`ROLE_maintainer`** | `FACTOR_BEARER`, **`ROLE_maintainer`** |
| `authorized` | **`true`** | **`true`** |

The mechanism changed completely; the authority string and the verdict did not —
which is what lets one allow-list serve every mechanism. That agreement on one
spelling is arranged by [`JwtClaimsConfig`](src/main/java/com/surendra/oidc/config/JwtClaimsConfig.java)
and [`LdapAuthenticationConfig`](src/main/java/com/surendra/oidc/config/LdapAuthenticationConfig.java);
disagree and the allow-list needs two entries per role forever.

### Test 5 — the matrix

```
identity      HTTP Basic   Bearer JWT
alice            201          201       match
bob              403          403       match
triage-bot       201          201       match
```

**Validate that the two columns are identical, not that the calls succeed.** A `DIFFER`
anywhere means authentication has leaked into authorization. `scripts/oidc-matrix.sh`
runs the same comparison and exits non-zero on divergence.

### Test 6 — browser SSO, five steps

1. **Sign in with Keycloak** — watch the address bar reach
   `localhost:8081/realms/…/auth?…` and read it: `code_challenge_method=S256` is
   **PKCE**, in plain sight. The login form is served by Keycloak, on another port:
   your password never reaches this app.
2. Log in as `alice` — the panel reads `OAuth2AuthenticationToken … may write`.
   Same authority, same verdict, third mechanism.
3. **Open `/ui/me`**, then `F12` → Application → Cookies: only `JSESSIONID` and
   `XSRF-TOKEN`; Local and Session Storage **empty**. The tokens stayed on the
   server — the BFF pattern. A malicious script here has nothing worth stealing.
4. **Call the API with only the session cookie** — *in a private window* — expect
   **401**: the API chain is stateless and never restores a session. Browser sessions
   log you into pages; machine clients carry tokens.
5. **Sign out** → "Signed out of both sessions", and signing in again **asks for
   the password**. SSO creates two sessions; ending only the app's leaves the IdP
   cookie alive and silently signs you back in — which looks like a dead button.

## From a terminal

```bash
./scripts/auth-matrix.sh           # Basic/LDAP status-code matrix
./scripts/oidc-matrix.sh           # the same matrix twice, diffed; exits 1 on divergence
./scripts/browser-login.sh alice   # drives the full redirect flow step by step

# 401 offers every mechanism that is live; 403 must carry no challenge at all
curl -si -X POST -H 'Content-Type: application/json' -d '{"title":"x"}' localhost:8080/api/v1/issues | grep -iE '^HTTP|^WWW-Auth'
curl -si -u bob:password -X POST -H 'Content-Type: application/json' -d '{"title":"x"}' localhost:8080/api/v1/issues | grep -iE '^HTTP|^WWW-Auth'
```

**Negative tests, more convincing than the happy path.** Stop Keycloak, restart
*without* the profile: boots fine, 401 offers `Basic` only — bearer support is bean
presence, not a flag. Restart *with* it: startup fails, because a populated
`issuer-uri` is fetched eagerly. Send `Authorization: Bearer garbage`: 401 answered
in `Bearer` with `error="invalid_token"`, never `Basic`.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Raw 401 JSON, no login popup | VS Code Simple Browser. Use a real one. |
| An anonymous test returns **200** | Your browser cached Basic credentials and re-attached them silently. The tell is `FACTOR_PASSWORD` in the body. Private window. ([#14](NOTES.md)) |
| Can't switch from alice to bob, or the session-cookie probe returns 200 | Same cause — credentials are cached until every window closes. |
| **bob returns 401 instead of 403** | A real bug, and the important one. |
| `/ui/me` shows no `ROLE_maintainer` | `oauth2Login` ignores `JwtAuthenticationConverter` ([#8](NOTES.md)). Login looks fine, every write 403s. |
| Logout appears to do nothing | Local-only logout, IdP session survived ([#12](NOTES.md)). Fixed here — if you see it, restart the app. |
| Won't start with the `oidc` profile | Keycloak unreachable; discovery is eager ([#6](NOTES.md)). |
| `invalid_token` on every bearer call | Token issuer ≠ what the app validates. Check `KC_HOSTNAME` vs `issuer-uri`. |
| Valid password → 401, nothing logged | `spring.ldap.base` unset ([#1](NOTES.md)). |

---

# How it works

The same three users exist in **both** the LDAP directory and the Keycloak realm,
with the same passwords (`password`) and the same group/role names — so any user
can enter by any door and the answer must not change.

| User | LDAP group | Keycloak role | Allow-listed by name | Write |
|---|---|---|---|---|
| `alice` | `maintainer` | `maintainer` | no | **201** — via group/role |
| `bob` | none | `reporter` | no | **403** — authenticates fine, not authorized |
| `triage-bot` | none | none | yes | **201** — service-account path |

`bob` is the important one. `triage-bot` is the other awkward case: service accounts
never fit the group model, and pretending otherwise is how they end up over-privileged.

```
                     ┌─ /ui/**, /console/**, /oauth2/** ─→ BrowserLoginSecurityConfig @Order(1)
                     │                                     session + CSRF, oauth2Login, PKCE
   request  ─────────┤                                     tokens stay server-side
                     │
                     └─ everything else ────────────────→  ApiSecurityConfig @Order(LOWEST)
                                                           stateless, no CSRF
                                                           HTTP Basic ─┐
                                                           Bearer JWT ─┤
                                                                       ↓
                                                       AppAuthorizationManager
                                                       (name + authorities, nothing else)
```

CSRF is **on** in one chain and **off** in the other, deliberately: the browser chain
is cookie-authenticated so a cross-site request could ride on it; the API chain makes
every request carry its own credentials, so there is nothing to ride.

| File | Why it exists |
|---|---|
| [`AppAuthorizationManager`](src/main/java/com/surendra/oidc/security/AppAuthorizationManager.java) | The allow-list. The only authorization logic the app owns. Unchanged since phase 2. |
| [`ApiSecurityConfig`](src/main/java/com/surendra/oidc/config/ApiSecurityConfig.java) | Stateless chain: Basic always, Bearer when a `JwtDecoder` exists. |
| [`BrowserLoginSecurityConfig`](src/main/java/com/surendra/oidc/config/BrowserLoginSecurityConfig.java) | Auth Code + PKCE, session-based, CSRF on, RP-initiated logout. |
| [`JwtClaimsConfig`](src/main/java/com/surendra/oidc/config/JwtClaimsConfig.java) | The entire OIDC→authorities adapter. Two beans: bearer and browser login need separate ones. |
| [`LdapAuthenticationConfig`](src/main/java/com/surendra/oidc/config/LdapAuthenticationConfig.java) | Binds Basic credentials against the directory; maps groups to authorities. |
| [`ApiAuthenticationEntryPoint`](src/main/java/com/surendra/oidc/security/ApiAuthenticationEntryPoint.java) · [`ApiAccessDeniedHandler`](src/main/java/com/surendra/oidc/security/ApiAccessDeniedHandler.java) | 401 in the dialect the caller opened with; 403 with no challenge, so clients stop retrying. |
| [`ConsoleController`](src/main/java/com/surendra/oidc/web/ConsoleController.java) | The `/console` page. The best teaching tool here. |

## [→ Things that cost real time](NOTES.md)

Fourteen field notes, each hit while building. The ones that cost the most:

- **`spring.ldap.embedded.base-dn` does not set `spring.ldap.base`** — every bind
  fails, and *nothing is logged at default level*.
- **`oauth2Login` ignores your `JwtAuthenticationConverter`** — login succeeds, the
  user is named correctly, and every write 403s.
- **PKCE is off by default for confidential clients** while the realm requires it,
  and the resulting IdP error never mentions PKCE.
- **The CSRF cookie value is not the CSRF token value** — Spring XOR-masks it, and
  a rejected token surfaces as a bare 401.
- **Browsers silently re-attach cached Basic credentials**, so a session-only test
  passes when it should fail.

## Tests

```
AppAuthorizationManagerTest    7   the allow-list, no HTTP, no directory
JwtClaimsConfigTest            5   claims → authorities, asserted equal to the LDAP strings
IssueControllerAuthTest        5   status-code matrix, Basic
BearerTokenAuthTest            6   the same matrix, Bearer, plus challenge negotiation
BrowserLogoutTest              2   logout reaches the IdP end_session_endpoint
ConsoleControllerTest          3   the console is public, and degrades without OIDC
LdapBasicAuthIntegrationTest   7   real HTTP, real LDAP bind, real group search
OidcDeepDiveApplicationTests   1   boots with OAuth2 starters present but unconfigured
                              36
```

Slice tests prove the *rules*, integration tests prove the *wiring* — gotcha #1 passed every slice test and failed in reality.
