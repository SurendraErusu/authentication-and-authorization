#!/usr/bin/env bash
# Drives the full Authorization Code + PKCE flow from the command line, the way a
# browser would, so the redirect dance can be watched step by step.
#
# Requires the app running with the oidc profile and Keycloak up:
#   docker compose -f docker/docker-compose.yml up -d
#   ./mvnw spring-boot:run -Dspring-boot.run.profiles=oidc
#   ./scripts/browser-login.sh [username]
set -uo pipefail

APP="${APP:-http://localhost:8080}"
USER_NAME="${1:-alice}"
PASSWORD="${PASSWORD:-password}"
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT

step() { printf '\n\033[1m%s\033[0m\n' "$1"; }

step "1. Request a protected page with no session"
# Two hops: the entry point sends you to the app's own /oauth2/authorization/{id}
# endpoint, and *that* is what builds the authorization request (generating the
# PKCE verifier and stashing it in the session) before redirecting to the IdP.
ENTRY=$(curl -s -o /dev/null -c "$JAR" -b "$JAR" -w '%{redirect_url}' "$APP/ui/me")
echo "   302 -> $ENTRY"
AUTHORIZE=$(curl -s -o /dev/null -c "$JAR" -b "$JAR" -w '%{redirect_url}' "$ENTRY")
echo "   302 -> $(cut -c1-72 <<<"$AUTHORIZE")..."

step "2. Confirm PKCE is in the authorization request"
if [[ "$AUTHORIZE" == *code_challenge* ]]; then
	echo "   code_challenge_method=$(sed -n 's/.*code_challenge_method=\([^&]*\).*/\1/p' <<<"$AUTHORIZE")"
	echo "   code_challenge=$(sed -n 's/.*code_challenge=\([^&]*\).*/\1/p' <<<"$AUTHORIZE" | cut -c1-24)..."
else
	echo "   NO code_challenge — PKCE is not enabled, Keycloak will reject this"
	exit 1
fi

step "3. Fetch the Keycloak login page and extract its form action"
LOGIN_HTML=$(curl -s -c "$JAR" -b "$JAR" "$AUTHORIZE")
FORM_ACTION=$(sed -n 's/.*action="\([^"]*\)".*/\1/p' <<<"$LOGIN_HTML" | head -1 | sed 's/&amp;/\&/g')
if [[ -z "$FORM_ACTION" ]]; then echo "   could not find login form"; exit 1; fi
echo "   $(cut -c1-72 <<<"$FORM_ACTION")..."

step "4. Submit credentials to Keycloak (this is the ONLY place the password goes)"
CALLBACK=$(curl -s -o /dev/null -c "$JAR" -b "$JAR" -w '%{redirect_url}' \
	-d "username=$USER_NAME" -d "password=$PASSWORD" -d "credentialId=" "$FORM_ACTION")
if [[ "$CALLBACK" != *"code="* ]]; then
	echo "   login failed, no authorization code returned"; exit 1
fi
echo "   302 back to the app with code=$(sed -n 's/.*[?&]code=\([^&]*\).*/\1/p' <<<"$CALLBACK" | cut -c1-18)..."

step "5. App exchanges code + secret + verifier for tokens (back channel, invisible to the browser)"
AFTER=$(curl -s -o /dev/null -c "$JAR" -b "$JAR" -w '%{redirect_url}' "$CALLBACK")
echo "   302 -> $AFTER"

step "6. Load the page using only the session cookie"
curl -s -c "$JAR" -b "$JAR" "$AFTER" \
	| sed -n 's/.*<code[^>]*>\(.*\)<\/code>.*/   \1/p' | head -8

step "7. What the browser actually holds"
grep -iE 'JSESSIONID|XSRF' "$JAR" | awk '{print "   " $6 " (" $1 ")"}'
echo "   ...no tokens. They stayed on the server."
