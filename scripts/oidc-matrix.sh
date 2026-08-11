#!/usr/bin/env bash
# Runs the SAME authorization matrix twice — once with HTTP Basic against LDAP,
# once with a real bearer token from Keycloak — and diffs the two columns.
#
# The point is not that the requests succeed. It is that the two columns are
# identical, produced by one AuthorizationManager that cannot tell them apart.
#
#   docker compose -f docker/docker-compose.yml up -d
#   ./mvnw spring-boot:run -Dspring-boot.run.profiles=oidc
#   ./scripts/oidc-matrix.sh
set -uo pipefail

APP="${APP:-http://localhost:8080}"
ISSUER="${ISSUER:-http://localhost:8081/realms/oidc-demo}"
CLIENT_ID="${CLIENT_ID:-issue-service}"
CLIENT_SECRET="${CLIENT_SECRET:-dev-only-secret-not-for-production}"
MISMATCH=0

if ! curl -sf "$ISSUER/.well-known/openid-configuration" >/dev/null; then
	echo "Keycloak is not reachable at $ISSUER"
	echo "  start it with: docker compose -f docker/docker-compose.yml up -d"
	exit 1
fi

token() {
	curl -s -X POST "$ISSUER/protocol/openid-connect/token" \
		-d grant_type=password -d client_id="$CLIENT_ID" -d client_secret="$CLIENT_SECRET" \
		-d username="$1" -d password=password -d scope=openid \
		| python3 -c 'import json,sys; print(json.load(sys.stdin).get("access_token",""))'
}

status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

write=(-X POST -H 'Content-Type: application/json' -d '{"title":"matrix-issue"}')

row() { # username description
	local user="$1" desc="$2" basic bearer tok mark
	basic=$(status -u "$user:password" "${write[@]}" "$APP/api/v1/issues")
	tok=$(token "$user")
	if [[ -z "$tok" ]]; then bearer="no-token"; else
		bearer=$(status -H "Authorization: Bearer $tok" "${write[@]}" "$APP/api/v1/issues")
	fi
	if [[ "$basic" == "$bearer" ]]; then mark=$'\033[32mmatch\033[0m'; else mark=$'\033[31mDIFFER\033[0m'; MISMATCH=1; fi
	printf '  %-42s %-8s %-8s %s\n' "$desc" "$basic" "$bearer" "$mark"
}

printf '\n  %-42s %-8s %-8s %s\n' "IDENTITY" "BASIC" "BEARER" "VERDICT"
printf '  %-42s %-8s %-8s\n' "------------------------------------------" "--------" "--------"
row alice       "alice - LDAP group / realm role"
row bob         "bob - authenticates, not allow-listed"
row triage-bot  "triage-bot - allow-listed by name"

echo
echo "  Authentication mechanism, as the server sees it:"
for u in alice bob; do
	printf '    %-8s basic  : ' "$u"; curl -s -u "$u:password" "$APP/api/v1/whoami"; echo
	printf '    %-8s bearer : ' "$u"; curl -s -H "Authorization: Bearer $(token "$u")" "$APP/api/v1/whoami"; echo
done

echo
if [[ "$MISMATCH" -eq 0 ]]; then
	echo "  Every row matches: one allow-list, two authentication mechanisms."
else
	echo "  Columns diverged — authentication has leaked into authorization."
fi
exit "$MISMATCH"
