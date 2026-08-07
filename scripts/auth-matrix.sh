#!/usr/bin/env bash
# Exercises every authentication/authorization path against a running app.
#
#   ./mvnw spring-boot:run          # in one terminal
#   ./scripts/auth-matrix.sh        # in another
#
# Phase 2 covers the Basic/LDAP column. Phase 4 adds a bearer-token column that
# is expected to produce identical results for identical identities.
set -uo pipefail

BASE="${BASE:-http://localhost:8080/api/v1}"
PASS=0
FAIL=0

check() { # description expected curl-args...
	local desc="$1" expected="$2"; shift 2
	local actual
	actual=$(curl -s -o /dev/null -w '%{http_code}' "$@")
	if [[ "$actual" == "$expected" ]]; then
		printf '  \033[32mok\033[0m   %-46s %s\n' "$desc" "$actual"
		PASS=$((PASS + 1))
	else
		printf '  \033[31mFAIL\033[0m %-46s expected %s, got %s\n' "$desc" "$expected" "$actual"
		FAIL=$((FAIL + 1))
	fi
}

write=(-X POST -H 'Content-Type: application/json' -d '{"title":"scripted-issue"}')

echo
echo "Reads are public"
check "anonymous GET /issues" 200 "$BASE/issues"

echo
echo "Authentication failures -> 401 (we do not know who you are)"
check "anonymous POST /issues"            401 "${write[@]}" "$BASE/issues"
check "alice with wrong password"           401 -u alice:WRONG "${write[@]}" "$BASE/issues"
check "user that does not exist"            401 -u nosuch:password "${write[@]}" "$BASE/issues"

echo
echo "Authorization failure -> 403 (we know you, the answer is no)"
check "bob, valid creds, no group"          403 -u bob:password "${write[@]}" "$BASE/issues"

echo
echo "Allowed"
check "alice, member of maintainer"      201 -u alice:password "${write[@]}" "$BASE/issues"
check "triage-bot, allow-listed by name"   201 -u triage-bot:password "${write[@]}" "$BASE/issues"

echo
echo "Identity as the server sees it"
for u in alice bob triage-bot; do
	printf '  %-12s ' "$u"
	curl -s -u "$u:password" "$BASE/whoami"
	echo
done

echo
echo "  $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
