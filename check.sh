#!/usr/bin/env bash
# Permission checks for the demo-a-reader policy.
# Needs a fresh `vault server -dev` (demo-a and demo-b must not exist yet).
#
#   export VAULT_ADDR=http://127.0.0.1:8200
#   ./check.sh 2>&1 | tee check-output.txt
#
# Root is only used for setup. Every check runs with the restricted token.
# No token is ever printed.

set -u
[ -n "${VAULT_ADDR:-}" ] || { echo "VAULT_ADDR is not set"; exit 1; }
cd "$(dirname "$0")" || exit 1

read -rsp "root token: " ROOT_TOKEN
echo
APP_TOKEN=""
pass=0
fail=0

ok()  { echo "  ok    $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1"; fail=$((fail + 1)); }

# vault CLI command with the app token -> must fail with 403 permission denied
deny() {
  desc=$1; shift
  out=$(VAULT_TOKEN=$APP_TOKEN vault "$@" 2>&1)
  if [ $? -eq 0 ]; then
    bad "$desc -> it worked, should have been denied"
  elif echo "$out" | grep -q "Code: 403" && echo "$out" | grep -q "permission denied"; then
    ok "$desc -> 403 permission denied"
  else
    bad "$desc -> failed, but not with 403:"
    echo "$out" | head -3
  fi
}

# raw HTTP request with the app token -> compare the status code
http() {
  want=$1; desc=$2; method=$3; path=$4; body=${5:-}
  if [ -n "$body" ]; then
    code=$(curl -s -o /dev/null -w '%{http_code}' -X "$method" -H "X-Vault-Token: $APP_TOKEN" -d "$body" "$VAULT_ADDR/v1/$path")
  else
    code=$(curl -s -o /dev/null -w '%{http_code}' -X "$method" -H "X-Vault-Token: $APP_TOKEN" "$VAULT_ADDR/v1/$path")
  fi
  if [ "$code" = "$want" ]; then ok "$desc -> $code"; else bad "$desc -> $code (expected $want)"; fi
}

# status code of a GET done as root (only used to double-check state)
root_code() {
  curl -s -o /dev/null -w '%{http_code}' -H "X-Vault-Token: $ROOT_TOKEN" "$VAULT_ADDR/v1/$1"
}

echo "== setup (root)"
vault version

row=$(VAULT_TOKEN=$ROOT_TOKEN vault secrets list -detailed | grep '^secret/')
if echo "$row" | grep -q ' kv ' && echo "$row" | grep -q 'map\[version:2\]'; then
  echo "secret/ is a kv v2 mount"
else
  echo "secret/ is not kv v2, stopping"; exit 1
fi

for s in demo-a demo-b; do
  if [ "$(root_code "secret/data/$s")" != 404 ]; then
    echo "secret/$s already exists - restart the dev server first"; exit 1
  fi
done
echo "demo-a and demo-b don't exist yet"

VAULT_TOKEN=$ROOT_TOKEN vault policy write demo-a-reader demo-a-reader.hcl

created=$(VAULT_TOKEN=$ROOT_TOKEN vault token create -policy=demo-a-reader -no-default-policy -format=json) || exit 1
APP_TOKEN=$(echo "$created" | python3 -c 'import sys,json; print(json.load(sys.stdin)["auth"]["client_token"])')
trap 'VAULT_TOKEN=$ROOT_TOKEN vault token revoke "$APP_TOKEN" >/dev/null 2>&1' EXIT

pols=$(echo "$created" | python3 -c 'import sys,json; a=json.load(sys.stdin)["auth"]; print(a["policies"], a["token_policies"], a.get("identity_policies"))')
echo "app token created (not shown). policies / token_policies / identity_policies: $pols"
if [ "$pols" = "['demo-a-reader'] ['demo-a-reader'] None" ]; then
  ok "app token has only demo-a-reader"
else
  bad "app token has other policies"
fi

echo
echo "== 1. secrets don't exist yet (app token)"
for s in demo-a demo-b; do
  deny "create $s (cli)" kv put -mount=secret "$s" value=dummy
  http 403 "create $s (api POST)" POST "secret/data/$s" '{"data":{"value":"dummy"}}'
  if [ "$(root_code "secret/data/$s")" = 404 ]; then ok "root: $s still doesn't exist"; else bad "root: $s was created"; fi
done

echo
echo "== 2. root creates both secrets with dummy values"
VAULT_TOKEN=$ROOT_TOKEN vault kv put -mount=secret demo-a value=dummy-a >/dev/null
VAULT_TOKEN=$ROOT_TOKEN vault kv put -mount=secret demo-b value=dummy-b >/dev/null
echo "demo-a=dummy-a, demo-b=dummy-b"

echo
echo "== 3. secrets exist (app token)"
if val=$(VAULT_TOKEN=$APP_TOKEN vault kv get -mount=secret -field=value demo-a 2>&1); then
  ok "read demo-a (cli) -> $val"
else
  bad "read demo-a (cli) -> $val"
fi
http 200 "read demo-a (api GET)" GET secret/data/demo-a

deny "read demo-b (cli)" kv get -mount=secret demo-b
http 403 "read demo-b (api GET)" GET secret/data/demo-b

for s in demo-a demo-b; do
  deny "update $s (cli)" kv put -mount=secret "$s" value=changed
  http 403 "update $s (api POST)" POST "secret/data/$s" '{"data":{"value":"changed"}}'
  val=$(VAULT_TOKEN=$ROOT_TOKEN vault kv get -mount=secret -field=value "$s")
  if [ "$val" = "dummy-${s#demo-}" ]; then ok "root: $s unchanged ($val)"; else bad "root: $s was changed to $val"; fi
done

echo
echo "== 4. policy administration (app token)"
test_hcl='path "secret/data/assessment" { capabilities = ["read"] }'
test_body='{"policy": "path \"secret/data/assessment\" { capabilities = [\"read\"] }"}'
echo "$test_hcl" | VAULT_TOKEN=$ROOT_TOKEN vault policy write assessment-existing - >/dev/null
if [ "$(root_code sys/policies/acl/assessment-new)" != 404 ]; then
  echo "assessment-new already exists - restart the dev server first"; exit 1
fi
echo "root created assessment-existing, assessment-new doesn't exist"

deny "list policies (cli)" policy list
http 403 "list policies (api LIST)" LIST sys/policies/acl

deny "read assessment-existing (cli)" policy read assessment-existing
http 403 "read assessment-existing (api GET)" GET sys/policies/acl/assessment-existing

deny "create assessment-new (cli)" policy write assessment-new - <<<"$test_hcl"
http 403 "create assessment-new (api POST)" POST sys/policies/acl/assessment-new "$test_body"

deny "update assessment-existing (cli)" policy write assessment-existing - <<<"$test_hcl"
http 403 "update assessment-existing (api POST)" POST sys/policies/acl/assessment-existing "$test_body"

deny "delete assessment-existing (cli)" policy delete assessment-existing
http 403 "delete assessment-existing (api DELETE)" DELETE sys/policies/acl/assessment-existing

if [ "$(root_code sys/policies/acl/assessment-new)" = 404 ]; then ok "root: assessment-new still doesn't exist"; else bad "root: assessment-new was created"; fi
if [ "$(root_code sys/policies/acl/assessment-existing)" = 200 ]; then ok "root: assessment-existing still there"; else bad "root: assessment-existing is gone"; fi

echo
echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]