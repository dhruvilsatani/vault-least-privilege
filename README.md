# Least-privilege Vault policy for demo-a

The demo-a deployment job only needs to read one secret, `secret/demo-a`. This repo replaces its broad policy with `demo-a-reader` and checks the result with real requests.

- `demo-a-reader.hcl` – the new policy
- `check.sh` – permission checks
- `check-output.txt` – output of a full run (no tokens)

## Setup

Vault v2.2.2, dev mode.

```bash
vault server -dev
export VAULT_ADDR=http://127.0.0.1:8200
```

`vault secrets list -detailed` shows `secret/` as `kv` with `map[version:2]` (KV v2).

## Policy decision

Old policy:

```hcl
path "secret/data/*" {
    capabilities = ["read", "update"]
}
```

The `*` covers every secret in the mount. For existing secrets the job can read all of them and overwrite any of them. For secrets that don't exist yet a write counts as `create`, which this policy doesn't have, so it can't create new ones. The job only needs to read demo-a, so this is far more than it needs.

New policy:

```hcl
path "secret/data/demo-a" {
  capabilities = ["read"]
}
```

One exact path, only `read`.

The path includes `data/` because with KV v2 the CLI and API paths differ: `vault kv get -mount=secret demo-a` sends `GET /v1/secret/data/demo-a`, and policies are checked against that API path. A rule on `secret/demo-a` would match nothing.

## Verification

Run against a fresh dev server (demo-a and demo-b must not exist yet):

```bash
./check.sh 2>&1 | tee check-output.txt
```

The script asks for the root token (hidden). Root is only used for setup: checking the mount, installing the policies, creating the token, seeding dummy secrets, and confirming afterwards that nothing changed. All checks use the restricted token:

```bash
vault token create -policy=demo-a-reader -no-default-policy
```

Its policies are checked to be only `demo-a-reader`. The token is never printed and is revoked at the end. Every command sets `VAULT_TOKEN` explicitly. Each check runs through the CLI and as a raw HTTP request, and a denial only counts if Vault returns 403 / permission denied.

| Check (restricted token) | Result |
|---|---|
| create demo-a / demo-b before they exist | 403 |
| read demo-a | 200 |
| read demo-b | 403 |
| update demo-a / demo-b | 403 |
| list ACL policies | 403 |
| read `assessment-existing` | 403 |
| create `assessment-new` | 403 |
| update / delete `assessment-existing` | 403 |

Result: 29 passed, 0 failed.

## Limitations

- Dev mode: in-memory storage, no TLS, auto-unsealed, root token. Data is lost when the server stops.
- Rerunning needs a fresh server, because the first checks require the secrets to be absent.
- Without the `default` policy the token can't look itself up. I didn't widen the policy for that.
- Dummy values only.
