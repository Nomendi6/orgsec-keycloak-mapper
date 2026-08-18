# OrgSec Keycloak Mapper

Keycloak OIDC protocol mapper that calls the OrgSec Person API and adds the
resulting person and organization-membership data to the `orgsec` token claim.

Auth option B (RATIFIED-B): `client_credentials` + Keycloak file vault +
operator full-cluster secret cutover.

## Compatibility

- Java 17 bytecode
- Compiled against Keycloak 26.4.5
- Provider packaging/discovery (`kc.sh build` and startup) smoke-tested on
  Keycloak 26.4.5 and 26.6.3
- Claim `version` `1.0` consumed by OrgSec 1.1 `JwtClaimsParser`

The packaging smoke does not replace a real token-generation E2E on a generated
application (`P0-E2E`).

The provider uses only Keycloak-provided Jackson and JBoss Logging libraries.
HTTP calls use the Java 17 HTTP client.

## Build and local installation

```bash
mvn -B -ntp clean verify
mvn -B -ntp clean install
```

Coordinate: `com.nomendi6.orgsec:orgsec-keycloak-mapper:1.0.0`

Copy `target/orgsec-keycloak-mapper-1.0.0.jar` into Keycloak's
`/opt/keycloak/providers` directory and run `kc.sh build` before startup.

## Mapper configuration

| Key | Meaning |
| --- | --- |
| `api.url` | Person API base URL ending before the Keycloak user ID |
| `api.auth.type` | `oauth-client-credentials` (RATIFIED-B), or legacy `bearer` / `api-key` / `basic` |
| `api.auth.token` | Legacy static credential; forbidden when auth type is oauth |
| `api.auth.token-url` | Token endpoint for oauth (no query or fragment) |
| `api.auth.client-id` | Callback confidential client |
| `api.auth.client-secret-vault` | Must be `${vault.KEY}`; a bare alias is rejected |
| `api.auth.scope` | At most one scope |
| `api.timeout` | 1–5 seconds; default `5` |
| `claim.name` | Top-level claim; default `orgsec`. Nested names and `sub`/`aud`/`azp`/`iss`/`exp`/`iat`/`jti` are rejected |
| `include.memberships` | Default `true` |
| `person.required` | Default `false`. If `true`, missing Person is HTTP 400 `orgsec_access_denied` |
| `qualification.profile` | If `true`, requires `person.required=true`, memberships on, and `claim.name=orgsec` |

`validateConfig` is the Admin hook. Realm import and inline mappers skip it, so
`setClaim` repeats the same scan.

HTTP Person URLs are allowed only for `localhost`, `127.0.0.1`, `::1`, `app`
and `keycloak`. Elsewhere use HTTPS.

## Fail-closed token errors (oauth path)

| Class | HTTP | `error` |
| --- | --- | --- |
| `ORGSEC_DENIED` | 400 | `orgsec_access_denied` |
| `ORGSEC_UNAVAILABLE` | 503 | `orgsec_temporarily_unavailable` |
| `ORGSEC_FAILURE` | 500 | `orgsec_server_error` |

Diagnostic IDs stay in the Keycloak log, not in the public body.
`authorization_code` 503 has no `Retry-After`. Refresh and direct grant send
`Retry-After: 5`.

Legacy `bearer` / `api-key` / `basic` still skip claims on Person miss so old
realms keep working. Do not put a raw secret in `api.auth.token` on the oauth
path.

## Claim wire

The producer emits `version=1.0` and a **local** `pathId` (`ow`, not
`|root|ow|`). A well-formed legacy full path from Person API is normalized to
its last segment. Memberships and role IDs are sorted. Null optional fields are
omitted. Overflow is rejected; nothing is truncated.

Identity: `relatedUserId` and `relatedUserLogin` must match the Keycloak user
(trim). Mismatch is `ORGSEC_DENIED`.

## Vault file names

Default file vault resolver `REALM_UNDERSCORE_KEY`: every `_` in the realm name
and in `KEY` is doubled; realm and key are joined by one `_`. Example: realm
`jhipster` and `${vault.ORGSEC_CC_SECRET}` →
`<vault-dir>/jhipster_ORGSEC__CC__SECRET`.

## Contracts

Hashed files in `contracts/` (see `SHA256SUMS`):

- `person-api-v1.schema.json`
- `person-api-error-v1.schema.json`
- `person-api-security-v1.contract.json`
- `oauth-client-credentials-v1.contract.json`
- `oauth-error-contract-v1.schema.json`
- `mapper-input-contract-v1.json`
- `orgsec-claim-v1.schema.json`
- `fixtures/canonical-output.json`

## Maven Central release

Manual Central Portal profile. See [RELEASING.md](RELEASING.md) and
[CHANGELOG.md](CHANGELOG.md). Publishing is not automatic. `central.skipPublishing`
defaults to `true`.

## License

Apache License 2.0. See [LICENSE](LICENSE).
