# OrgSec Keycloak Mapper

Keycloak OIDC protocol mapper that calls the OrgSec Person API and adds the
resulting person and organization-membership data to the `orgsec` token claim.

## Compatibility

- Java 17 bytecode
- Compiled against Keycloak 26.4.5
- Provider packaging/discovery (`kc.sh build` and startup) smoke-tested on
  Keycloak 26.4.5 and 26.6.3

The packaging smoke does not replace a real token-generation and authenticated
Person API callback E2E test.

The provider uses only Keycloak-provided Jackson and JBoss Logging libraries.
HTTP calls use the Java 17 HTTP client, so the provider JAR does not bundle a
second HTTP or JSON stack into Keycloak.

## Build and local installation

```bash
mvn -B -ntp clean verify
mvn -B -ntp clean install
```

The local Maven coordinate is:

```text
com.nomendi6.orgsec:orgsec-keycloak-mapper:1.0.0
```

Copy `target/orgsec-keycloak-mapper-1.0.0.jar` into Keycloak's
`/opt/keycloak/providers` directory and run `kc.sh build` before startup.

## Mapper configuration

| Key | Meaning |
| --- | --- |
| `api.url` | Person API base URL ending before the Keycloak user ID |
| `api.auth.type` | `bearer`, `api-key`, or `basic` |
| `api.auth.token` | Bearer token, API key, or raw `username:password` for Basic auth |
| `api.timeout` | Connect/request timeout in seconds; default `5` |
| `claim.name` | Root claim name; default `orgsec` |
| `include.memberships` | Include the memberships array; default `true` |

Bearer authentication currently accepts a pre-issued token. Version 1.0.0
does not acquire or refresh a client-credentials token; deployments must inject
a valid short-lived token or provide an external refresh procedure.

## Maven Central release

The project contains a manual-validation Central Portal profile. See
[RELEASING.md](RELEASING.md). Publishing is intentionally not automatic.

## License

Apache License 2.0. See [LICENSE](LICENSE).
