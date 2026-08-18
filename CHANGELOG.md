# Changelog

## 1.0.0 — 2026-08-18

First release of `com.nomendi6.orgsec:orgsec-keycloak-mapper`.

- OAuth callback auth: `client_credentials` + `client_secret_basic` + `${vault.KEY}`
- Fail-closed token errors: `ORGSEC_DENIED` / `ORGSEC_UNAVAILABLE` / `ORGSEC_FAILURE`
- Admin `validateConfig` plus the same scan in `setClaim`
- Canonical `orgsec` claim `version=1.0` with local `pathId`
- Person API contracts shared with OrgSec 1.1 and 2.x (`version` `1.0`)
- Compiled for Keycloak 26.4.5; provider smoke on 26.4.5 and 26.6.3

`person.required` defaults to `false`. Maven Central publication is manual.
