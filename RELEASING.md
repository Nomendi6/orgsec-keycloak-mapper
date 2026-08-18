# Releasing to Maven Central

Maven Central releases are immutable. Complete every preflight below before
uploading `com.nomendi6.orgsec:orgsec-keycloak-mapper:1.0.0`.

Source baseline for this first release: commit `82ec3b6ef1e0a3010ac9a635afd7c0405c310f63`
plus any follow-up that only prepares packaging (changelog, POM metadata,
reproducible `outputTimestamp`). Do not change runtime code after the tag.

## External prerequisites

The repository intentionally contains no credentials and automation does not
perform GitHub operations.

1. Create/push the source repository yourself. The POM currently declares
   `https://github.com/Nomendi6/orgsec-keycloak-mapper`. That URL was a 404 at
   prep time; Central validation expects a reachable project URL. Create the
   public repo or change the POM/`scm` before upload.
2. Ensure the `com.nomendi6.orgsec` namespace is available to the Central Portal
   account (same namespace as OrgSec 1.1.0).
3. Store the Central user token under server id `central` in the user's
   `~/.m2/settings.xml`, never in this repository.
4. Signing key in use: `E5926FBE12A9839F` (`Nomendi 6 d.o.o.`), expires
   2027-05-13. Publish the public key on a keyserver if it is not already
   there. Do not keep `gpg.passphrase` in `settings.xml`; use `gpg-agent` or
   `MAVEN_GPG_PASSPHRASE`. If a passphrase was previously stored there, remove
   it before invoking the release profile and rotate it if it may have appeared
   in build diagnostics.
5. Work from a clean, reviewed commit. Create and push the declared `v1.0.0`
   tag yourself only after the source and release coordinates are final.
   `1.0.0` cannot be reused after a successful publication.

Minimal private settings shape:

```xml
<settings>
  <servers>
    <server>
      <id>central</id>
      <username>${env.CENTRAL_TOKEN_USERNAME}</username>
      <password>${env.CENTRAL_TOKEN_PASSWORD}</password>
    </server>
  </servers>
</settings>
```

## Local preflight

```bash
mvn -B -ntp clean verify
mvn -B -ntp clean install
```

Verify that the local repository contains the POM, main JAR, source JAR and
Javadoc JAR, and that the provider entry is present:

```bash
mapper_dir="$HOME/.m2/repository/com/nomendi6/orgsec/orgsec-keycloak-mapper/1.0.0"
test -s "$mapper_dir/orgsec-keycloak-mapper-1.0.0.pom"
test -s "$mapper_dir/orgsec-keycloak-mapper-1.0.0.jar"
test -s "$mapper_dir/orgsec-keycloak-mapper-1.0.0-sources.jar"
test -s "$mapper_dir/orgsec-keycloak-mapper-1.0.0-javadoc.jar"
unzip -p "$mapper_dir/orgsec-keycloak-mapper-1.0.0.jar" \
  META-INF/services/org.keycloak.protocol.ProtocolMapper
```

The release profile rejects SNAPSHOT project/dependency coordinates. The
release lifecycle can be exercised without upload and without signatures as a
wiring smoke; this deliberately does not create a valid Central bundle:

```bash
mvn -B -ntp -Prelease \
  -Dgpg.skip=true \
  -Dcentral.skipPublishing=true \
  clean deploy
```

Before the real upload, run the Keycloak provider build smoke against both
supported Applipress images and inspect all produced artifacts and signatures.

## Upload and manual publication

Publishing is opt-in: `central.skipPublishing` defaults to `true`. The following
command explicitly signs and uploads the bundle but leaves publication for
manual validation in the Central Portal because `central.autoPublish=false`:

```bash
mvn -B -ntp -Prelease -Dcentral.skipPublishing=false clean deploy
```

After Portal validation, compare the published POM/JAR hashes with the local
release receipt before manually publishing. Never reuse `1.0.0` after a
successful publication; fixes require a new version.
