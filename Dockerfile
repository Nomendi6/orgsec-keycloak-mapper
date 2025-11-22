FROM quay.io/keycloak/keycloak:26.2.3 as builder

# Copy the mapper JAR to providers directory
COPY target/orgsec-keycloak-mapper-1.0.0-SNAPSHOT.jar /opt/keycloak/providers/

# Build optimized Keycloak
RUN /opt/keycloak/bin/kc.sh build

FROM quay.io/keycloak/keycloak:26.2.3

COPY --from=builder /opt/keycloak/ /opt/keycloak/

ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
