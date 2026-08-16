ARG KEYCLOAK_VERSION=26.4.5

FROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION} AS builder

ARG MAPPER_VERSION=1.0.0

# Copy the mapper JAR to providers directory
COPY target/orgsec-keycloak-mapper-${MAPPER_VERSION}.jar /opt/keycloak/providers/

# Build optimized Keycloak
RUN /opt/keycloak/bin/kc.sh build

FROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}

COPY --from=builder /opt/keycloak/ /opt/keycloak/

ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
