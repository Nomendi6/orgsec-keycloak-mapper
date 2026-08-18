package com.nomendi6.orgsec.keycloak;

import com.nomendi6.orgsec.keycloak.dto.PersonDTO;
import org.jboss.logging.Logger;
import org.keycloak.OAuth2Constants;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperContainerModel;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.ProtocolMapperConfigException;
import org.keycloak.vault.VaultStringSecret;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Keycloak protocol mapper that adds OrgSec Person claims to JWT tokens.
 *
 * This mapper:
 * 1. Gets the user ID from the session
 * 2. Calls the application API to fetch Person data
 * 3. Builds OrgSec claims and adds them to the token
 */
public class OrgSecProtocolMapper extends AbstractOIDCProtocolMapper
        implements OIDCAccessTokenMapper, OIDCIDTokenMapper {

    private static final Logger log = Logger.getLogger(OrgSecProtocolMapper.class);

    public static final String PROVIDER_ID = "orgsec-person-mapper";
    private static final String DISPLAY_TYPE = "OrgSec Person Mapper";
    private static final String DISPLAY_CATEGORY = "Token mapper";
    private static final String HELP_TEXT = "Adds OrgSec Person data to token claims";

    // Config property names
    public static final String CONFIG_API_URL = "api.url";
    public static final String CONFIG_AUTH_TYPE = "api.auth.type";
    public static final String CONFIG_AUTH_TOKEN = "api.auth.token";
    public static final String CONFIG_TOKEN_URL = "api.auth.token-url";
    public static final String CONFIG_CLIENT_ID = "api.auth.client-id";
    public static final String CONFIG_CLIENT_SECRET_VAULT = "api.auth.client-secret-vault";
    public static final String CONFIG_AUTH_SCOPE = "api.auth.scope";
    public static final String CONFIG_TIMEOUT = "api.timeout";
    public static final String CONFIG_CLAIM_NAME = "claim.name";
    public static final String CONFIG_INCLUDE_MEMBERSHIPS = "include.memberships";
    public static final String CONFIG_PERSON_REQUIRED = "person.required";
    public static final String CONFIG_QUALIFICATION_PROFILE = "qualification.profile";
    public static final String AUTH_OAUTH_CLIENT_CREDENTIALS = "oauth-client-credentials";

    private static final List<ProviderConfigProperty> configProperties = new ArrayList<>();

    static {
        // API URL
        ProviderConfigProperty apiUrl = new ProviderConfigProperty();
        apiUrl.setName(CONFIG_API_URL);
        apiUrl.setLabel("API URL");
        apiUrl.setHelpText("URL of the Person API endpoint (e.g., http://app:8080/api/orgsec/person/by-user)");
        apiUrl.setType(ProviderConfigProperty.STRING_TYPE);
        configProperties.add(apiUrl);

        // Auth type
        ProviderConfigProperty authType = new ProviderConfigProperty();
        authType.setName(CONFIG_AUTH_TYPE);
        authType.setLabel("Auth Type");
        authType.setHelpText("Authentication type: oauth-client-credentials, bearer, api-key, or basic");
        authType.setType(ProviderConfigProperty.LIST_TYPE);
        authType.setOptions(List.of(AUTH_OAUTH_CLIENT_CREDENTIALS, "bearer", "api-key", "basic"));
        authType.setDefaultValue("bearer");
        configProperties.add(authType);

        // Auth token
        ProviderConfigProperty authToken = new ProviderConfigProperty();
        authToken.setName(CONFIG_AUTH_TOKEN);
        authToken.setLabel("Auth Token");
        authToken.setHelpText("Authentication token/credentials");
        authToken.setType(ProviderConfigProperty.STRING_TYPE);
        authToken.setSecret(true);
        configProperties.add(authToken);

        ProviderConfigProperty tokenUrl = new ProviderConfigProperty();
        tokenUrl.setName(CONFIG_TOKEN_URL);
        tokenUrl.setLabel("Token URL");
        tokenUrl.setHelpText("Token endpoint for oauth-client-credentials (no query or fragment)");
        tokenUrl.setType(ProviderConfigProperty.STRING_TYPE);
        configProperties.add(tokenUrl);

        ProviderConfigProperty clientId = new ProviderConfigProperty();
        clientId.setName(CONFIG_CLIENT_ID);
        clientId.setLabel("Callback client ID");
        clientId.setHelpText("Confidential callback client used for client_credentials");
        clientId.setType(ProviderConfigProperty.STRING_TYPE);
        configProperties.add(clientId);

        ProviderConfigProperty vault = new ProviderConfigProperty();
        vault.setName(CONFIG_CLIENT_SECRET_VAULT);
        vault.setLabel("Callback client secret vault");
        vault.setHelpText("Must be ${vault.KEY}; a bare alias is rejected");
        vault.setType(ProviderConfigProperty.STRING_TYPE);
        vault.setSecret(true);
        configProperties.add(vault);

        ProviderConfigProperty scope = new ProviderConfigProperty();
        scope.setName(CONFIG_AUTH_SCOPE);
        scope.setLabel("Callback token scope");
        scope.setHelpText("At most one scope; leave empty for the realm default");
        scope.setType(ProviderConfigProperty.STRING_TYPE);
        configProperties.add(scope);

        // Timeout
        ProviderConfigProperty timeout = new ProviderConfigProperty();
        timeout.setName(CONFIG_TIMEOUT);
        timeout.setLabel("Timeout (seconds)");
        timeout.setHelpText("API request timeout in seconds");
        timeout.setType(ProviderConfigProperty.STRING_TYPE);
        timeout.setDefaultValue("5");
        configProperties.add(timeout);

        // Claim name
        ProviderConfigProperty claimName = new ProviderConfigProperty();
        claimName.setName(CONFIG_CLAIM_NAME);
        claimName.setLabel("Claim Name");
        claimName.setHelpText("Name of the root claim (default: orgsec)");
        claimName.setType(ProviderConfigProperty.STRING_TYPE);
        claimName.setDefaultValue("orgsec");
        configProperties.add(claimName);

        // Include memberships
        ProviderConfigProperty includeMemberships = new ProviderConfigProperty();
        includeMemberships.setName(CONFIG_INCLUDE_MEMBERSHIPS);
        includeMemberships.setLabel("Include Memberships");
        includeMemberships.setHelpText("Include organization memberships in claims");
        includeMemberships.setType(ProviderConfigProperty.BOOLEAN_TYPE);
        includeMemberships.setDefaultValue("true");
        configProperties.add(includeMemberships);

        ProviderConfigProperty personRequired = new ProviderConfigProperty();
        personRequired.setName(CONFIG_PERSON_REQUIRED);
        personRequired.setLabel("Person required");
        personRequired.setHelpText("If true, missing Person (404 PERSON_NOT_FOUND) denies the token. Default false until seed users are provisioned.");
        personRequired.setType(ProviderConfigProperty.BOOLEAN_TYPE);
        personRequired.setDefaultValue("false");
        configProperties.add(personRequired);

        ProviderConfigProperty qualification = new ProviderConfigProperty();
        qualification.setName(CONFIG_QUALIFICATION_PROFILE);
        qualification.setLabel("Qualification profile");
        qualification.setHelpText("If true, person.required and include.memberships must be true and claim.name must be orgsec.");
        qualification.setType(ProviderConfigProperty.BOOLEAN_TYPE);
        qualification.setDefaultValue("false");
        configProperties.add(qualification);

        // Standard OIDC mapper options
        OIDCAttributeMapperHelper.addIncludeInTokensConfig(configProperties, OrgSecProtocolMapper.class);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return DISPLAY_TYPE;
    }

    @Override
    public String getDisplayCategory() {
        return DISPLAY_CATEGORY;
    }

    @Override
    public String getHelpText() {
        return HELP_TEXT;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return configProperties;
    }

    @Override
    public void validateConfig(
            KeycloakSession session,
            RealmModel realm,
            ProtocolMapperContainerModel client,
            ProtocolMapperModel mapperModel
    ) throws ProtocolMapperConfigException {
        try {
            OrgSecMapperConfig.parse(
                    mapperModel == null ? null : mapperModel.getConfig(),
                    OrgSecMapperConfig.Mode.ADMIN
            );
        } catch (AuthConfigException ex) {
            throw new ProtocolMapperConfigException(ex.getMessage());
        }
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel,
                            UserSessionModel userSession, KeycloakSession keycloakSession,
                            ClientSessionContext clientSessionCtx) {

        String userId = userSession.getUser().getId();
        String username = userSession.getUser().getUsername();
        log.debugf("Setting OrgSec claims for user: %s", userId);
        Map<String, String> config = mappingModel.getConfig();
        boolean oauth = isOauthClientCredentials(config.get(CONFIG_AUTH_TYPE));
        String grantType = resolveGrantType(clientSessionCtx);

        try {
            OrgSecMapperConfig parsed = OrgSecMapperConfig.parse(
                    config,
                    oauth ? OrgSecMapperConfig.Mode.RUNTIME_OAUTH : OrgSecMapperConfig.Mode.RUNTIME_LEGACY
            );
            rejectCallbackRecursion(parsed, clientSessionCtx);

            PersonDTO person;
            if (parsed.oauth()) {
                person = fetchPersonWithClientCredentials(
                        config, keycloakSession, userId, parsed.timeoutSeconds(), grantType);
            } else {
                person = new PersonApiClient(
                        parsed.apiUrl(),
                        parsed.authType(),
                        config.get(CONFIG_AUTH_TOKEN),
                        parsed.timeoutSeconds()
                ).fetchPerson(userId);
            }

            if (person == null) {
                if (parsed.oauth() && parsed.personRequired()) {
                    throw failClosed(OrgSecDiagnostic.PERSON_REQUIRED, grantType, userId);
                }
                log.warnf("Person not found for userId: %s, skipping claims", userId);
                return;
            }

            if (parsed.oauth()) {
                requirePersonVersion(person);
            }

            OrgSecClaimValidator.requireBound(person, userId, username, parsed.includeMemberships());
            Map<String, Object> claims = new ClaimsBuilder().buildClaims(person, parsed.includeMemberships());
            OrgSecClaimValidator.requireSerializedSize(claims);
            token.getOtherClaims().put(parsed.claimName(), claims);
            log.infof("OrgSec claims added to token for user: %s", userId);

        } catch (OrgSecFailClosedException e) {
            throw e;
        } catch (ClaimValidationException e) {
            throw failClosed(e.diagnostic(), grantType, userId, e);
        } catch (AuthConfigException e) {
            throw failClosed(e.diagnostic(), grantType, userId, e);
        } catch (TokenAcquireException e) {
            throw failClosed(e.diagnostic(), grantType, userId, e);
        } catch (Exception e) {
            if (oauth) {
                throw failClosed(OrgSecDiagnostic.MAPPER_INTERNAL_ERROR, grantType, userId, e);
            }
            log.errorf(e, "Failed to set OrgSec claims for user: %s", userId);
        }
    }

    private PersonDTO fetchPersonWithClientCredentials(
            Map<String, String> config,
            KeycloakSession session,
            String userId,
            int timeoutSeconds,
            String grantType
    ) {
        String tokenUrl = config.get(CONFIG_TOKEN_URL);
        String clientId = config.get(CONFIG_CLIENT_ID);
        String vaultExpression = config.get(CONFIG_CLIENT_SECRET_VAULT);
        String scope = config.get(CONFIG_AUTH_SCOPE);
        VaultExpressions.requireValid(vaultExpression);
        String secret = resolveVaultSecret(session, vaultExpression);
        Duration timeout = Duration.ofSeconds(timeoutSeconds);
        ClientCredentialsTokenSource tokens = ClientCredentialsTokenSource.shared();
        String accessToken = tokens.getAccessToken(tokenUrl, clientId, secret, scope, timeout);
        PersonFetchOutcome outcome = new PersonApiClient(
                config.get(CONFIG_API_URL),
                "bearer",
                accessToken,
                timeoutSeconds
        ).fetchPersonOutcome(userId);
        if (outcome.kind() == PersonFetchOutcome.Kind.UNAUTHENTICATED) {
            tokens.invalidate(tokenUrl, clientId, scope);
            String renewed = tokens.getAccessToken(tokenUrl, clientId, secret, scope, timeout);
            outcome = new PersonApiClient(
                    config.get(CONFIG_API_URL),
                    "bearer",
                    renewed,
                    timeoutSeconds
            ).fetchPersonOutcome(userId);
        }
        return personOrFail(outcome, grantType, userId);
    }

    private static PersonDTO personOrFail(PersonFetchOutcome outcome, String grantType, String userId) {
        if (outcome.kind() == PersonFetchOutcome.Kind.SUCCESS) {
            return outcome.person();
        }
        if (outcome.kind() == PersonFetchOutcome.Kind.PERSON_NOT_FOUND) {
            return null;
        }
        OrgSecDiagnostic diagnostic = PersonApiClient.diagnosticFor(outcome)
                .orElse(OrgSecDiagnostic.PERSON_RESPONSE_INVALID);
        throw failClosed(diagnostic, grantType, userId);
    }

    private static PersonDTO requirePersonVersion(PersonDTO person) {
        if (person.getVersion() == null || !"1.0".equals(person.getVersion())) {
            throw new AuthConfigException(
                    "Person API response missing version 1.0",
                    OrgSecDiagnostic.PERSON_RESPONSE_INVALID
            );
        }
        return person;
    }

    private static String resolveGrantType(ClientSessionContext clientSessionCtx) {
        if (clientSessionCtx == null) {
            return OAuth2Constants.AUTHORIZATION_CODE;
        }
        String grantType = clientSessionCtx.getAttribute(OAuth2Constants.GRANT_TYPE, String.class);
        return grantType == null || grantType.isBlank() ? OAuth2Constants.AUTHORIZATION_CODE : grantType;
    }

    private static OrgSecFailClosedException failClosed(
            OrgSecDiagnostic diagnostic,
            String grantType,
            String userId
    ) {
        return failClosed(diagnostic, grantType, userId, null);
    }

    private static OrgSecFailClosedException failClosed(
            OrgSecDiagnostic diagnostic,
            String grantType,
            String userId,
            Throwable cause
    ) {
        OrgSecFailClosedException failure = OrgSecFailClosedException.of(diagnostic, grantType);
        if (cause == null) {
            log.errorf("OrgSec fail-closed class=%s diagnostic=%s user=%s",
                    failure.errorClass().name(), diagnostic.name(), userId);
        } else {
            log.errorf(cause, "OrgSec fail-closed class=%s diagnostic=%s user=%s",
                    failure.errorClass().name(), diagnostic.name(), userId);
        }
        return failure;
    }

    private static void rejectCallbackRecursion(OrgSecMapperConfig parsed, ClientSessionContext clientSessionCtx) {
        if (!parsed.oauth() || clientSessionCtx == null) {
            return;
        }
        AuthenticatedClientSessionModel clientSession = clientSessionCtx.getClientSession();
        if (clientSession == null || clientSession.getClient() == null) {
            return;
        }
        String currentClientId = clientSession.getClient().getClientId();
        String callbackClientId = parsed.callbackClientId();
        if (currentClientId != null && currentClientId.equals(callbackClientId)) {
            throw new AuthConfigException("callback client must not carry the OrgSec mapper");
        }
    }

    private static boolean isOauthClientCredentials(String authType) {
        return authType != null && AUTH_OAUTH_CLIENT_CREDENTIALS.equals(authType.toLowerCase(Locale.ROOT));
    }

    private static String resolveVaultSecret(KeycloakSession session, String vaultExpression) {
        if (session == null) {
            throw new AuthConfigException("Keycloak session is required to resolve a vault secret");
        }
        try (VaultStringSecret secret = session.vault().getStringSecret(vaultExpression)) {
            String value = secret.get().orElse(null);
            if (value == null || value.isBlank()) {
                throw new AuthConfigException("Vault secret is empty", OrgSecDiagnostic.VAULT_SECRET_UNAVAILABLE);
            }
            return value;
        }
    }

}
