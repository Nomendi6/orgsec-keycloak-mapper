package com.nomendi6.orgsec.keycloak;

import com.nomendi6.orgsec.keycloak.dto.PersonDTO;
import org.jboss.logging.Logger;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;

import java.util.ArrayList;
import java.util.List;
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
    public static final String CONFIG_TIMEOUT = "api.timeout";
    public static final String CONFIG_CLAIM_NAME = "claim.name";
    public static final String CONFIG_INCLUDE_MEMBERSHIPS = "include.memberships";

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
        authType.setHelpText("Authentication type: bearer, api-key, or basic");
        authType.setType(ProviderConfigProperty.LIST_TYPE);
        authType.setOptions(List.of("bearer", "api-key", "basic"));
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
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel,
                            UserSessionModel userSession, KeycloakSession keycloakSession,
                            ClientSessionContext clientSessionCtx) {

        String userId = userSession.getUser().getId();
        log.debugf("Setting OrgSec claims for user: %s", userId);

        try {
            // Get config values
            String apiUrl = mappingModel.getConfig().get(CONFIG_API_URL);
            String authType = mappingModel.getConfig().get(CONFIG_AUTH_TYPE);
            String authToken = mappingModel.getConfig().get(CONFIG_AUTH_TOKEN);
            int timeout = parseTimeout(mappingModel.getConfig().get(CONFIG_TIMEOUT));
            String claimName = getClaimName(mappingModel);
            boolean includeMemberships = getIncludeMemberships(mappingModel);

            // Fetch person from API
            PersonApiClient apiClient = new PersonApiClient(apiUrl, authType, authToken, timeout);
            PersonDTO person = apiClient.fetchPerson(userId);

            if (person == null) {
                log.warnf("Person not found for userId: %s, skipping claims", userId);
                return;
            }

            // Build claims
            ClaimsBuilder claimsBuilder = new ClaimsBuilder();
            Map<String, Object> claims = claimsBuilder.buildClaims(person, includeMemberships);

            // Set claim on token
            token.getOtherClaims().put(claimName, claims);

            log.infof("OrgSec claims added to token for user: %s", userId);

        } catch (Exception e) {
            log.errorf(e, "Failed to set OrgSec claims for user: %s", userId);
            // Don't throw - let token generation continue without OrgSec claims
        }
    }

    private int parseTimeout(String timeoutStr) {
        try {
            return timeoutStr != null ? Integer.parseInt(timeoutStr) : 5;
        } catch (NumberFormatException e) {
            return 5;
        }
    }

    private String getClaimName(ProtocolMapperModel mappingModel) {
        String claimName = mappingModel.getConfig().get(CONFIG_CLAIM_NAME);
        return claimName != null && !claimName.isEmpty() ? claimName : "orgsec";
    }

    private boolean getIncludeMemberships(ProtocolMapperModel mappingModel) {
        String configured = mappingModel.getConfig().get(CONFIG_INCLUDE_MEMBERSHIPS);
        return configured == null || Boolean.parseBoolean(configured);
    }
}
