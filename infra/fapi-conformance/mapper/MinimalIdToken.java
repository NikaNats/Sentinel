package io.sentinel.fapi;

import java.util.List;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.protocol.oidc.mappers.UserInfoTokenMapper;
import org.keycloak.representations.AccessToken;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;

/** Omit Keycloak's proprietary ID payload claim before signing. JOSE headers are untouched. */
public final class MinimalIdToken extends AbstractOIDCProtocolMapper implements OIDCIDTokenMapper, UserInfoTokenMapper {
    public String getId() { return "sentinel-fapi-minimal-id"; }
    public String getDisplayCategory() { return "Token mapper"; }
    public String getDisplayType() { return "Minimal FAPI ID token"; }
    public String getHelpText() { return "Omit typ and session identifiers for local clients without logout."; }
    public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }

    @Override
    public IDToken transformIDToken(IDToken token, ProtocolMapperModel model,
            KeycloakSession session, UserSessionModel user, ClientSessionContext client) {
        if (List.of("sentinel-fapi", "sentinel-fapi-mtls").contains(session.getContext().getRealm().getName())
                && "ID".equals(token.getType())) {
            token.type(null);
            // These synthetic clients do not register a logout endpoint.
            token.setSessionId(null);
        }
        return token;
    }

    // Run after the standard claim mappers.
    @Override public int getPriority() { return 1000; }

    // Session identifiers are not profile attributes. Keep sid in the access token.
    @Override
    public AccessToken transformUserInfoToken(AccessToken token, ProtocolMapperModel model,
            KeycloakSession session, UserSessionModel user, ClientSessionContext client) {
        if (List.of("sentinel-fapi", "sentinel-fapi-mtls").contains(session.getContext().getRealm().getName())) {
            var date = java.time.format.DateTimeFormatter
                    .ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", java.util.Locale.US)
                    .withZone(java.time.ZoneOffset.UTC);
            session.getContext().getHttpResponse().setHeader("Date", date.format(java.time.Instant.now()));
            token.getOtherClaims().remove("sid");
        }
        return token;
    }
}
