package io.sentinel.fapi;

import org.keycloak.models.KeycloakSession;
import org.keycloak.protocol.oidc.OIDCWellKnownProviderFactory;
import org.keycloak.protocol.oidc.representations.OIDCConfigurationRepresentation;
import org.keycloak.wellknown.WellKnownProvider;

/** Advertise the separate certificate-gated listener only in the disposable realm. */
public final class MtlsDiscovery extends OIDCWellKnownProviderFactory {
    @Override public int order() { return 10; }

    @Override
    public WellKnownProvider create(KeycloakSession session) {
        var delegate = super.create(session);
        String realm = session.getContext().getRealm().getName();
        if (!"sentinel-fapi".equals(realm) && !"sentinel-fapi-mtls".equals(realm)) {
            return delegate;
        }
        return new WellKnownProvider() {
            @Override public Object getConfig() {
                var config = (OIDCConfigurationRepresentation) delegate.getConfig();
                config.getMtlsEndpointAliases().setTokenEndpoint(
                        "https://mtls-token:8446/realms/" + realm + "/protocol/openid-connect/token");
                return config;
            }
            @Override public void close() { delegate.close(); }
        };
    }
}
