package io.sentinel.fapi;

import jakarta.ws.rs.core.Response;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Set;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.protocol.oidc.OIDCLoginProtocolFactory;
import org.keycloak.protocol.oidc.OIDCLoginProtocolService;
import org.keycloak.protocol.oidc.endpoints.AuthorizationEndpoint;
import org.keycloak.services.managers.AuthenticationSessionManager;

/** Resume the same pending browser tab. Never reinsert a consumed PAR handle. */
public final class PendingPar extends OIDCLoginProtocolFactory {
    private static final String HANDLE = "sentinel.par.hash";
    private static final String UNTIL = "sentinel.par.until";

    @Override public int order() { return 200; }

    @Override public Object createProtocolEndpoint(KeycloakSession session, EventBuilder event) {
        if (!"sentinel-fapi".equals(session.getContext().getRealm().getName())) {
            return super.createProtocolEndpoint(session, event);
        }
        return new OIDCLoginProtocolService(session, event) {
            @Override public Object auth() {
                return new PendingEndpoint(session, event);
            }
        };
    }

    public static final class PendingEndpoint extends AuthorizationEndpoint {
        private org.keycloak.sessions.AuthenticationSessionModel pending;

        @Override protected org.keycloak.sessions.AuthenticationSessionModel createAuthenticationSession(
                org.keycloak.models.ClientModel client, String state) {
            pending = super.createAuthenticationSession(client, state);
            return pending;
        }

        public PendingEndpoint(KeycloakSession session, EventBuilder event) {
            super(session, event);
        }

        @Override public Response buildGet() {
            var context = session.getContext();
            var uri = context.getUri();
            var query = uri.getQueryParameters();
            if (!query.keySet().containsAll(Set.of("client_id", "request_uri"))
                    || query.values().stream().anyMatch(v -> v.size() != 1)
                    || !query.getFirst("request_uri").startsWith("urn:ietf:params:oauth:request_uri:")) {
                return super.buildGet();
            }
            String hash;
            try {
                hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                        .digest(uri.getRequestUri().getRawQuery().getBytes(StandardCharsets.UTF_8)));
            } catch (java.security.NoSuchAlgorithmException impossible) {
                throw new IllegalStateException(impossible);
            }
            var realm = context.getRealm();
            var root = new AuthenticationSessionManager(session).getCurrentRootAuthenticationSession(realm);
            long now = System.currentTimeMillis();
            if (root != null) {
                for (var tab : root.getAuthenticationSessions().values()) {
                    if (hash.equals(tab.getAuthNote(HANDLE)) && tab.getAuthenticatedUser() == null
                            && query.getFirst("client_id").equals(tab.getClient().getClientId())
                            && tab.getAuthNote(UNTIL) != null && now < Long.parseLong(tab.getAuthNote(UNTIL))) {
                        var target = uri.getBaseUriBuilder().path("realms/{realm}/login-actions/authenticate")
                                .queryParam("client_id", tab.getClient().getClientId())
                                .queryParam("tab_id", tab.getTabId())
                                .queryParam("client_data", AuthenticationProcessor.getClientData(session, tab))
                                .build(realm.getName());
                        return Response.seeOther(target).build();
                    }
                }
            }
            var response = super.buildGet();
            var tab = pending;
            // Keycloak may redirect to the login form before rendering it.
            if ((response.getStatus() == 200 || response.getStatus() == 302)
                    && tab != null && tab.getAuthenticatedUser() == null) {
                tab.setAuthNote(UNTIL, Long.toString(now + 30000));
                tab.setAuthNote(HANDLE, hash);
            }
            return response;
        }
    }
}
