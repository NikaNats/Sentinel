package io.sentinel.fapi;

import jakarta.ws.rs.core.Response;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.protocol.oidc.ext.OIDCExtProvider;
import org.keycloak.protocol.oidc.par.endpoints.ParEndpoint;
import org.keycloak.protocol.oidc.par.endpoints.ParRootEndpoint;

/** Disposable Keycloak 26.6.4 PAR policy for the local code-only realm. */
public final class CodeOnlyPar extends ParRootEndpoint {
    private final KeycloakSession session;
    private EventBuilder event;

    public CodeOnlyPar() { this(null); }

    private CodeOnlyPar(KeycloakSession session) {
        super(session);
        this.session = session;
    }

    @Override public int order() { return 10; }

    @Override
    public OIDCExtProvider create(KeycloakSession session) {
        return new CodeOnlyPar(session);
    }

    @Override
    public void setEvent(EventBuilder event) {
        super.setEvent(event);
        this.event = event;
    }

    @Override
    public ParEndpoint request() {
        if (!"sentinel-fapi".equals(session.getContext().getRealm().getName())) {
            return super.request();
        }
        return new ParEndpoint(session, event) {
            @Override
            protected void authorizeClient() {
                super.authorizeClient();
                // Reject unsupported form grants before Keycloak maps disabled
                // implicit flow to 401. Native request object validation still runs.
                var types = session.getContext().getHttpRequest()
                        .getDecodedFormParameters().get("response_type");
                if (types != null && (types.size() != 1 || !"code".equals(types.get(0)))) {
                    throw throwErrorResponseException("unsupported_response_type",
                            "Only the authorization code response type is supported",
                            Response.Status.BAD_REQUEST);
                }
            }
        };
    }
}
