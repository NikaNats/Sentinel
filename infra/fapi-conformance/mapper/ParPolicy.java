package io.sentinel.fapi;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.context.PreAuthorizationRequestContext;
import org.keycloak.services.clientpolicy.executor.SecureParContentsExecutor;
import org.keycloak.services.clientpolicy.executor.SecureParContentsExecutorFactory;

public final class ParPolicy extends SecureParContentsExecutorFactory {
    @Override public int order() { return 200; }

    @Override public SecureParContentsExecutor create(KeycloakSession session) {
        return new SecureParContentsExecutor(session) {
            @Override public void executeOnEvent(ClientPolicyContext context) throws ClientPolicyException {
                try {
                    super.executeOnEvent(context);
                } catch (ClientPolicyException error) {
                    if (context instanceof PreAuthorizationRequestContext pre
                            && "sentinel-fapi".equals(session.getContext().getRealm().getName())
                            && pre.getRequestParameters().containsKey("state")
                            && "PAR request did not include necessary parameters".equals(error.getErrorDetail())) {
                        throw new ClientPolicyException("invalid_request", "Include state in the pushed authorization request");
                    }
                    throw error;
                }
            }
        };
    }
}
