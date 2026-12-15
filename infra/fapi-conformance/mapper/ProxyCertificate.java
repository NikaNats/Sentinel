package io.sentinel.fapi;

import java.io.ByteArrayInputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.x509.DefaultClientCertificateLookup;
import org.keycloak.services.x509.DefaultClientCertificateLookupFactory;

/** Only the pinned, mutually authenticated local nginx can attest a client leaf. */
public final class ProxyCertificate extends DefaultClientCertificateLookupFactory {
    private final X509Certificate proxy;

    public ProxyCertificate() {
        try (var input = Files.newInputStream(Path.of("/tls/proxy.crt"))) {
            proxy = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        } catch (Exception e) {
            throw new IllegalStateException("Missing local proxy identity", e);
        }
    }

    @Override public int order() { return 200; }

    @Override public DefaultClientCertificateLookup create(KeycloakSession session) {
        return new DefaultClientCertificateLookup() {
            @Override public X509Certificate[] getCertificateChain(HttpRequest request) {
                var chain = super.getCertificateChain(request);
                if (chain == null || chain.length == 0 || !proxy.equals(chain[0])) return chain;
                var values = request.getHttpHeaders().getRequestHeader("X-Forwarded-Client-Cert");
                if (values == null || values.size() != 1 || !session.getContext().getUri()
                        .getRequestUri().getPath().matches("/realms/sentinel-fapi(-mtls)?/protocol/openid-connect/token")) {
                    return null;
                }
                try {
                    var pem = URLDecoder.decode(values.get(0), StandardCharsets.UTF_8);
                    var input = new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII));
                    var leaf = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
                    leaf.checkValidity();
                    return new X509Certificate[]{leaf};
                } catch (java.security.cert.CertificateException | IllegalArgumentException invalid) {
                    return null;
                }
            }
        };
    }
}
