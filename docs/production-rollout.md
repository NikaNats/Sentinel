# Distributed security rollout

## Before enabling the production Helm profile

* Provision the configured runtime Secret (default `sentinel-runtime-secrets`). Add `redis-password` with at least 32 random characters from A-Z, a-z, 0-9, underscore and hyphen. Add `dpop-private-key.der` containing a single PKCS#8 RSA private key of at least 2048 bits. Restrict Secret and volume access to the intended workloads.
* Keep the same proof key across pods for a given OAuth client. Restart pods to reload it. Coordinate replacement with expiration or revocation of tokens bound to the old key. A rolling update across different keys can break refresh.
* Provision the TLS certificate and matching PEM key. Check a fresh TLS connection after rotation. Use /health/live for process checks and /health/ready for Redis write access and certificate validity when the reloader is enabled.
* Render the chart using release name `sentinel` or override the three Redis endpoints to match the generated service. Verify network policies, independent node placement, storage class and backup recovery in staging. The bundled Redis requires a separately secured network transport. Authentication alone leaves traffic unencrypted.
* Migrating an existing StatefulSet from emptyDir to PVCs requires a planned replacement. Pause writes, back up and restore security state, verify primary and replica contents and quorum, then switch clients. Keep the old cluster isolated until rollback is ruled out. Never roll back to stale replay or revocation data.
* Run `docker run --rm --network none -i redis:7.4-alpine sh -s < tests/scripts/redis-ha-smoke.sh` from Bash. This checks promotion after confirmed replication. Asynchronous replication can still lose recent writes. Repeat through the deployed application before release.

## Transaction boundaries

For PostgreSQL apply `PostgresIdempotentOperation.Schema` in an application migration. Call `ExecuteAsync` with a fresh DbContext, an authenticated operation lease and the business write on that context. Return replayable bytes from the callback. Map a null result to HTTP 409. Set retention and access controls for stored responses. Use a transactional outbox for external effects. The HTTP filter alone cannot commit application data.

Redis SSF retries require the identical signed SET within the acceptance window. Retry HTTP 503 after the indicated delay. Each event must be idempotent because a crash after a side effect and before checkpointing can repeat that event. Keep each handler under the 60-second lease. Stores implementing only IJtiReplayCache retain single-attempt semantics.
