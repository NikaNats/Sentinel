"""Render ephemeral KinD deployments without changing production manifests."""
import sys
from pathlib import Path

import yaml

name = sys.argv[1]
documents = list(yaml.safe_load_all(Path(f"infra/k8s/{name}-deployment.yaml").read_text()))
deployment, = (doc for doc in documents if doc and doc["kind"] == "Deployment")
pod = deployment["spec"]["template"]["spec"]
container, = pod["containers"]
env = container.setdefault("env", [])
if name == "redis":
    # The disposable cluster has no replication between Redis pods.
    deployment["spec"]["replicas"] = 1
elif name == "postgres":
    # Alpine postgres must own its data directory inside the emptyDir.
    pod["securityContext"].update(runAsUser=70, runAsGroup=70, fsGroup=70)
    env.append(dict(name="PGDATA", value="/var/lib/postgresql/data/pgdata"))
elif name == "keycloak":
    # start-dev performs Quarkus augmentation in the ephemeral container.
    container["securityContext"]["readOnlyRootFilesystem"] = False
    pod["securityContext"]["runAsUser"] = 1000
    # Keep issuer stable when minting via the loopback port forward.
    env.extend([
        dict(name="KC_HTTP_MANAGEMENT_HEALTH_ENABLED", value="false"),
        dict(name="KC_HOSTNAME", value="https://keycloak.keycloak.svc.cluster.local:8443"),
    ])
elif name == "sentinel-api":
    # EF ran on the runner. Use the local image already loaded into KinD.
    del pod["initContainers"]
    # One target handles the full arrival rate. Leave CPU for k6 and KinD.
    container["resources"]["limits"]["cpu"] = "1500m"
    quota, = (doc for doc in documents if doc and doc["kind"] == "ResourceQuota")
    quota["spec"]["hard"]["limits.cpu"] = "4500m"
    # Keep outage evidence in the bounded log tail under high request rates.
    for category in ("Default", "Microsoft.AspNetCore", "Microsoft.AspNetCore.Hosting",
                     "Microsoft.AspNetCore.Routing"):
        env.append(dict(name="Logging__LogLevel__" + category, value="Warning"))
    # Sample traces on the shared runner. Metrics and security logs stay unsampled.
    env.append(dict(name="OTEL_TRACES_SAMPLER", value="parentbased_traceidratio"))
    env.append(dict(name="OTEL_TRACES_SAMPLER_ARG", value="0.01"))
    env.append(dict(name="Sentinel__DiscoveryTimeout", value="00:00:00.750"))
    env.append(dict(name="Sentinel__SessionDatabaseReadTimeout", value="00:00:00.750"))
    env.append(dict(name="Sentinel__UseHybridSessionBlacklist", value="true"))
    container.update(image=sys.argv[2], imagePullPolicy="Never",
                     envFrom=[{"secretRef": {"name": "chaos-keys"}}])
    # Isolate dependency failure from the sample host's per-subject demo quotas.
    for limit in ("PrimaryPermitLimit", "FloorPermitLimit"):
        env.append(dict(name="Sentinel__RateLimiting__" + limit, value="100000"))
    env.append(dict(name="Sentinel__Redis__EndPoint", value="redis:6379"))
else:
    raise ValueError(name)
yaml.safe_dump_all(documents, sys.stdout)
