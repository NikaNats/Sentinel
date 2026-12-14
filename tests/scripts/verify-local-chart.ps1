# Run from the repository root after generating infra/certs and building the sample image.
# Use only Docker Desktop. Never deploy to the user's current/default context implicitly.
param([string]$Tag = 'verify', [switch]$RenderOnly, [switch]$RedisHA)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($PSVersionTable.PSVersion -lt [version]'7.4') { throw 'Use PowerShell 7.4 or newer.' }
if ($Tag -notmatch '^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$') { throw 'Invalid image tag.' }
$namespace = 'sentinel-verify-' + [guid]::NewGuid().ToString('N').Substring(0,12)
function Invoke-LocalCluster {
    kubectl --context docker-desktop --namespace $namespace @args
}
function Invoke-ChartRedis([int]$Ordinal, [int]$Port, [string[]]$Command) {
    Invoke-LocalCluster exec "sample-sentinel-redis-ha-$Ordinal" -c redis '--' redis-cli --raw -p $Port @Command
}
function Get-RuntimeSecrets {
    $data = Invoke-LocalCluster get secret sentinel-runtime-secrets -o 'jsonpath={.data}'
    if (-not $data) { throw 'Missing runtime secrets.' }
    return $data
}
$chart = 'infra/helm/sentinel'
helm lint $chart -f "$chart/values.prod.yaml"
$prod = helm template sample $chart --namespace $namespace -f "$chart/values.prod.yaml"
$endpoints = (0..2 | ForEach-Object { "sample-sentinel-redis-ha-$_.sample-sentinel-redis-ha:26379" }) -join ','
if (($prod -join "`n") -notmatch ('Sentinel__Redis__EndPoint\s+value: "' + [regex]::Escape($endpoints) + '"')) {
    throw 'Production API does not target the three Redis Sentinel pods in this release.'
}
if ($prod -notcontains "  namespace: $namespace" -or
    ($prod -match '^  namespace:' -ne "  namespace: $namespace") -or
    $prod -notcontains ('    primary="$service-0.$service.' + $namespace + '.svc.cluster.local"')) {
    throw 'Redis HA resources and peer DNS must use the release namespace.'
}
if ($RenderOnly) { return }

$image = "sentinel-local:$Tag"
docker image inspect $image --format '{{.Id}}'
# Docker Desktop's kind provisioner keeps images in a separate containerd store.
$nodes = kubectl --context docker-desktop get nodes -o json | ConvertFrom-Json
foreach ($node in $nodes.items) {
    $name = $node.metadata.name
    if ($name -match '^desktop-(control-plane|worker)\d*$' -and
        (docker inspect --type container $name --format '{{.Config.Image}}') -match '(^|/)kindest/node:') {
        docker image save $image | docker exec -i $name ctr -n k8s.io images import -
    }
}
Invoke-LocalCluster create namespace $namespace
try {
    $prod | kubectl --context docker-desktop --namespace $namespace apply --dry-run=server -f - -o name
    foreach ($name in 'sentinel-keycloak-tls','sentinel-api-tls') {
        Invoke-LocalCluster create secret tls $name --cert=infra/certs/keycloak.crt --key=infra/certs/keycloak.key
    }
    Invoke-LocalCluster create secret generic sentinel-ca-bundle --from-file=infra/certs/ca.crt
    $options = @('sample', $chart, '--kube-context', 'docker-desktop', '--namespace', $namespace,
        '-f', "$chart/values.dev.yaml", '--wait', '--timeout', '6m', '--set-string',
        "api.image.repository=sentinel-local,api.image.tag=$Tag,api.image.pullPolicy=Never")
    $deployments = @('postgres','keycloak','api')
    if ($RedisHA) {
        $options += @('--set', 'bundledServices.redis.enabled=false,bundledServices.redisHA.enabled=true,bundledServices.redisHA.storage=1Gi')
    } else {
        $deployments += 'redis'
    }
    helm install @options
    $before = Get-RuntimeSecrets
    helm upgrade @options --set api.replicaCount=2
    if ($before -cne (Get-RuntimeSecrets)) { throw 'Runtime secrets changed during upgrade.' }
    foreach ($deployment in $deployments) {
        $name = if ($deployment -eq 'api') { 'sample-sentinel' } else { "sample-sentinel-$deployment" }
        Invoke-LocalCluster rollout status "deployment/$name" --timeout=360s
    }
    if ($RedisHA) {
        Invoke-LocalCluster rollout status statefulset/sample-sentinel-redis-ha --timeout=240s
        $deadline = [DateTime]::UtcNow.AddMinutes(2)
        do {
            $quorum = Invoke-ChartRedis 0 26379 @('sentinel','ckquorum','mymaster')
            $replication = Invoke-ChartRedis 0 6379 @('info','replication')
            if ($quorum -match '^OK' -and $replication -match '^connected_slaves:2$') { break }
            if ([DateTime]::UtcNow -ge $deadline) { throw 'Redis Sentinel quorum or replication unavailable.' }
            Start-Sleep -Seconds 3
        } while ($true)
        if ((Invoke-ChartRedis 0 26379 @('sentinel','failover','mymaster')) -ne 'OK') {
            throw 'Local Sentinel did not accept the planned failover.'
        }
        $deadline = [DateTime]::UtcNow.AddMinutes(3)
        do {
            Start-Sleep -Seconds 3
            if ([DateTime]::UtcNow -ge $deadline) { throw 'Redis failed to promote and synchronize a replica.' }
            $primary = @(Invoke-ChartRedis 0 26379 @('sentinel','get-master-addr-by-name','mymaster'))[0]
            if ($primary -notmatch '^sample-sentinel-redis-ha-([12])\.') { continue }
            $ordinal = [int]$Matches[1]
            $state = Invoke-ChartRedis $ordinal 6379 @('info','replication')
            if ($state -match '^role:master$' -and $state -match '^connected_slaves:2$') { break }
        } while ($true)
        # Wait out the old readiness key's 15s TTL and two failed probe intervals.
        Start-Sleep -Seconds 20
        if ((Invoke-ChartRedis $ordinal 6379 @('get','sentinel_dev:probe:ready')) -ne '1') {
            throw 'API readiness writes did not reach the promoted primary.'
        }
        Write-Output "Verified readiness writes after promotion of $primary"
    }
    $ready = Invoke-LocalCluster get deployment sample-sentinel -o 'jsonpath={.status.readyReplicas}'
    if ($ready -ne '2') { throw "Expected two ready API replicas after upgrade, got $ready." }
    Invoke-LocalCluster get pods
} catch {
    Invoke-LocalCluster get pods
    Invoke-LocalCluster get events --field-selector type=Warning
    throw
} finally {
    Invoke-LocalCluster delete namespace $namespace --wait=false
}
