# Run from the repository root after generating infra/certs and building the sample image.
# Use only Docker Desktop. Never deploy to the user's current/default context implicitly.
param([string]$Tag = 'verify')
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($PSVersionTable.PSVersion -lt [version]'7.4') { throw 'Use PowerShell 7.4 or newer.' }
if ($Tag -notmatch '^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$') { throw 'Invalid image tag.' }
$namespace = 'sentinel-verify-' + [guid]::NewGuid().ToString('N').Substring(0,12)
function Invoke-LocalCluster {
    kubectl --context docker-desktop --namespace $namespace @args
}
function Get-RuntimeSecrets {
    $data = Invoke-LocalCluster get secret sentinel-runtime-secrets -o 'jsonpath={.data}'
    if (-not $data) { throw 'Missing runtime secrets.' }
    return $data
}
docker image inspect "sentinel-local:$Tag" --format '{{.Id}}'
$chart = 'infra/helm/sentinel'
helm lint $chart -f "$chart/values.prod.yaml"
Invoke-LocalCluster create namespace $namespace
try {
    foreach ($name in 'sentinel-keycloak-tls','sentinel-api-tls') {
        Invoke-LocalCluster create secret tls $name --cert=infra/certs/keycloak.crt --key=infra/certs/keycloak.key
    }
    Invoke-LocalCluster create secret generic sentinel-ca-bundle --from-file=infra/certs/ca.crt
    $options = @('sample', $chart, '--kube-context', 'docker-desktop', '--namespace', $namespace,
        '-f', "$chart/values.dev.yaml", '--wait', '--timeout', '6m', '--set-string',
        "api.image.repository=sentinel-local,api.image.tag=$Tag,api.image.pullPolicy=Never")
    helm install @options
    $before = Get-RuntimeSecrets
    helm upgrade @options
    if ($before -cne (Get-RuntimeSecrets)) { throw 'Runtime secrets changed during upgrade.' }
    foreach ($deployment in 'redis','postgres','keycloak','api') {
        $name = if ($deployment -eq 'api') { 'sample-sentinel' } else { "sample-sentinel-$deployment" }
        Invoke-LocalCluster rollout status "deployment/$name" --timeout=360s
    }
    Invoke-LocalCluster get pods
} catch {
    Invoke-LocalCluster get pods
    Invoke-LocalCluster get events --field-selector type=Warning
    throw
} finally {
    Invoke-LocalCluster delete namespace $namespace --wait=false
}
