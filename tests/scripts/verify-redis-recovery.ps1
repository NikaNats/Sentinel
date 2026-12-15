param([Parameter(Mandatory)][string]$Kubeconfig)
$ErrorActionPreference = 'Stop'
$env:KUBECONFIG = (Resolve-Path -LiteralPath $Kubeconfig).Path
if ((kubectl config current-context) -notmatch '^kind-sentinel-verify-[a-z0-9-]+$') {
    throw 'Requires a disposable kind-sentinel-verify-* cluster'
}
$ns = 'sentinel-dr-' + [guid]::NewGuid().ToString('N').Substring(0,8)
$name = 'sentinel-redis-ha'
function Invoke-Cluster {
    $out = kubectl -n $ns @args
    if ($LASTEXITCODE) { throw "kubectl $($args[0]) failed" }
    $out
}
function Invoke-Redis([int]$Pod, [int]$Port, [string[]]$Command) {
    Invoke-Cluster exec "$name-$Pod" -c redis '--' redis-cli --raw -p $Port @Command
}
function Wait-Replication {
    $deadline = [DateTime]::UtcNow.AddMinutes(3)
    do {
        Start-Sleep -Seconds 3
        $address = @(Invoke-Redis 0 26379 'sentinel','get-master-addr-by-name','mymaster')[0]
        if ($address -match "^$name-([012])\.") {
            $index = [int]$Matches[1]
            $info = Invoke-Redis $index 6379 'info','replication'
            # Connected replicas can still be receiving the initial snapshot.
            $online = @($info -match '^slave[01]:.*state=online,')
            if ($info -contains 'role:master' -and $online.Count -eq 2) {
                return $index
            }
        }
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Replication did not converge for $address"
}
function Test-Marker([string]$Value) {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $missing = @(foreach ($i in 0..2) {
            if ((Invoke-Redis $i 6379 'get','dr-marker') -cne $Value) { $i }
        })
        if (!$missing.Count) { return }
        Start-Sleep -Seconds 1
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Marker did not converge on pods $missing"
}
$chart = (Resolve-Path "$PSScriptRoot/../../infra/helm/sentinel").Path
$manifest = docker run --rm --network none --mount "type=bind,source=$chart,target=/chart,readonly" alpine/helm:3.17.3 template sentinel /chart -f /chart/values.prod.yaml --show-only templates/infrastructure/redis-ha.yaml --namespace $ns
if ($LASTEXITCODE) { throw 'Helm failed' }
Invoke-Cluster create namespace $ns
try {
    $password = [guid]::NewGuid().ToString('N')
    Invoke-Cluster create secret generic sentinel-runtime-secrets "--from-literal=redis-password=$password"
    $manifest | kubectl -n $ns apply -f -
    if ($LASTEXITCODE) { throw 'Apply failed' }
    Invoke-Cluster rollout status "statefulset/$name" --timeout=150s
    $primary = Wait-Replication
    $marker = [guid]::NewGuid().ToString('N')
    Invoke-Redis $primary 6379 'set','dr-marker',$marker
    Test-Marker $marker
    $quorum = Invoke-Redis 1 26379 'sentinel','ckquorum','mymaster'
    if ($quorum -notmatch '^OK ') { throw "Quorum failed $quorum" }
    Write-Output $quorum
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        Start-Sleep -Seconds 5
        $reply = Invoke-Redis 1 26379 'sentinel','failover','mymaster'
    } while ($reply -match 'NOGOODSLAVE' -and [DateTime]::UtcNow -lt $deadline)
    if ($reply -ne 'OK') { throw "Failover failed $reply" }
    Start-Sleep -Seconds 10
    $promoted = Wait-Replication
    if ($primary -eq $promoted) { throw 'Primary unchanged' }
    Test-Marker $marker
    Write-Output "Promoted $primary -> $promoted"
    $marker = [guid]::NewGuid().ToString('N')
    Invoke-Redis $promoted 6379 'set','dr-marker',$marker
    Test-Marker $marker
    Invoke-Cluster scale "statefulset/$name" --replicas=0
    Invoke-Cluster wait --for=delete pod --all --timeout=120s
    Invoke-Cluster scale "statefulset/$name" --replicas=3
    Invoke-Cluster rollout status "statefulset/$name" --timeout=150s
    $recovered = Wait-Replication
    Test-Marker $marker
    Write-Output "Recovered primary $recovered and both replicas from persistent volumes"

    # Synthetic data only. Hold a checked snapshot outside the cluster across volume loss.
    Invoke-Cluster exec "$name-$recovered" -c redis '--' redis-cli --rdb /data/dr.rdb
    Invoke-Cluster exec "$name-$recovered" -c redis '--' redis-check-rdb /data/dr.rdb
    $snapshot = (Invoke-Cluster exec "$name-$recovered" -c redis '--' base64 /data/dr.rdb) -join ''
    if ($snapshot -cnotmatch '^[A-Za-z0-9+/]{1,65536}={0,2}$') { throw 'Unexpected test snapshot' }
    $volumes = @(Invoke-Cluster get pvc --no-headers -o 'custom-columns=NAME:.spec.volumeName')
    if ($volumes.Count -ne 3) { throw 'Expected three PVCs' }
    Invoke-Redis $recovered 6379 'set','dr-marker','after-backup'
    Test-Marker 'after-backup'
    Invoke-Cluster scale "statefulset/$name" --replicas=0
    Invoke-Cluster wait --for=delete pod --all --timeout=120s
    Invoke-Cluster delete pvc --all --timeout=120s
    foreach ($volume in $volumes) {
        Invoke-Cluster wait --for=delete "pv/$volume" --timeout=120s
    }

    # Redis 7 migrates a single-file AOF with an RDB preamble on first startup.
    $seed = 'if [ ! -d /data/appendonlydir ]; then echo ' + $snapshot + ' | base64 -d > /data/appendonly.aof; fi'
    $manifest -replace 'umask 077', "umask 077`n    $seed" | kubectl -n $ns apply -f -
    if ($LASTEXITCODE) { throw 'Restore manifest failed' }
    Invoke-Cluster scale "statefulset/$name" --replicas=3
    Invoke-Cluster rollout status "statefulset/$name" --timeout=150s
    $restored = Wait-Replication
    Test-Marker $marker
    Write-Output "Restored snapshot to fresh volumes on primary $restored and both replicas"
} finally {
    Invoke-Cluster get pods
    kubectl delete namespace $ns --wait=false
}
