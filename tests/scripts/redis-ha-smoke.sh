#!/bin/sh
# Run in an isolated, disposable redis:7.4-alpine container without networking.
set -eu
export REDISCLI_AUTH="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d '[:space:]')"
root="$(mktemp -d)"
for port in 6379 6380 6381; do
    mkdir "$root/$port"
    (
        cd "$root/$port"
        cat >redis.conf <<EOF
bind 127.0.0.1
port $port
daemonize yes
logfile redis.log
appendonly yes
appendfsync always
requirepass $REDISCLI_AUTH
masterauth $REDISCLI_AUTH
EOF
        if [ "$port" != 6379 ]; then echo 'replicaof 127.0.0.1 6379' >>redis.conf; fi
        redis-server redis.conf
    )
done
for port in 26379 26380 26381; do
    mkdir "$root/$port"
    (
        cd "$root/$port"
        cat >sentinel.conf <<EOF
bind 127.0.0.1
port $port
daemonize yes
logfile sentinel.log
requirepass $REDISCLI_AUTH
sentinel monitor mymaster 127.0.0.1 6379 2
sentinel auth-pass mymaster $REDISCLI_AUTH
sentinel down-after-milliseconds mymaster 2000
sentinel failover-timeout mymaster 15000
EOF
        redis-sentinel sentinel.conf
    )
done
for i in $(seq 1 40); do
    if redis-cli -p 26379 sentinel ckquorum mymaster | grep -q '^OK' &&
       redis-cli info replication | grep -q 'connected_slaves:2'; then break; fi
    sleep 1
done
# WAIT applies to the preceding writes from this connection.
test "$(printf 'SET marker retained\nWAIT 2 15000\n' | redis-cli --raw | tail -1)" = 2
test "$(redis-cli config get dir | tail -1)" = "$root/6379"
redis-cli shutdown
for i in $(seq 1 60); do
    ports="$(for p in 26379 26380 26381; do
        redis-cli -p "$p" --raw sentinel get-master-addr-by-name mymaster | tail -1
    done | sort -u)"
    case "$ports" in
        6380|6381)
            test "$(redis-cli -p "$ports" get marker)" = retained
            test "$(redis-cli -p "$ports" set after promotion)" = OK
            echo "Three Sentinels agree on $ports. Replicated marker retained and writes accepted."
            exit 0 ;;
    esac
    sleep 1
done
exit 1
