#!/usr/bin/env bash
# Run inside an isolated SDK container only. No release credentials or external TSA.
set -euo pipefail
[[ -f /.dockerenv && -d /feed/templates ]]
umask 077
work=$(mktemp -d)
cd "$work"
cp /feed/*.nupkg /feed/templates/*.nupkg .
packages=(*.nupkg)
[[ ${#packages[@]} == 16 ]]
openssl req -x509 -newkey rsa:3072 -nodes -days 1 -subj /CN=DisposableRoot \
  -addext basicConstraints=critical,CA:TRUE -keyout root.key -out root.crt 2>/dev/null
openssl req -newkey rsa:3072 -nodes -subj /CN=DisposableSigner -keyout key -out req 2>/dev/null
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=codeSigning' > ext
openssl x509 -req -in req -CA root.crt -CAkey root.key -days 1 -extfile ext -out signer.crt
cp root.crt /usr/local/share/ca-certificates/disposable.crt
update-ca-certificates >/dev/null
mkdir -p /etc/pki/ca-trust/extracted/pem
cp root.crt /etc/pki/ca-trust/extracted/pem/objsign-ca-bundle.pem
password=$(openssl rand -hex 32)
openssl pkcs12 -export -certfile root.crt -inkey key -in signer.crt -out signing.pfx -passout "pass:$password"
digest=$(openssl x509 -in signer.crt -outform der | sha256sum | cut -d' ' -f1)
dotnet nuget sign './*.nupkg' --certificate-path signing.pfx --certificate-password "$password"
dotnet nuget verify './*.nupkg' --all --certificate-fingerprint "$digest"
if dotnet nuget verify "${packages[0]}" --certificate-fingerprint "$(openssl rand -hex 32)" >/dev/null 2>&1; then
  echo "Unexpected signer accepted" >&2
  exit 1
fi
echo "Verified 16 test signatures and rejected a different signer"
