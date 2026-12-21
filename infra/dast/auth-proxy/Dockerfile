# syntax=docker/dockerfile:1.7
# checkov:skip=CKV_DOCKER_2:Chiseled runtime has no shell/curl/wget by design (distroless); this test-only proxy is polled at /proxy-health by infra/dast/scripts/wait-for-stack.sh, not by docker HEALTHCHECK
# TEST-ONLY DAST component. See infra/dast/docker-compose.dast.yml.
# NOTE: this is the one component that is allowed NOT to be distroless-chiseled
# (it is never near production traffic); it still runs as a non-root user.
FROM mcr.microsoft.com/dotnet/sdk:11.0.101-resolute@sha256:2a660309f71c98a08ed4f643fa97af262918c1ceb692121c05b08ad9b5e36e01 AS build
WORKDIR /src

COPY Directory.Build.props ./
COPY Directory.Packages.props ./
COPY global.json ./
COPY .editorconfig ./
COPY src ./src
COPY samples ./samples
COPY infra/dast/auth-proxy ./infra/dast/auth-proxy

RUN dotnet restore --locked-mode infra/dast/auth-proxy/Sentinel.Dast.AuthProxy.csproj

RUN dotnet publish infra/dast/auth-proxy/Sentinel.Dast.AuthProxy.csproj \
    -c Release \
    -o /app/publish \
    --no-restore \
    /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:11.0-resolute-chiseled@sha256:a6fc620aae47a926d932f1e076c5f0e97028e39ae3619ddffb8bdc7570b163d4 AS runtime
WORKDIR /app

ENV ASPNETCORE_URLS=http://+:8080
ENV DOTNET_EnableDiagnostics=0

COPY --from=build /app/publish ./

USER app
EXPOSE 8080
ENTRYPOINT ["dotnet", "Sentinel.Dast.AuthProxy.dll"]