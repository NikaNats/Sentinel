# Tags are not pinned by digest here: a generated project has no Dependabot yet, so a digest would stop patches.
FROM mcr.microsoft.com/dotnet/sdk:11.0.101 AS build
WORKDIR /src
COPY . .
RUN dotnet publish SentinelStarter.csproj -c Release -o /app && dotnet publish demo/Probe.csproj -c Release -o /probe

FROM mcr.microsoft.com/dotnet/aspnet:11.0
COPY --from=build /app /app
COPY --from=build /probe /probe
USER 1654
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 CMD ["dotnet", "/probe/Probe.dll", "--check-api"]
