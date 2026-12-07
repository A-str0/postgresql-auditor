FROM mcr.microsoft.com/dotnet/sdk:10.0.404 AS build
WORKDIR /src
COPY src/Auditor/Auditor.csproj src/Auditor/
RUN dotnet restore src/Auditor
COPY src/Auditor/ src/Auditor/
RUN dotnet publish src/Auditor --no-restore -c Release -o /out

FROM mcr.microsoft.com/dotnet/aspnet:10.0.14
WORKDIR /app
RUN mkdir -p /data && chown "$APP_UID" /data
COPY --from=build /out/ .
USER $APP_UID
ENV ASPNETCORE_HTTP_PORTS=8080 Auditor__StorePath=/data/auditor.db
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["dotnet", "Auditor.dll"]
