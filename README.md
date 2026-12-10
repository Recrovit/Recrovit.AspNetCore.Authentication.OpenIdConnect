# Recrovit.AspNetCore.Authentication.OpenIdConnect

[![NuGet version](https://img.shields.io/nuget/v/Recrovit.AspNetCore.Authentication.OpenIdConnect)](https://www.nuget.org/packages/Recrovit.AspNetCore.Authentication.OpenIdConnect)

The package adds OpenID Connect sign-in, cookie-based sessions, and delegated API access to ASP.NET Core hosts, including server-rendered and Blazor applications.

## Features

- OpenID Connect sign-in, cookie-based sessions, and built-in login, logout, session, and principal endpoints.
- Downstream token storage outside the authentication cookie and access-token refresh for signed-in users.
- Authenticated downstream HTTP and WebSocket proxying with browser request protection.
- Production readiness checks for host security and shared token storage.

## How It Fits Into The RGF Stack

1. `RGF.Client.Blazor.Host.OpenIdConnect` uses this package for OpenID Connect sign-in, the host session, and downstream access tokens.
2. `RGF.Client.Blazor.SessionAuth` checks that session through the host's authentication endpoints and synchronizes the Blazor client's identity.
3. The RGF host proxy uses the user's downstream access token for protected RecroGrid Framework API calls. It forwards public resource and capability requests without a user token.

## Quick start

The ASP.NET Core web host references `Recrovit.AspNetCore.Authentication.OpenIdConnect` from NuGet. The local example runs over HTTPS in the Development environment. The identity provider registers a confidential web client for authorization code flow with PKCE and `client_secret_post`.

The host's `appsettings.json` selects the provider and supplies its authority, client ID, and scopes. The authority and client ID in the example are placeholders for the values registered with the identity provider.

```json
{
  "Recrovit": {
    "OpenIdConnect": {
      "Provider": "Main",
      "Providers": {
        "Main": {
          "Authority": "https://idp.example.com",
          "ClientId": "my-web-app",
          "Scopes": ["openid", "profile"]
        }
      }
    }
  }
}
```

For the local example, the identity provider registers `https://localhost:5001/signin-oidc` as the sign-in callback and `https://localhost:5001/signout-callback-oidc` as the post-logout callback when required. The host supplies `Recrovit:OpenIdConnect:Providers:Main:ClientSecret` through .NET user secrets during development or a deployment secret store. The following commands run from the host project directory.

```sh
dotnet user-secrets init
dotnet user-secrets set "Recrovit:OpenIdConnect:Providers:Main:ClientSecret" "<client-secret>"
```

The host registers the infrastructure and adds the authentication middleware before endpoint execution.

```csharp
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Configuration;

var builder = WebApplication.CreateBuilder(args);
builder.AddRecrovitOpenIdConnectInfrastructure();

var app = builder.Build();
app.UseRecrovitOpenIdConnectAuthentication();
app.MapRecrovitOpenIdConnectEndpoints();
app.MapGet("/", () => "Signed in.").RequireAuthorization();
app.Run();
```

The browser starts sign-in at `https://localhost:5001/authentication/login`.

```sh
dotnet dev-certs https --trust
dotnet run --no-launch-profile -- --environment Development --urls https://localhost:5001
```

## Authentication and authorization

| Endpoint | Behavior |
| --- | --- |
| `GET /authentication/login` | Starts OpenID Connect sign-in. |
| `POST /authentication/logout` | Requires an antiforgery token, removes the current session's stored tokens, expires the browser cookie, and initiates OIDC sign-out. |
| `GET /authentication/session` | Returns `204` for a usable session. |
| `GET /authentication/principal` | Returns a JSON snapshot of the authentication status and selected identity fields for a usable session. |

For qualifying requests, the authorization middleware returns `401` for a policy challenge and `403` for a policy denial. A request qualifies if the endpoint has proxy or redirect-suppression metadata, the path matches a registered proxy route or begins with the `/api` path segment, or the `Accept` header contains `application/json` or `+json`. The header check is case-insensitive and ignores media-type quality weights.

The `GET /authentication/login` endpoint starts an interactive OpenID Connect challenge and redirects the browser to the identity provider.

## Production requirements

Production startup requires HTTPS identity provider and downstream endpoints, an explicit shared Data Protection key repository, and shared distributed token storage. Multi-instance hosts also require cross-node session state and token refresh coordination.

## Documentation

- [OpenID Connect documentation and API reference](https://recrovit.github.io/recrogrid-framework-docs/api-reference/latest/api/aspnetcore-authentication-openidconnect/)
- [RecroGrid Framework](https://recrogridframework.com/)
- [Documentation](https://recrovit.github.io/recrogrid-framework-docs/)
- [API Reference](https://recrovit.github.io/recrogrid-framework-docs/api-reference/latest/api/)

## Related Packages

- [Client Blazor Host OpenID Connect](https://www.nuget.org/packages/Recrovit.RecroGridFramework.Client.Blazor.Host.OpenIdConnect/) connects OpenID Connect infrastructure to the RGF Blazor host and its API proxy.
- [Blazor SessionAuth](https://www.nuget.org/packages/Recrovit.RecroGridFramework.Client.Blazor.SessionAuth/) integrates the Blazor client and server-side rendering with the host session.
- [ASP.NET Core Components Routing](https://www.nuget.org/packages/Recrovit.AspNetCore.Components.Routing/) resolves route modes so the same Blazor application can serve host-rendered and browser-rendered pages.
