# Recrovit.AspNetCore.Authentication.OpenIdConnect

[![NuGet version](https://img.shields.io/nuget/v/Recrovit.AspNetCore.Authentication.OpenIdConnect)](https://www.nuget.org/packages/Recrovit.AspNetCore.Authentication.OpenIdConnect)

Add OpenID Connect sign-in, cookie-based sessions, and downstream API access to an ASP.NET Core host. Use the package in server-rendered applications, Blazor hosts, or backend-for-frontend applications that call APIs on behalf of signed-in users.

- Select an identity provider from configuration and authenticate the client with a secret or a certificate-backed `private_key_jwt` assertion.
- Map built-in endpoints for sign-in, sign-out, session checks, and principal inspection.
- Store user tokens outside the authentication cookie and refresh access tokens when the provider issues a usable refresh token.
- Call downstream APIs from server code or map authenticated HTTP and WebSocket proxies. API and proxy authentication failures use `401` or `403` in place of interactive redirects.
- Configure provider-specific downstream APIs, request-header allowlists, and browser request protection; signal reauthentication when the local session is no longer usable.
- Integrate trusted forwarded headers, shared Data Protection, distributed token storage, and explicit production-readiness checks.

## Requirements and installation

Use an ASP.NET Core host targeting .NET 10 (`net10.0`) and an OpenID Connect provider with a confidential web client that supports authorization code flow with PKCE. Serve the host over HTTPS so the browser can send the secure authentication cookie.

```sh
dotnet add package Recrovit.AspNetCore.Authentication.OpenIdConnect
```

NuGet requires acceptance of the [LGPL-2.1-or-later license](https://licenses.nuget.org/LGPL-2.1-or-later).

## Quick start

In `appsettings.json`, select the provider and set its authority, client ID, and scopes.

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

Replace the example authority and client ID. Register `https://localhost:5001/signin-oidc` as the sign-in callback and `https://localhost:5001/signout-callback-oidc` as the post-logout callback if your provider requires one. To change the callback paths, set `CallbackPath` and `SignedOutCallbackPath` on the active provider and update its registered URLs to match.

The default client authentication method, `ClientSecretPost`, requires a secret. For local development, store it with .NET user secrets.

```sh
dotnet user-secrets init
dotnet user-secrets set "Recrovit:OpenIdConnect:Providers:Main:ClientSecret" "<client-secret>"
```

For certificate-based client authentication, see [Client certificates](#client-certificates).

### Host integration

In `Program.cs`, register the infrastructure and map the endpoints. The following example brings together the host integration methods in their intended order. The minimal local sign-in scenario works without the commented-out optional calls; enable them as needed for your application.

```csharp
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Configuration;
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Proxy;

var builder = WebApplication.CreateBuilder(args);

// Register required production-grade dependencies before the OIDC infrastructure.
// See Production deployment below for cache and Data Protection registration.
builder.AddRecrovitOpenIdConnectInfrastructure();

var app = builder.Build();

app.UseRecrovitOpenIdConnectForwardedHeaders();

// Optional: if the host provides a status-code page at /not-found.
// app.UseRecrovitOpenIdConnectStatusCodePagesWithReExecute("/not-found", null, true);

app.UseRecrovitOpenIdConnectAuthentication();

// Optional: enable WebSocket proxy transports before endpoint execution.
// app.UseRecrovitOpenIdConnectProxyTransports();

app.MapRecrovitOpenIdConnectEndpoints();

// Optional: expose the configured downstream APIs through the generic proxy.
// app.MapDownstreamApiProxyEndpoints();

app.MapGet("/", () => "Signed in.").RequireAuthorization();
app.Run();
```

- `IsRecrovitOpenIdConnectProductionReadinessEnforced()` lets the host decide whether to register its production-grade dependencies before calling `AddRecrovitOpenIdConnectInfrastructure()`. Follow the [Production deployment](#production-deployment) guidance when those checks are enforced.
- `UseRecrovitOpenIdConnectForwardedHeaders()` enables forwarded-header processing only when configured. Place it before authentication, HTTPS redirection, and other middleware that depends on the public request scheme or authority.
- If the application uses status-code page re-execution, use `UseRecrovitOpenIdConnectStatusCodePagesWithReExecute(...)` before authentication to exclude proxy traffic. Supply an error endpoint implemented by the host.
- `UseRecrovitOpenIdConnectAuthentication()` installs authentication, authorization, and antiforgery middleware together with the package-specific handling of selected OIDC callback failures, absolute session expiration, and `OidcReauthenticationRequiredException` before the response starts. Calling only the standard ASP.NET Core middleware is not equivalent to this helper. If you compose the pipeline manually, preserve the required middleware order (including antiforgery before endpoint execution) and provide equivalent package-specific behavior.
- Enable `UseRecrovitOpenIdConnectProxyTransports()` when using WebSocket proxies, and configure downstream APIs before mapping the optional generic proxy endpoints. See [Downstream API access](#downstream-api-access) for mapping and protection requirements.

Run the host locally in `Development` and open `https://localhost:5001/authentication/login?returnUrl=%2F`.

```sh
dotnet dev-certs https --trust
dotnet run --no-launch-profile -- --environment Development --urls https://localhost:5001
```

## Configuration structure

All package settings are under `Recrovit:OpenIdConnect`. The required `Provider` value selects an entry under `Providers`.

| Section relative to `Recrovit:OpenIdConnect` | Options and responsibilities |
| --- | --- |
| `Host` | `OidcAuthenticationOptions`: cookie name, idle and absolute session lifetimes, sliding expiration, authentication endpoint prefix, failure redirect, optional session validation API, and downstream proxy request protection. |
| `Provider` | Name of the active identity provider. |
| `Providers:<name>` | `OidcProviderOptions`: authority, client credentials or certificate, scopes, token endpoint timeout, callback and sign-out paths, UserInfo behavior, and HTTPS metadata. May also contain provider-specific downstream API overrides. |
| `DownstreamApis` | Named `DownstreamApiDefinition` entries in `DownstreamApiCatalog`: base URL, relative path, scopes, request and response header lists, default-header inclusion, and disabled state. |
| `TokenCache` | `TokenCacheOptions`: cache key prefix, HMAC secret, deployment mode, refresh skew, and refresh-lock lease duration. |
| `Infrastructure` | `HostSecurityOptions`: trusted forwarded headers, Data Protection key repository and security profile, and production-readiness enforcement. |

### Complete configuration example

This example expands the Quick start with downstream APIs and session validation. It illustrates the available configuration sections, including provider-specific path overrides and disabling an API for the active provider. Adjust the provider, scopes, API addresses, and key repository for the actual deployment.

```json
{
  "Recrovit": {
    "OpenIdConnect": {
      "Host": {
        "CookieName": "__Host-Auth",
        "SessionIdleTimeout": "00:20:00",
        "SessionAbsoluteTimeout": "08:00:00",
        "EnableSlidingExpiration": true,
        "EndpointBasePath": "/authentication",
        "RemoteFailureRedirectPath": "/",
        "SessionValidationDownstreamApiName": "SessionValidationApi"
      },
      "Provider": "Main",
      "Providers": {
        "Main": {
          "Authority": "https://idp.example.com",
          "ClientId": "my-web-app",
          "ClientAuthenticationMethod": "ClientSecretPost",
          "Scopes": ["openid", "profile", "offline_access"],
          "TokenEndpointTimeout": "00:00:30",
          "CallbackPath": "/signin-oidc",
          "SignedOutCallbackPath": "/signout-callback-oidc",
          "RemoteSignOutPath": "/signout-oidc",
          "SignedOutRedirectPath": "/",
          "GetClaimsFromUserInfoEndpoint": true,
          "RequireHttpsMetadata": true,
          "DownstreamApis": {
            "SessionValidationApi": {
              "RelativePath": "session/provider-check"
            },
            "LegacyApi": {
              "Disabled": true
            }
          }
        }
      },
      "DownstreamApis": {
        "SessionValidationApi": {
          "BaseUrl": "https://api.example.com",
          "RelativePath": "session/check",
          "Scopes": ["api.scope"]
        },
        "LegacyApi": {
          "BaseUrl": "https://legacy.example.com",
          "RelativePath": "legacy",
          "Scopes": ["legacy.read"]
        }
      },
      "TokenCache": {
        "CacheKeyPrefix": "oidc-user-token-cache",
        "DeploymentMode": "SingleInstance",
        "RefreshBeforeExpirationSeconds": 60,
        "RefreshLockLeaseSeconds": 30
      },
      "Infrastructure": {
        "ForwardedHeadersEnabled": false,
        "DataProtectionKeysPath": "/shared/dpkeys",
        "DataProtectionSecurityProfile": "Standard",
        "RequireProductionReadinessInDevelopment": false
      }
    }
  }
}
```

Supply `Providers:Main:ClientSecret` and, for production, `TokenCache:CacheKeyHmacSecret` through a secret store or environment-backed configuration, not this JSON file. The example uses a single-instance deployment; for production cache registration, Data Protection encryption, or multi-instance coordination, follow the production deployment guidance below.

## Client certificates

For `private_key_jwt`, register the public certificate with the identity provider. The host needs access to its private key. Set `ClientAuthenticationMethod` to `PrivateKeyJwt`, omit `ClientSecret`, and configure `ClientCertificate`. The following JSON is a fragment of the active provider's settings for a PFX file containing the private key.

```json
{
  "ClientAuthenticationMethod": "PrivateKeyJwt",
  "ClientCertificate": {
    "Source": "File",
    "File": { "Path": "/secrets/oidc-client.pfx" }
  }
}
```

Supply a PFX password, if required, through `ClientCertificate:File:Password` in the active provider's secret configuration. A public-certificate-only file is not sufficient.

### Windows Certificate Store

Alternatively, set the following properties on the active provider:

```json
{
  "ClientAuthenticationMethod": "PrivateKeyJwt",
  "ClientCertificate": {
    "Source": "WindowsStore",
    "Store": {
      "Thumbprint": "<certificate-thumbprint>",
      "StoreName": "My",
      "StoreLocation": "LocalMachine"
    }
  }
}
```

`WindowsStore` is supported only on Windows; configuration validation rejects it on other operating systems. The store defaults to `LocalMachine\My`. Give the host identity access to the private key. Both certificate sources load the certificate lazily on first use and cache it for the process lifetime. Restart the host after certificate rotation.

The built-in assertion service signs with RS256 for RSA keys or ES256 for ECDSA keys. ECDSA certificates require IdentityModel support for certificate-backed ES256 on the deployed runtime; the service does not fall back to another signing algorithm. It explicitly sets the JOSE `typ` header to `JWT`; certificate-derived key identifier headers such as `kid`, `x5t`, or `x5t#S256` are determined by IdentityModel. Hosts can supply their own `IOidcClientAssertionService` through dependency injection. The service is wired automatically for the DI-resolved token provider. When constructing `OidcDownstreamUserTokenProvider` directly for certificate authentication, use the overload that accepts the assertion service.

## Authentication endpoints

`Host:EndpointBasePath` under `Recrovit:OpenIdConnect` overrides the default `/authentication` prefix.

| Endpoint | Behavior |
| --- | --- |
| `GET /authentication/login` | Starts OIDC sign-in with a local `returnUrl` and an optional `domain_hint` for the provider. |
| `POST /authentication/logout` | Requires an antiforgery token, removes the current session's stored tokens, expires the browser cookie, and initiates OIDC sign-out. |
| `GET /authentication/session` | Returns `204` for a usable session. |
| `GET /authentication/principal` | Returns a JSON snapshot for a usable session: `isAuthenticated`, `name`, `preferredUsername`, `email`, `subjectId`, `issuer`, and `objectId` under the default JSON naming policy. Claim-derived values can be null. |

Login and logout accept safe application-relative return URLs; unsafe values fall back to `/`. The optional `domain_hint` is forwarded to the identity provider, for example `/authentication/login?returnUrl=%2F&domain_hint=login.live.com` when an application already knows the user's home domain.

### Calling logout safely

Logout is a state-changing operation and is POST-only. A missing or invalid antiforgery token is rejected with `400`. Use a normal browser form submission so the browser can follow the identity provider's sign-out redirect.

In a Razor Page with the MVC tag helpers enabled, post a logout form with an antiforgery token. Put the optional `returnUrl` in the query string.

```cshtml
<form method="post" action="/authentication/logout?returnUrl=%2F" asp-antiforgery="true">
    <button type="submit">Sign out</button>
</form>
```

For a server-rendered Razor host without the MVC form tag helpers, explicitly issue and render an antiforgery token:

```cshtml
@inject Microsoft.AspNetCore.Antiforgery.IAntiforgery Antiforgery
@{
    var tokens = Antiforgery.GetAndStoreTokens(HttpContext);
}
<form method="post" action="/authentication/logout?returnUrl=%2F">
    <input type="hidden" name="@tokens.FormFieldName" value="@tokens.RequestToken" />
    <button type="submit">Sign out</button>
</form>
```

JavaScript clients need a host-provided token issuance mechanism. Submit the request token in the configured form field or antiforgery header together with the browser's antiforgery cookie. A token issuance endpoint is not provided by this package. For interactive OIDC logout, prefer a top-level form submission over an AJAX call that attempts to follow cross-origin sign-out redirects. See [ASP.NET Core antiforgery](https://learn.microsoft.com/en-us/aspnet/core/security/anti-request-forgery?view=aspnetcore-10.0).

### Session validation and reauthentication

The default `__Host-Auth` cookie has a sliding 20-minute idle timeout and an eight-hour absolute lifetime. Configure these under `Host` with `CookieName`, `SessionIdleTimeout`, `EnableSlidingExpiration`, and `SessionAbsoluteTimeout`. Sliding renewal does not extend the absolute lifetime. When the package detects an expired absolute lifetime, it clears the local session and stored token state. Set `Host:RemoteFailureRedirectPath` to choose where users land after a handled sign-in failure such as cancellation, `access_denied`, or `login_required`. The default is `/`.

The session and principal endpoints check local authentication, absolute session lifetime, and stored token state. When `Host:SessionValidationDownstreamApiName` is omitted, no downstream access token is requested by these endpoints. Set it to the name of an enabled downstream API to check token acquisition, including refresh when needed. This checks token availability without making a downstream HTTP request or invoking a special UserInfo operation. When the package determines that reauthentication is required, it clears the unusable local session and returns `401` with `X-Recrovit-Auth: reauth-required`. A temporary token exchange or transport failure is treated as a service failure (`503` on the session/principal endpoints).

Host endpoints that authorize solely from the cookie can still accept an unexpired copy of the cookie after logout. Established Blazor circuits and WebSocket connections can continue after logout.

## Downstream API access

Under `Recrovit:OpenIdConnect`, give each enabled API an absolute `BaseUrl` and at least one scope. For example, merge this object into the `OpenIdConnect` section from the quick start.

```json
{
  "DownstreamApis": {
    "Orders": {
      "BaseUrl": "https://api.example.com/gateway",
      "RelativePath": "orders",
      "Scopes": ["orders.read"],
      "ForwardedResponseHeaders": ["X-Trace-Id"]
    }
  }
}
```

`Providers:<name>:DownstreamApis` overrides individual fields for the active provider. A supplied scope or header list replaces its shared list. Set `Disabled` to `true` to exclude an API for that provider. Sign-in requests the union of provider scopes and effective downstream API scopes. Include `offline_access` in the provider scopes if the provider uses it to issue refresh tokens.

### Call an API from server code

Inject `IDownstreamUserTokenProvider` and pass the current principal and the configured API name.

```csharp
using System.Security.Claims;
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Authentication;

public sealed class OrdersApi(IDownstreamUserTokenProvider tokens)
{
    public Task<string> GetTokenAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        return tokens.GetAccessTokenAsync(user, "Orders", cancellationToken);
    }
}
```

The user must be authenticated and the API must exist in the effective `DownstreamApiCatalog` with at least one scope. Set `Providers:<name>:TokenEndpointTimeout` to change the 30-second refresh request timeout.

### Token and session lifecycle

On sign-in, the package stores the token set through `IDownstreamUserTokenStore` and removes saved tokens from the authentication cookie's properties. The default `DistributedDownstreamUserTokenStore` encrypts the complete versioned session state using ASP.NET Core Data Protection. The state includes the refresh token, ID token, and cached downstream API access tokens. Each local browser sign-in has separate token state, even for the same user.

- A usable cached token for the requested API and scope set is reused; missing or nearly expired tokens are acquired using the stored refresh token. Access tokens are cached independently by downstream API name and scope set within the local session; a token for one API is not automatically reused for another API. `TokenCache:RefreshBeforeExpirationSeconds` controls the refresh skew (60 seconds by default).
- A missing session or a refresh token that cannot be used requires reauthentication. A temporary upstream or transport failure is not treated as an invalid session.
- State-changing operations for the same authenticated local session are coordinated within the application process. With the built-in store, this covers sign-in token persistence, API-token writes, refresh-token rotation, logout, session cleanup, and deletion of corrupted token-cache payloads. Refresh holds the local session lock through the token endpoint exchange and persistence; logout removes the stored session and clears the local cookie while holding the same session lock. Separate browser sessions for the same user retain independent token state and cleanup behavior.
- Refresh persistence uses a versioned compare-and-swap update of the complete session state. If another operation has changed that state, the provider rereads it and only merges a refresh result while its source refresh token still matches. An older result must not overwrite a newer rotated refresh token or recreate a deleted session. When another refresh has already produced a usable token, the provider can reuse it, including after an `invalid_grant` response. Persistence retries reuse the existing refresh result rather than repeating the token endpoint exchange for the same logical refresh.
- The package derives cache identifiers from provider and session metadata using HMAC instead of exposing raw issuer, subject, and local session identifiers in cache keys.

**Upgrade from versions earlier than 10.2.0:** the default token store now uses a single encrypted `v2` session aggregate and HMAC-derived cache keys instead of separate `v1` session/API-token entries and raw identity/session key segments. Existing entries from those earlier versions cannot be reused by the current default store. Affected users need to sign in again to rebuild their token state.

The built-in coordination and storage implementations are suitable for single-instance hosts; process-local session coordination does not supply cross-node guarantees, even when the cache is shared. See [Custom token stores and multi-instance coordination](#custom-token-stores-and-multi-instance-coordination) for the public contracts.

### Map an HTTP or WebSocket proxy

To expose the configured APIs through the authenticated host, map the proxy before `app.Run()`. Use the parameterless `app.MapDownstreamApiProxyEndpoints()` for the default mapping, or configure forwarding per API.

```csharp
using System.Security.Claims;
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Configuration;
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Proxy;

// After building the app and installing the authentication middleware:
app.UseRecrovitOpenIdConnectProxyTransports(); // Enables WebSocket handshakes.
app.MapDownstreamApiProxyEndpoints(options =>
{
    options.ForApi("Orders")
        .ForwardRequestHeaders("X-Correlation-ID")
        .ForwardFirstClaimHeader("X-User-Id", ClaimTypes.NameIdentifier, "sub");
});
```

By default, the generic mappings are `/downstream/{apiName}` and `/downstream/{apiName}/{**path}`. The route prefix is configurable. With this configuration, `GET /downstream/Orders/42?details=true` forwards to `https://api.example.com/gateway/orders/42?details=true` with the user's bearer token. The generic HTTP proxy supports GET, POST, PUT, PATCH, and DELETE, including streaming request bodies without a known content length.

The configured `BaseUrl` path remains part of the effective downstream root; the route suffix is appended under `BaseUrl + RelativePath`. Requests must stay within this origin and root. Invalid paths, including absolute or scheme-relative paths, dot-segment traversal, malformed percent-encoding, and multi-pass encoded traversal, are rejected with `400 Bad Request`. The proxy HTTP client does not automatically follow redirects or store downstream cookies. Eligible downstream redirects within the configured origin and root are rewritten to the public proxy route; unsafe redirect targets are suppressed.

### Request and response headers

The default request headers are `Accept`, `Accept-Language`, `Accept-Encoding`, `If-None-Match`, and `If-Modified-Since`. Add names through `ForwardedRequestHeaders` or the endpoint mapping, or disable this default set with `IncludeDefaultForwardedRequestHeaders=false` (the default is true). There is no wildcard forwarding. The proxy blocks incoming `Authorization`, `Proxy-Authorization`, `Cookie`, `Host`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Content-Length`, hop-by-hop headers, and headers named by `Connection` even when explicitly configured. `ForwardedResponseHeaders` extends the built-in response allowlist; downstream cookies, hop-by-hop headers, CORS headers, and host-owned security headers remain suppressed.

Claim mappings replace any client value for the same header with server-derived claim values. Configure per-API mappings when the endpoints are registered:

```csharp
app.MapDownstreamApiProxyEndpoints(options =>
{
    options.ForApi("Orders")
        .ForwardFirstClaimHeader("X-User-Id", ClaimTypes.NameIdentifier, "sub")
        .ForwardClaimValuesHeader("X-User-Roles", ClaimTypes.Role);
});
```

Use this as an alternative configuration of the generic mappings above, or combine the options in one mapping call.

### Custom HTTP and transport endpoints

For custom routes using `DownstreamProxyEndpointExecutor.ProxyHttpAsync` or `IDownstreamTransportProxyClient`, mark the mapping with `.AsProxyEndpoint()` and add permitted request headers with `.WithForwardedRequestHeaders(...)`. For example, where `Handler` is the application's own authorized, request-protected proxy handler:

```csharp
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Configuration;

app.MapGet("/custom/orders/{**path}", Handler)
    .RequireAuthorization()
    .WithForwardedRequestHeaders("X-Correlation-ID")
    .AsProxyEndpoint();
```

The host owns the route mapping, authorization requirements, and request protection of custom handlers. The underlying proxy services provide downstream transport and can forward requests with or without a delegated bearer token, depending on the integration. The generic proxy mapping requires authentication; do not assume that using a lower-level proxy service or adding metadata automatically enforces the generic proxy's authentication and browser-origin policy.

For custom WebSocket endpoints, enable `UseRecrovitOpenIdConnectProxyTransports()` before endpoint execution. Apply the same origin and authorization checks before opening the downstream connection. The request-protection evaluator described below allows custom integrations to reuse the generic policy.

### API and proxy authorization behavior

Authentication challenges return `401` and authorization failures return `403` instead of interactive redirects when the selected endpoint is marked as a proxy or explicitly suppresses redirects, the path matches a registered proxy route or starts with `/api`, or the request prefers JSON (including `application/problem+json`). Use `.DisableAuthRedirects()` to select this behavior on another endpoint. If the host re-executes status-code pages, use `UseRecrovitOpenIdConnectStatusCodePagesWithReExecute` before authentication to exclude proxy traffic, for example `app.UseRecrovitOpenIdConnectStatusCodePagesWithReExecute("/not-found", null, true);` when the application provides that error endpoint.

### Downstream proxy request protection

Configure browser-request protection for generic downstream HTTP proxies and WebSocket handshakes, or reuse the same policy in a custom proxy integration.

#### Configuration

The policy is configured under `Recrovit:OpenIdConnect:Host:DownstreamProxyRequestProtection`. The host's own origin is automatically trusted; additional HTTP and WebSocket origins are configured separately.

```json
{
  "Recrovit": {
    "OpenIdConnect": {
      "Host": {
        "DownstreamProxyRequestProtection": {
          "Mode": "FetchMetadataFirst",
          "AllowSameSite": false,
          "AllowedHttpOrigins": [ "https://app.example.com" ],
          "AllowedWebSocketOrigins": [ "https://app.example.com" ],
          "AllowMissingWebSocketOrigin": false,
          "CustomHeaderName": "X-Recrovit-Proxy-Intent",
          "CustomHeaderValue": "same-site"
        }
      }
    }
  }
}
```

`FetchMetadataFirst` is the supported evaluation mode. Both origin whitelists are empty by default. Omit `CustomHeaderName` and `CustomHeaderValue` when the HTTP compatibility fallback is not needed. The custom header value is a request-intent marker; it does not enable `AllowSameSite` or authenticate the user.

Origin values must be absolute HTTP(S) origins consisting of scheme, host and optional port. Credentials, application paths, query strings and fragments are not accepted. The comparison normalizes host/scheme casing and default ports. The host origin comes from the effective request scheme and authority.

#### HTTP evaluation rules

`Sec-Fetch-Site` is evaluated before any fallback:

| Signal | Decision |
| --- | --- |
| `same-origin` | Accepted. If Origin is also supplied, it must match the host origin. A whitelisted foreign Origin cannot override this requirement. |
| `same-site` | Rejected by default. With `AllowSameSite=true`, accepted; a supplied Origin must match the host or `AllowedHttpOrigins`. |
| `cross-site`, `none`, or an unrecognized value | Rejected, including when Origin is whitelisted or a valid custom header is present. |
| Missing `Sec-Fetch-Site` | Evaluate Origin, then the custom-header fallback as described below. |

When Fetch Metadata is absent, a single valid Origin is accepted if it matches the host or `AllowedHttpOrigins`. If Origin is also absent, the configured custom header must contain exactly one value matching `CustomHeaderValue`. Without an accepted signal, the request is rejected.

Empty, multiple or comma-separated Origin/Fetch Metadata values are rejected. A malformed, disallowed or contradictory browser signal is never replaced by a fallback. HTTP policy rejections return 403 before token acquisition or downstream dispatch in the generic proxy.

For same-origin browser clients, allow the browser to send Fetch Metadata normally. Older or server-side HTTP clients can supply the host Origin, or use the explicitly configured custom-header fallback when both browser headers are absent. Restrict any automatically supplied compatibility signal to the intended trusted host destination.

#### WebSocket evaluation rules

WebSocket handshakes use Origin validation rather than the HTTP Fetch Metadata/custom-header fallback:

- A single valid Origin must match the host or `AllowedWebSocketOrigins`.
- `AllowedHttpOrigins` does not authorize WebSocket origins.
- Invalid, multiple and `null` origins are rejected.
- Missing Origin is rejected by default. Only `AllowMissingWebSocketOrigin=true` permits it; invalid or `null` values remain rejected.

HTTP negotiate and other HTTP transport requests use the HTTP rules, even when they precede a WebSocket connection. A client using both transports may therefore need acceptance under both policies. Non-browser WebSocket clients should supply the trusted host Origin where possible; opt into missing-origin compatibility only when required.

#### Antiforgery validation

Origin evaluation and antiforgery validation are separate steps. In the generic downstream proxy, accepted HTTP methods other than GET, HEAD, OPTIONS and TRACE additionally require a valid antiforgery token. This includes POST, PUT, PATCH and DELETE requests accepted through either a whitelist or the custom-header fallback.

The host frontend must provide a token issuance mechanism and send the token expected by the host's ASP.NET Core antiforgery configuration. A failed antiforgery validation returns 400 without downstream dispatch. WebSocket handshakes do not require an antiforgery token.

An allowed origin or custom request-intent header does not grant user permissions or replace endpoint authorization. These signals defend against browser initiation from an untrusted origin; non-browser clients can supply headers themselves.

#### Reverse proxies and trust boundaries

Configure trusted forwarded headers before authentication and endpoint execution so that the effective request scheme and authority represent the public host origin. A mismatch between the public URL and the internal listener must be corrected in host/reverse-proxy configuration rather than by broadly accepting missing browser signals.

The whitelists describe origins allowed to initiate requests to the host. They do not select the downstream API destination or change its authentication. A downstream API on a separate origin remains an independent trust boundary.

For RGF-specific host integration, consult the server-side proxy integration guide in the RecroGrid Framework documentation. Its antiforgery contract differs from that of the generic proxy.

### Reusing the request-protection evaluator in custom proxies

The upcoming 10.4.0 release exposes `IDownstreamProxyRequestProtectionEvaluator` and `DownstreamProxyRequestProtectionEvaluation` in the `Recrovit.AspNetCore.Authentication.OpenIdConnect.Proxy` namespace. `AddOidcAuthenticationInfrastructure(...)` registers the evaluator through dependency injection. Resolve it and call `Evaluate(HttpContext)` before access-token acquisition, downstream HTTP dispatch, or opening a downstream WebSocket. Custom integrations reuse the registered policy rather than implementing a separate Origin algorithm.

**Required:** every protected endpoint must have `ProxyEndpointMetadata`, added by `.AsProxyEndpoint()`. Without that metadata, the evaluator returns an allowed result. A custom handler must verify the metadata and reject its absence. Adding metadata alone does not enforce the policy.

Reject requests when `IsAllowed` is false, returning `FailureStatusCode`. `RequiresAntiforgeryValidation` indicates whether the generic proxy must additionally validate an antiforgery token; the evaluator does not validate tokens itself. To reproduce the generic proxy's protection contract, validate the token separately before forwarding whenever this flag is true. `RequestType` and `Reason` provide diagnostic context. A custom integration owns any different antiforgery contract for its endpoints; reusing the origin decision does not change the generic proxy's token requirement.

For a custom handler, the following illustrates the protection checks (in addition to endpoint authorization). It returns an error result on failure; a null result means the handler may proceed with its own authorized forwarding logic.

```csharp
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Configuration;
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Proxy;

static async Task<IResult?> ValidateProxyRequestAsync(
    HttpContext context,
    IDownstreamProxyRequestProtectionEvaluator evaluator,
    IAntiforgery antiforgery)
{
    if (context.GetEndpoint()?.Metadata.GetMetadata<ProxyEndpointMetadata>() is null)
        return Results.StatusCode(StatusCodes.Status403Forbidden);

    var decision = evaluator.Evaluate(context);
    if (!decision.IsAllowed)
        return Results.StatusCode(decision.FailureStatusCode);

    if (decision.RequiresAntiforgeryValidation &&
        !await antiforgery.IsRequestValidAsync(context))
        return Results.BadRequest();

    return null;
}
```

The consuming handler must stop when the helper returns a non-null result. The generic proxy already enforces its own policy and antiforgery contract. Custom integrations remain responsible for authorization, correct metadata, and the complete request-protection flow. Test rejected requests and every protected route, including the absence of metadata.

## Production deployment

- Configure HTTPS provider and downstream endpoints, a shared `IDistributedCache` for token storage, and an explicit shared Data Protection key repository. The development default is an in-memory distributed cache, which is not sufficient when production-readiness checks are enforced.
- Use a deployment-specific `TokenCache:CacheKeyHmacSecret` generated from at least 32 random bytes. Load it from a secret store or the `Recrovit__OpenIdConnect__TokenCache__CacheKeyHmacSecret` environment variable. Use one unique secret per deployment, including single-instance production hosts; share the same secret across instances of that deployment. The built-in development secret is not suitable for production (the package logs a warning if it remains configured).
- If forwarded headers are enabled, configure the trusted reverse proxies and networks.
- For multiple instances, use shared keys and storage and implement the required distributed session coordination described below.

Startup validates the active provider, effective sign-in scopes, scopes of enabled downstream APIs, and configuration. Production-readiness enforcement runs in the `Production` environment, or in `Development` when `Infrastructure:RequireProductionReadinessInDevelopment=true`. This is independent of the build configuration. The helper `IsRecrovitOpenIdConnectProductionReadinessEnforced()` lets a host select production-ready dependencies using the same rule.

### Reverse proxy and forwarded headers

Forwarded-header processing is disabled by default. Enable it only when the host runs behind a trusted reverse proxy or load balancer. Restrict the sources of forwarded scheme and client IP information to known proxy IPs or CIDR networks. Production-readiness enforcement rejects enabled forwarding without configured trusted proxies or networks.

```json
{
  "Recrovit": {
    "OpenIdConnect": {
      "Infrastructure": {
        "ForwardedHeadersEnabled": true,
        "KnownProxies": ["10.42.0.15"],
        "KnownNetworks": ["10.42.0.0/16"]
      }
    }
  }
}
```

Use `app.UseRecrovitOpenIdConnectForwardedHeaders();` before authentication, redirect handling, and other middleware that relies on the effective request scheme or authority. Keep the trust boundary limited to the application's actual infrastructure. Correct the proxy configuration rather than weakening the downstream browser-origin policy.

### Data Protection

Data Protection protects the authentication cookie and encrypts the token-cache payload. `Infrastructure:DataProtectionKeysPath` remains supported for straightforward file-system persistence. It is a directory path, not an enable switch; the package persists key files there when configured. Without an explicit repository, ASP.NET Core uses its environment-dependent defaults. Production-readiness enforcement requires an explicit shared repository, configured through this setting, the callback overload, or host-level Data Protection registration.

The `Standard` profile preserves compatibility: explicit application isolation and key-ring encryption are recommended, but are not required by that profile. If an explicit production key repository is not encrypted, the package logs a warning. The opt-in `Hardened` profile requires both an explicit application name and key-ring encryption when production readiness is enforced. In Development without the opt-in enforcement setting, missing Hardened protections produce warnings rather than those production startup failures.

```json
{
  "Recrovit": {
    "OpenIdConnect": {
      "Infrastructure": {
        "DataProtectionSecurityProfile": "Hardened",
        "RequireProductionReadinessInDevelopment": true
      }
    }
  }
}
```

Use a distinct application name per application and environment, but the same name across nodes in the same deployment. Application naming does not replace separate key repositories where strong isolation is required. Protect repository access and use dedicated Data Protection encryption keys rather than reusing the OIDC client certificate where possible. See [ASP.NET Core Data Protection configuration](https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview?view=aspnetcore-10.0).

### Configure Data Protection and a shared cache

Register production services before `builder.AddRecrovitOpenIdConnectInfrastructure()`. To apply the production checks locally, set `Infrastructure:RequireProductionReadinessInDevelopment` to `true`. The builder helper below uses the same environment and configuration to decide when to register these services.

For example, a Windows host using SQL Server can install `Microsoft.Extensions.Caching.SqlServer` and configure the cache and key ring as follows. This DPAPI example uses one machine and the same Windows identity across restarts.

```csharp
using Microsoft.AspNetCore.DataProtection;
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Configuration;

if (builder.IsRecrovitOpenIdConnectProductionReadinessEnforced())
{
    builder.Services.AddDistributedSqlServerCache(options =>
    {
        options.ConnectionString = builder.Configuration.GetConnectionString("RecrovitAuthCache")
            ?? throw new InvalidOperationException("Set ConnectionStrings:RecrovitAuthCache.");
        options.SchemaName = "dbo";
        options.TableName = "RgfOidcTokenCache";
    });
    builder.Services.AddDataProtection()
        .SetApplicationName("Orders.Production")
        .PersistKeysToFileSystem(new DirectoryInfo(@"C:\Auth\dpkeys"))
        .ProtectKeysWithDpapi();
}
builder.AddRecrovitOpenIdConnectInfrastructure();
```

Create the cache table before startup using the `dotnet-sql-cache` tool. Use the actual database connection string, supplied securely.

```sh
dotnet tool install --global dotnet-sql-cache
dotnet sql-cache create "<connection string>" dbo RgfOidcTokenCache
```

See [ASP.NET Core distributed cache setup](https://learn.microsoft.com/en-us/aspnet/core/performance/caching/distributed?view=aspnetcore-10.0).

### Certificate-based key-ring encryption and external key storage

For a server farm, use a key repository and decryption key accessible to every node. As an alternative to host-level Data Protection registration and the builder helper, use the `AddOidcAuthenticationInfrastructure(configuration, environment, configureDataProtection)` overload. The following example assumes the host has securely loaded a dedicated Data Protection certificate into `keyRingCertificate` and registered its distributed cache.

```csharp
using Microsoft.AspNetCore.DataProtection;
using Recrovit.AspNetCore.Authentication.OpenIdConnect.Configuration;

builder.Services.AddOidcAuthenticationInfrastructure(
    builder.Configuration,
    builder.Environment,
    dataProtection => dataProtection
        .SetApplicationName("Orders.Production")
        .PersistKeysToFileSystem(new DirectoryInfo("/shared/dpkeys"))
        .ProtectKeysWithCertificate(keyRingCertificate));
```

Use this registration instead of, not in addition to, `builder.AddRecrovitOpenIdConnectInfrastructure()`. In Blazor hosts, also call `builder.Services.AddCascadingAuthenticationState()` to provide cascading authentication state to components; the higher-level builder extension normally performs this registration. The callback overload already registers antiforgery services. During certificate rotation, retain and configure access to previous decryption certificates as long as existing key-ring entries require them. The earlier DPAPI example is appropriate for a compatible Windows single-machine deployment, not a general cross-node solution.

For external key management or provider-specific key storage (such as a cloud KMS or a shared database), install the appropriate ASP.NET Core Data Protection extensions in the host and configure them through the callback or host-level registration. The base package does not provide external storage/KMS implementations.

### Custom token stores and multi-instance coordination

`TokenCache:DeploymentMode` defaults to `SingleInstance`. In `MultiInstance` mode, startup rejects the built-in process-local `UserRefreshLockProvider` and the built-in `DistributedDownstreamUserTokenStore`, which does not provide atomic cross-node compare-and-swap. A shared `IDistributedCache` alone does not satisfy this requirement.

- Register a custom `IDownstreamUserTokenStore` and `IOidcSessionStateStore` backed by the same complete, versioned session state. The default token provider requires its token store to implement both interfaces, including when constructed directly in a single-instance host.
- Implement `IOidcSessionStateStore.TryCompareAndSwapSessionStateAsync(...)` as an atomic operation across nodes for multi-instance deployments. A best-effort read-then-write over a shared cache is not sufficient. Preserve token rotation, session deletion and concurrent refresh semantics.
- Register a cross-node `IOidcSessionRefreshLockProvider` that coordinates refreshes for one authenticated local session for the entire lease. Its `IOidcSessionRefreshLockLease` must expose stable owner and expiry metadata. `TokenCache:RefreshLockLeaseSeconds` configures the refresh lease duration (30 seconds by default); the built-in in-process lock uses semaphore ownership and does not expire its local lease by time.
- Use a consistent cache prefix, HMAC secret, Data Protection application name, key repository, and encryption/decryption keys across all instances of the same deployment.

When replacing the default registrations, ensure both token-store interfaces resolve the same custom store and the refresh-lock interface resolves the custom distributed provider. The package's process-local session coordination remains an internal detail, not a public extension point or a substitute for cross-node coordination.

## Documentation

- [RecroGrid Framework](https://recrogridframework.com/)
- [Documentation](https://recrovit.github.io/recrogrid-framework-docs/)
- [API Reference](https://recrovit.github.io/recrogrid-framework-docs/api-reference/latest/api/)
