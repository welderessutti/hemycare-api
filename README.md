# Hemycare API

## Web authentication

The production Angular frontend at `https://www.hemycare.com` calls `https://api.hemycare.com` directly with credentials. The Web API issues both authentication tokens through `Set-Cookie`. The tokens are available to the browser's cookie jar and inaccessible to JavaScript.

| Method and path | Request | Success |
| --- | --- | --- |
| `GET /api/web/auth/csrf` | Credentialed request, including before login | `200` with `{"headerName":"X-XSRF-TOKEN","token":"…"}` |
| `POST /api/web/auth/login` | JSON with `email` and `password`, plus the CSRF header | `204` with access and refresh cookies |
| `POST /api/web/auth/refresh` | Refresh cookie and CSRF header, with or without the access cookie | `204` with replacement access and refresh cookies |
| `POST /api/web/auth/logout` | CSRF header and any available authentication cookies | `204` with both authentication cookies cleared |
| `GET /api/auth/me` | Access cookie, or one Bearer token for a non-browser caller | `200` with the authenticated user's `id`, `email`, `role`, and `profile` |

The user ID is a UUID string and the role is `USER` or `ADMIN`. The profile contains `fullName` and `birthDate` in ISO date format, or is `null` if the account has no profile. The API derives the user ID from the verified access token. The Actuator health endpoint is public. Other exposed Actuator endpoints require the current `ADMIN` role.

Invalid credentials, invalid or expired access tokens, rejected refreshes, and disabled accounts return `401`. Invalid CSRF, disallowed CORS, and insufficient permissions return `403`. Security errors use `application/problem+json`. A CSRF error has type `urn:hemycare:problem:invalid-csrf-token`. Login request validation returns `400`. Authentication and identity responses specify `Cache-Control: no-store`.

The host-only authentication cookies are HttpOnly and SameSite=Lax, with Secure enabled in production. `hemycare_access` is scoped to `/api` for 15 minutes. `hemycare_refresh` is scoped to `/api/web/auth` for 30 days. Successful rotation renews the refresh lifetime. Reuse of a consumed or expired token revokes its session. Each login creates an independent session. Logout uses the session identified by a valid access cookie when present, and otherwise uses the refresh cookie. A previously issued access token can remain usable until expiration.

## Angular integration

1. Use `withCredentials: true` for requests to the trusted API origin. Obtain a CSRF token from the CSRF endpoint before the first write request, including login. Keep the returned token in memory and send it in the returned header on API writes. The corresponding CSRF cookie is HttpOnly and host-only.
2. Fetch a new CSRF token after successful login or logout. These operations clear the CSRF cookie. Refresh preserves the CSRF token. A CSRF-specific `403` can prompt a new CSRF token fetch. Handle it separately from access-token expiry.
3. Initialize authentication with `GET /api/auth/me`. On `401`, attempt one refresh and then retry `/api/auth/me` once if refresh succeeds. During navigation, refresh only when a protected request returns an eligible `401` and retry the original request once. Exclude auth and CSRF endpoints from automatic refresh. Network errors, server errors, authorization failures, and CSRF failures use their normal error handling.
4. Use RxJS single flight within a tab and Web Locks across tabs of the same origin. Recheck authentication after acquiring the lock because another tab may have rotated the cookies. A rejected refresh or a lost rotation response can require a new login.

Production CORS allows `https://www.hemycare.com` with credentials. The allowed request headers are `Content-Type` and `X-XSRF-TOKEN`. The local profile allows `http://localhost:4200` and expects requests to `http://localhost:8080`.

## Configuration and verification

Set `HEMYCARE_JWT_SECRET` in the process environment to an independently generated Base64-encoded secret of at least 32 random bytes. For example, generate one with `openssl rand -base64 32` and store it in the deployment's secret configuration. The service rejects a missing, malformed, or short secret. The JWT issuer, audience, token lifetimes, cookie security, and allowed origins are defined under `hemycare.auth`.

Use the `local` Spring profile and set `DB_PASSWORD` for the existing Docker Compose database. Only the local profile disables Secure on cookies to support development over HTTP.

For production, supply the PostgreSQL connection through the deployment's Spring datasource configuration. The standard environment variables are `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME`, and `SPRING_DATASOURCE_PASSWORD`.

Production requests to `/api` must reach Spring as secure requests. Use Cloudflare Full (strict) TLS to the Nginx origin. When Nginx terminates TLS and proxies over the local interface, bind the application to that private interface, have Nginx overwrite forwarded protocol headers, and configure Spring to honor forwarded headers from that trusted proxy. With embedded Tomcat and a loopback proxy, `SERVER_FORWARD_HEADERS_STRATEGY=NATIVE` enables native forwarded-header handling.

Run `./gradlew test` with Java 25 and access to a Docker daemon. The integration tests use PostgreSQL 18 with the existing Flyway migration and an ephemeral test signing key.
