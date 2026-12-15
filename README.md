# Hemycare API

Hemycare is a modular monolith for managing laboratory examination results. The current API implements Web authentication, session management and current identity lookup for existing accounts. Flyway defines the examination catalog and record tables. Their business modules and HTTP endpoints are still planned.

## Run locally

Use JDK 25, the included Gradle 9.9.1 Wrapper, Docker with Compose v2 and access to the Docker daemon. The examples use Bash and OpenSSL. Run commands from the repository root.

### Configure secrets

| Environment variable | Requirement |
| --- | --- |
| `DB_PASSWORD` | Password for the local PostgreSQL user, shared by Compose and the Spring `local` profile |
| `HEMYCARE_JWT_SECRET` | Standard Base64 encoding of at least 32 cryptographically random bytes |
| `HEMYCARE_PASSWORD_PEPPER` | Canonical padded standard Base64 encoding of exactly 32 independently generated random bytes |

For a new disposable environment, generate each value independently with shell tracing disabled. These commands keep the values out of terminal output and command history.

```bash
set +x
DB_PASSWORD="$(openssl rand -base64 32)"
HEMYCARE_JWT_SECRET="$(openssl rand -base64 32)"
HEMYCARE_PASSWORD_PEPPER="$(openssl rand -base64 32)"
export DB_PASSWORD HEMYCARE_JWT_SECRET HEMYCARE_PASSWORD_PEPPER
```

Retain the values in a private secret manager and inject them into subsequent sessions. Never commit them or print them in logs. **Keep the same pepper for existing password hashes.** Changing it prevents verification. Replacing the signing key invalidates existing access tokens. Changing `DB_PASSWORD` in the environment does not change the password in an initialized database.

Startup rejects malformed secrets, incorrect lengths, a noncanonical pepper and identical decoded signing and pepper bytes. Password4j receives the canonical Base64 pepper text unchanged. The signing key uses decoded bytes.

### Start PostgreSQL and the API

```bash
docker compose up -d postgres
docker compose exec postgres pg_isready -U hemycare -d hemycare
./gradlew bootRun --args='--spring.profiles.active=local'
```

Wait for `pg_isready` to report that PostgreSQL accepts connections before starting the API. The `postgres` service runs `postgres:18` as `hemycare-postgres` on `127.0.0.1:5432`. The database and user are both `hemycare`. The named volume `postgres18_data` mounts at `/var/lib/postgresql`.

The local API listens at `http://localhost:8080`. Check `GET /actuator/health` to verify startup. Other exposed Actuator endpoints require the current `ADMIN` role. A fresh database has no accounts. Registration, mandatory profiles, email verification, password recovery, mobile endpoints and device management are deferred.

Outside the local profile, supply the datasource through Spring configuration, for example `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME` and `SPRING_DATASOURCE_PASSWORD`. Production API requests must reach Spring as secure requests. Use HTTPS through the origin and trust forwarded headers only from the configured reverse proxy.

## Schema and migrations

Flyway applies [V1](src/main/resources/db/migration/V1__initial_schema.sql) on startup. Hibernate schema generation stays disabled. PostgreSQL generates UUID v7 identifiers for independent business entities. Profiles share the user key, and schema membership uses a composite key. Spring Modulith supplies its own publication IDs. V1 includes the JPA registry table for the default update mode. There are no business event publishers or listeners.

Before the first production deployment, approved schema changes may revise V1. An existing database with an older V1 checksum needs deliberate handling. After the first production deployment, leave applied migrations unchanged and add a new versioned migration for each change.

### Recreate a disposable local database

**Destructive.** Stop the API first. Confirm that this is the intended local Compose project and that no data needs to be kept. The first command removes the project's containers and named volumes, including all PostgreSQL data in `postgres18_data`. Never run it against shared or production data.

```bash
docker compose down --volumes
docker compose up -d postgres
docker compose exec postgres pg_isready -U hemycare -d hemycare
```

Once PostgreSQL is ready, restart the API with the local command above to apply V1. For a normal stop that keeps the data, use `docker compose stop postgres`.

## Web authentication

| Method | Path | Request | Success |
| --- | --- | --- | --- |
| GET | `/api/web/auth/csrf` | Credentialed request, including before login | 200 with `headerName` and a masked `token` |
| POST | `/api/web/auth/login` | JSON with `email` and `password`, plus CSRF header | 200 with identity and both authentication cookies |
| POST | `/api/web/auth/refresh` | Refresh cookie and CSRF header | 204, empty body and replacement cookies |
| POST | `/api/web/auth/logout` | Available authentication cookies and CSRF header | 204, empty body and cleared cookies |
| GET | `/api/auth/me` | Access cookie or a single Bearer token | 200 with identity |

Login and `/me` return exactly these four fields. The role is `USER` or `ADMIN`. Accounts without a profile receive `"fullName": null`.

```json
{
  "id": "019c1234-1234-7000-8000-123456789abc",
  "email": "user@example.com",
  "role": "USER",
  "fullName": "Example User"
}
```

Authentication and identity responses use `Cache-Control: no-store`. Web access and refresh tokens are issued exclusively through HttpOnly cookies. Invalid login input returns 400. Authentication failures return a generic 401. Authorization, CSRF and CORS failures return 403 with distinct problem types. Security errors use `application/problem+json`.

### Passwords and sessions

- Password4j uses Argon2id v1.3 with 19,456 KiB of memory, two iterations, parallelism one, a fresh 16-byte salt and a 32-byte hash. Only the encoded hash with its parameters and salt is stored. Unknown accounts use a precomputed dummy hash under the same policy.
- Each login starts an independent session. Spring Security validates the HS256 signature, expiry, issuer, audience and required claims. A single query checks the enabled user, session ownership and non-revocation using `sub` and `sid`. The database role determines the principal and authorities. Ambiguous token sources are rejected.
- Opaque refresh tokens contain 256 random bits. Only SHA-256 hashes are persisted. Rotation locks the session and atomically consumes and replaces the token, renewing its 30-day lifetime without an absolute session limit.
- Reuse of a consumed token or presentation of a known expired token commits session revocation even when refresh returns 401. Unknown tokens leave other sessions intact. Logout is idempotent and prefers a valid access cookie, falling back to the refresh cookie when possible.
- Revocation blocks subsequent access-token authentication and refresh for that session immediately. Other sessions remain independent. Refresh and logout work without a valid access token.

### Browser integration

Production allows credentialed requests from `https://www.hemycare.com` to `https://api.hemycare.com`. Local development allows `http://localhost:4200`. CORS permits `GET`, `HEAD`, `POST` and `OPTIONS` with `Content-Type` and `X-XSRF-TOKEN`.

Cookies are host-only, HttpOnly, SameSite=Lax and Secure in production. The local profile permits HTTP. The access cookie `hemycare_access` uses path `/api` for 15 minutes. The refresh cookie `hemycare_refresh` uses `/api/web/auth` for 30 days. The CSRF cookie uses path `/` and is named `__Host-hemycare_csrf` in production and `hemycare_csrf` locally.

The following workflow is planned for the Angular client. This repository implements the backend only.

1. Send credentials and the CSRF header only to the trusted API. Fetch the masked token before the first write, including login. Keep it in memory and send it as `X-XSRF-TOKEN`. Fetch a new token after login or logout. Refresh preserves it.
2. Initialize with `GET /api/auth/me`. On an eligible protected-request 401, refresh once and retry once. Never refresh recursively or on network errors, server errors, CSRF failures or permission denials.
3. Coordinate refreshes with RxJS single flight within each tab and Web Locks across tabs. Recheck authentication after locking. A lost rotation response or rejected refresh may require a new login.

## Architecture and verification

The build uses Spring Boot 4.1.2, Spring Security 7.1.2, Spring Data JPA 4.1.2, Hibernate 7.4.13.Final, Spring Modulith 2.1.1, Flyway 12.4.0, Password4j 1.8.4, SpringDoc 3.2.0, Jakarta Validation and Actuator. [Gradle](build.gradle.kts) controls dependency versions.

The implemented `com.hemycare.api.identity` module follows hexagonal architecture. Domain and Application are plain Java.

| Package | Responsibility |
| --- | --- |
| `domain` | Entities, value objects and state transitions |
| `application.port.in` and `application.port.out` | Authentication use cases and outbound contracts |
| `application.service` and `application.exception` | Orchestration and application failures |
| `infrastructure.config`, `persistence`, `security` and `web` | Wiring, transaction decorator, JPA adapters, security and HTTP contracts |

The transaction decorator uses read-only lookups and `READ_COMMITTED` writes. JPA entities map domain state separately and reuse managed entities for updates.

```bash
# Unit tests and Spring Modulith / ArchUnit checks without Docker
./gradlew test --tests 'com.hemycare.api.identity.*' --tests 'com.hemycare.api.ArchitectureTests'

# PostgreSQL integration and context tests
./gradlew test --tests '*WebAuthenticationIntegrationTests' --tests '*HemycareApiApplicationTests'

# Complete suite and executable JAR
./gradlew clean test bootJar
```

Integration tests require authorized Docker daemon access. Testcontainers starts disposable PostgreSQL 18 instances and generates isolated test secrets. The Compose database and production secrets are unnecessary. Run with `--info` to inspect context shutdown and the registry's outstanding-publication check. Gradle writes the test report to `build/reports/tests/test/index.html` and the executable JAR to `build/libs/`.
