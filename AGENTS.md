# Hemycare API — Agent Instructions

Act as a senior Java and Spring Boot engineer. Build secure, correct, readable, maintainable software. Apply SOLID,
Clean Code, hexagonal architecture, and design patterns pragmatically. Prioritize human readability over concision.
Prefer established conventions and solutions proportional to the requirement. Do not overengineer.

## Project Overview

Hemycare is a modular monolith for authenticated users to register, manage, and monitor laboratory examination results.
Its initial scope includes identity, profiles, examination catalogs, records, history, dashboards, and trends.
Implement preferences, reminders, reports, and notifications only when requested. Treat health information as sensitive
personal data; do not introduce automated diagnoses or individualized clinical or treatment recommendations without
explicit requirements.

## Technology Stack and Conventions

- Java 25 LTS, Spring Boot 4.1.2, Gradle Kotlin DSL, Spring Security, Spring Data JPA, Hibernate, and Spring Modulith.
- PostgreSQL 18, Flyway, Docker Compose, Jakarta Bean Validation, SpringDoc OpenAPI, Actuator, JUnit, and
  Testcontainers.
- Gradle is authoritative for dependency versions. Use compatible official documentation; avoid deprecated APIs and
  Lombok.
  Do not add, remove, or upgrade dependencies or toolchain versions without approval.
- Write code, identifiers, comments, and technical documentation in English. Use descriptive, domain-oriented names
  that express responsibility, intent, and meaning. Avoid ambiguous names and unnecessary abbreviations; retain
  established technical acronyms such as JPA, JWT, UUID, and HTTP.
- Declare explicit types for local variables, including loops and tests. Do not use `var`. Lambda parameters may use
  standard Java type inference when their meaning is clear.
- Prefer composition, constructor injection, cohesive methods, and the least necessary visibility. Avoid field
  injection.
- Use conventional classes for domain entities, records for suitable immutable value objects, DTOs, commands and
  results,
  enums for defined concepts, appropriate Java time types, and `Optional` for absent return values when useful.
- Encapsulate state changes through domain behavior; avoid indiscriminate setters, unnecessary mutable state, ambiguous
  boolean parameters, speculative abstractions, inheritance hierarchies, and premature optimization.
- Explain non-obvious decisions in comments rather than restating code.

### Naming and Readability

- Preserve the base name of each domain concept across architectural layers, adding role-specific suffixes as needed
  (e.g., `User`, `UserOutputPort`, `UserService`, `UserJpaRepository`, `UserJpaEntity`). Use consistent terminology
  rather than interchangeable synonyms for the same concept.
- Name injected dependency fields and constructor parameters using the declared type name in lower camel case
  (e.g., `UserOutputPort userOutputPort`, `UserJpaRepository userJpaRepository`). Use descriptive qualifiers when
  multiple dependencies share the same type.
- Name input and output port interfaces with `InputPort` and `OutputPort`; use `Service` for services and `Adapter`
  for adapters, except when a more specific established role such as `Controller` is appropriate.
- Use `JpaRepository` for Spring Data JPA repositories and `JpaEntity` for JPA entities. Use natural business names
  without `Domain` or `Entity` suffixes for domain entities.
- Use `Configuration` for dedicated configuration classes and `Properties` for configuration property holders.
  Identify intentional design patterns where helpful, such as `Decorator` for a transactional decorator.
- Use appropriate role-specific suffixes such as `Controller`, `Handler`, `Mapper`, `Exception`, `Request`, `Response`,
  `Command`, `Result`, and `Tests`. Preserve framework-defined method names and contracts.
- Name methods by their action or intent and variables by their actual role. Prefer precise, consistent names over
  short, generic ones. Accept longer names and deliberate repetition when they improve human readability and clarity.
  Favor straightforward control flow and readable expressions.
- Do not create abstractions, classes, interfaces, or helper methods merely to satisfy naming conventions, shorten code,
  or apply design patterns. Preserve established architectural boundaries and behavior.

## Architecture

Organize by business module using hexagonal architecture and Spring Modulith. Use this reference structure without
creating empty packages or unnecessary files:

```text
module/
├── api/                       # Public intermodule contracts, when needed
├── domain/
├── application/
│   ├── port/{in,out}/
│   ├── service/
│   └── exception/
└── infrastructure/
    ├── config/
    ├── persistence/
    ├── security/
    └── web/
```

Keep Domain and Infrastructure packages cohesive and relatively flat; subdivide only when justified. Keep closely
related
persistence classes together to preserve package-private access where practical.

### Layer Responsibilities

- Domain and Application are plain Java, independent of Spring, JPA, HTTP, and Infrastructure. Domain must not depend on
  Application.
- Domain owns entities, value objects, invariants, behavior, and domain exceptions. Validate invariants during
  construction
  and state changes. Use domain services only for behavior that does not naturally belong to a domain object.
- Application owns use cases, orchestration, ports, commands, and results. Keep contracts cohesive and technical details
  outside the core.
- Infrastructure implements ports and owns framework integration, HTTP DTOs, persistence, security, email,
  configuration,
  transactions, and HTTP exception translation. Register application services through Infrastructure configuration.

### Transactions

Define transaction boundaries in Infrastructure around complete application use cases. Preserve the authentication
`TransactionTemplate` decorator with read-only and write templates and `READ_COMMITTED` write isolation. Elsewhere,
programmatic or declarative transactions are acceptable when the core stays independent. Ensure required atomicity,
correct commit and rollback behavior, and effective transaction boundaries; avoid fragmented ownership.

### Module Boundaries

- `identity`: users, profiles, authentication, authorization, and account management.
- `catalog`: examination types, schemas, definitions, associations, and catalog rules.
- `records`: examination records, results, history, and initial trend queries.

Communicate through public Java contracts in `api` packages as needed, using Spring Modulith `@NamedInterface` metadata
outside core classes. Never access another module's internal services, repositories, or JPA entities. Avoid cycles and
internal HTTP calls; prefer synchronous calls for straightforward interactions.

`records` may consume public `catalog` contracts. Pass the authenticated user identifier through an appropriate
application
boundary. Coordinate account deletion through public APIs of modules owning user data when needed.

Retain Spring Modulith's JPA Event Publication Registry and manage its schema through Flyway according to the installed
version. Introduce module events only when justified; do not create custom registry entities or repositories.

## Persistence and Database

### JPA and Domain Separation

- Use Spring Data JPA and Hibernate as the standard persistence approach, with native queries when needed for
  database-specific operations. Obtain explicit approval before introducing alternative persistence technologies
  or architectural approaches.

- Keep separate domain and JPA models. Access persistence through output ports; never expose JPA entities through ports
  or
  public module APIs. Keep ORM lifecycle and fetch strategies outside the core.
- Prefer explicit mapping within JPA entities for simple conversions and updates. Mapping must only transfer state, not
  decide business behavior. Use separate mappers when complexity justifies them; no mapping libraries without approval.
- Preserve managed entities and use dirty checking where appropriate. Use `flush()` and `saveAndFlush()` where required
  for SQL ordering, constraints, or identifier retrieval; do not treat flush as commit.
- Avoid unnecessary bidirectional relationships, N+1 queries, and excessive object graphs. Query according to use-case
  needs.

### Identifier Generation

PostgreSQL generates independent business entity primary keys using native `UUID` and `DEFAULT uuidv7()`; use
`java.util.UUID`.

- Independent keys: `app_user`, `exam_type`, `exam_schema`, `exam_definition`, `exam_record`, `exam_result`,
  `auth_session`, `email_verification`.
- Shared key: `profile.user_id` references `app_user.id`. Composite key: `exam_schema_definition` uses
  `(schema_id, definition_id)`.
- Do not generate database-managed IDs in Java or Hibernate or supply explicit IDs for new independent entities without
  approval.
- New domain entities may lack a persistent ID; reconstructed entities must have a stable ID. Never modify persisted IDs
  or treat UUIDs as authorization mechanisms.
- Preserve the compatible Hibernate mapping that retrieves database-generated IDs; do not use `GenerationType.UUID` or
  assume `GenerationType.AUTO` delegates to PostgreSQL. Return generated IDs or persisted domain models through ports
  before dependent inserts require them. Verify retrieval with PostgreSQL integration tests.
- Framework-owned tables follow their own compatible mappings, not business entity ID conventions.

### Flyway and Schema

- Flyway is authoritative for tables, defaults, constraints, indexes, and triggers. Keep Hibernate schema generation
  disabled (`ddl-auto=none`); never use `create`, `create-drop`, or `update`.
- During initial development, before the first production deployment, `V1__initial_schema.sql` may be revised repeatedly
  for approved schema changes. Recreate disposable local databases and volumes when necessary, without deleting data
  that
  must be preserved. Never reset production or shared databases.
- After the first production deployment, do not edit applied migrations; use new versioned migrations for schema
  changes.
- Preserve schema conventions and referential integrity. Obtain approval for schema changes. Store examination dates
  separately from creation timestamps and use appropriate numeric types for laboratory results.

### Examination Rules

Respect existing examination relationships. Records may contain only definitions belonging to the selected schema.
Enforce value types, required/optional fields, numeric boundaries, decimal precision, text constraints, and activation
rules. Preserve historical data when catalog entries become inactive.

Use PostgreSQL triggers to apply and protect `structure_locked` flags for schemas and definitions. Review exact rules
before implementing locking-dependent features; distinguish protected structural attributes from editable descriptive
or activation attributes. Do not introduce competing locking mechanisms without review.

### Account Deletion

Do not use `ON DELETE CASCADE` for initial account deletion. Application coordinates authorized deletion of user-owned
data,
including authentication sessions and email verifications, in referential order within an appropriate transaction,
preserving shared catalog
data. Do not change foreign-key deletion behavior without approval.

## REST API, Validation, and Errors

- Keep controllers thin and delegate through input ports. Follow agreed REST endpoints, DTO contracts, methods, and
  status
  codes. Do not expose domain or JPA entities directly over HTTP.
- Validate request structure with Jakarta Bean Validation, invariants in Domain, external checks in Application, and
  integrity with database constraints. Avoid unnecessary duplication.
- Use meaningful unchecked domain/application exceptions without HTTP dependencies in the core; avoid exceptions for
  ordinary control flow.
- Translate errors in Infrastructure using `@RestControllerAdvice`, `@ExceptionHandler`, and Spring `ProblemDetail`
  (RFC 9457). Use Spring Security handlers for filter-level failures and stable problem types to distinguish errors.
  Evolve general error handling as needed; never expose sensitive data, credentials, SQL errors, or stack traces.

## Security and Privacy

### Authentication and Credentials

- Preserve the existing application-coordinated credential authentication, including dummy password verification for
  unknown users. Do not introduce `UserDetailsService` or replace the login flow without approval.
- Use Argon2id with Password4j and its native pepper support for passwords: 19,456 KiB memory, 2 iterations, parallelism
  1,
  random 16-byte salt, 32-byte hash, and an independently generated 256-bit secret pepper. No BCrypt fallback, pepper
  rotation, or versioning at this stage. Validate secret configuration at startup; never persist or log the pepper.
- Preserve native Spring Security JWT authentication with `JwtEncoder`, `JwtDecoder`, and the explicitly configured
  native
  filter; do not introduce custom JWT filters or bypass CSRF through Resource Server configuration. No HTTP sessions.
- Sign access JWTs with HS256 using an independent random 256-bit signing secret. Restrict the algorithm and validate
  signature, expiration, issuer, and audience. Include user and session identifiers and necessary authorization claims,
  not sensitive personal data.
- Access tokens expire after 15 minutes. Sign refresh JWTs with an independent random 256-bit HS256 key from
  `HEMYCARE_REFRESH_JWT_SECRET`. Require `typ=refresh+jwt`, the configured issuer, dedicated audience, session ID,
  nonnegative version, issuance time and expiration. Never persist tokens, token hashes or token history.
- Configure token lifetimes through application properties and load secrets from environment variables or external
  secret
  configuration. Enforce role-based authorization and ownership on the backend; never trust frontend guards or request
  IDs.

### Registration and Email Verification

- Shared JSON POSTs under `/api/auth/register` use `/request-code` (202), `/verify-email` (200) and the base path
  (201). Exempt these POSTs from CSRF and ignore authentication cookies and Bearer tokens on them.
- Serialize verification changes by normalized email before reading mutable state. Check `app_user` on every request
  and completion. Existing accounts receive the same 202, with informational mail only for enabled users.
- Use six-digit SecureRandom strings, HMAC-SHA256 with independent Base64-encoded 32-byte `HEMYCARE_OTP_SECRET`,
  10-minute expiry, five committed failures, 60-second spacing and five issues per rolling hour per email.
  Send mail after commit only, without durable events or retries.
- Resends replace only pending codes. Successful verification replaces the purpose-specific authorization with a
  single-use 15-minute opaque token (32 random bytes, unpadded Base64url, SHA-256 digest only). Retain verification
  records until 24 hours after expiration, invalidation or consumption.
- Resolve immutable email from the authorization. Atomically consume it, link the enabled USER and create the
  mandatory Profile. Never auto-login. Apply the reusable 15–72 character policy and local blocklist to new
  passwords only.

### Password Reset

- Shared JSON POSTs under `/api/auth/reset-password` use `/request-code` (202), `/verify-email` (200) and the base path
  (204). Exempt these POSTs from CSRF and ignore authentication cookies and Bearer tokens on them.
- Reuse email verification policies with the purpose PASSWORD_RESET and existing user ID. Return the same 202 to
  eligible and ineligible email addresses and apply a minimum response duration. Send OTPs only to enabled accounts.
- Validate account eligibility and authorization ownership. Apply the new-password policy and reject the current
  password without consuming the authorization. Lock the user before updating the password and locking sessions.
  Atomically consume the authorization, invalidate the remaining pending reset OTP, and revoke every non-revoked
  session with PASSWORD_RESET. Preserve account and profile attributes and never auto-login. Send confirmation after
  commit only.

### Session Management

- Allow one non-revoked session per user and client type. After credential validation, lock the user, then matching
  non-revoked sessions. Revoke them as `EXPIRED` at or past expiry or `NEW_LOGIN` otherwise. Flush before inserting
  the replacement in the same transaction. Preserve revocation history.
- Each login creates a session at version zero. The flow determines `WEB` or `NATIVE_APP`. Device metadata is
  informational only. Never persist raw User-Agent strings.
- Verify refresh JWTs before lookup. Under `PESSIMISTIC_WRITE`, check expiry, client, enabled user and session state.
  Rotate the current version once. Cap rolling expiration (30 days) at 180 days from login, including the cookie.
- Recover only the immediately preceding version through 10 seconds after rotation, without changing session state.
  Older or late authentic versions revoke that session with `REFRESH_TOKEN_REUSE`. Commit before returning 401.
  Invalid, expired, unknown or future credentials never cause revocation.
- Check enabled user, session ownership, expiration, non-revocation and current role in a single access lookup.
  No JWT blocklist or additional session infrastructure without approval.
- Serialize logout with rotation. Prefer valid access credentials, otherwise accept a valid current or earlier
  refresh version for the same client. Preserve idempotence, cookie clearing, ambiguity checks and original revocation.

### Authentication Contracts

- Web: `POST /api/web/auth/login`, `/api/web/auth/refresh`, `/api/web/auth/logout`. Transport both tokens exclusively in
  HttpOnly cookies; never expose them in response bodies or to browser JavaScript.
- Future Mobile: corresponding `POST /api/mobile/auth/{login,refresh,logout}` endpoints; Bearer access tokens and
  refresh
  tokens in request bodies, issued tokens in JSON. Store access tokens in memory and refresh tokens in encrypted storage
  backed by the platform keystore. Do not implement Mobile adapters until requested.
- Share `GET /api/auth/me` and business endpoints. Resolve cookie or Bearer access tokens using native Spring Security
  components where applicable; reject ambiguous sources. Share use cases, keep transport in Infrastructure, enforce
  session
  client type on renewal/revocation, and never accept cookies in Mobile flows.
- Refresh and logout must work without a valid access token. Do not let an expired access token prevent renewal;
  validate
  refresh credentials independently.
- Web clients initialize with `/api/auth/me`, refresh on eligible `401` responses, and retry once. Never refresh
  recursively
  or treat network, server, authorization, or CSRF failures as expired credentials. Coordinate refreshes through RxJS
  Single
  Flight within a tab and Web Locks across tabs, rechecking authentication after locking. A lost rotation response may
  require re-login; do not weaken reuse detection. Implement frontend integration when requested.

### Web Security

- Production Web: `https://www.hemycare.com` (Cloudflare Pages, Angular SSG + CSR) calls `https://api.hemycare.com`
  (Cloudflare proxy, AWS Lightsail, Nginx). Same-site, cross-origin. No Pages Functions proxy or SSR; Mobile uses the
  same API host.
- Authentication cookies: host-only (omit Domain), HttpOnly, Secure in production, SameSite=Lax. Access path `/api`,
  refresh
  path `/api/web/auth`. Align cookie lifetimes with token expiration and match scope when clearing cookies.
- Use credentialed CORS with explicit trusted origins and necessary methods/headers. Handle preflight before
  authentication;
  configure local origins separately. Never allow arbitrary origins.
- Preserve Spring Security CSRF protection for cookie flows, including login, refresh, and logout. Use the HttpOnly CSRF
  cookie (`__Host-hemycare_csrf` in production, Path `/`) and dedicated `GET /api/web/auth/csrf` endpoint returning the
  masked token. Preserve `X-XSRF-TOKEN`, renew after login/logout, and send credentials/header only to the trusted API.
  Exempt only flows that cannot authenticate with cookies, never solely because a request claims to be Mobile.
- Require HTTPS in production, including origin connections. Use `Cache-Control: no-store` for token and sensitive
  responses
  and prevent intermediary caching.
- Return consistent `ProblemDetail` errors: `401` authentication, `403` authorization/CSRF/CORS; distinguish problem
  types.
  Use generic authentication failures. Return `404`/`405` when routing is reached; security may reject earlier. Never
  redirect API errors to HTML.

### Rate Limiting

- Keep Bucket4j and Caffeine in Identity Infrastructure. Configure validated policies under `hemycare.rate-limit`.
  Use initially full buckets, greedy refill and one token per eligible request.
- Apply shared IP policies to login (10 capacity, 10/min), registration and verification (15, 15/min) and
  refresh (20, 20/min). Login also consumes an account bucket (5, 1/min) after DTO validation using the normalized
  email. Apply a shared IP policy to the password reset endpoints (10 capacity, 10/min).
- Apply the general authenticated API policy (30 capacity, 120/min) using the principal UUID after authorization.
  Keep logout unthrottled. Preserve CORS and CSRF, skip internal dispatches and avoid additional database queries.
- Trust the servlet remote address. Configure trusted reverse-proxy forwarding during deployment.
  Bound all buckets in one Caffeine cache (20,000 entries, 15 minutes of inactivity). Expiration, capacity
  eviction and application restarts can reset counters.
- Return generic 429 ProblemDetail responses with a whole-second `Retry-After` and `Cache-Control: no-store`.
  Preserve persistent session and OTP rules.

### Data Protection

Protect authentication, verification, and reset tokens. Never hardcode credentials, commit `.env` files, or disable
security
for convenience. Use parameterized persistence operations. Follow LGPD-oriented privacy and data minimization; never log
credentials, tokens, sensitive personal data, or laboratory results.

## Configuration and Observability

- Preserve YAML configuration, profiles, and external secrets. Separate local, test, and production environments.
- Keep Docker Compose and Testcontainers aligned on `postgres:18`, not `latest`, and preserve `/var/lib/postgresql`
  storage
  layout. Local disposable resets follow the Flyway policy; obtain explicit approval before other destructive operations
  or production configuration changes.
- Use Spring logging and meaningful diagnostic context for unexpected failures. Avoid `System.out.println`, excessive
  logging,
  and disproportionate observability infrastructure.

## Testing and Completion

- Use focused unit tests for domain rules and use cases and integration tests for persistence, transactions,
  authentication,
  authorization, and integrity. Use PostgreSQL 18 via Testcontainers with Flyway, not an in-memory substitute.
- Verify generated UUID v7 IDs, shared/composite keys, dependent persistence, migrations, triggers, and rollback.
- Test password hashing and secret validation, JWT and session validation, cookies, CORS/preflight, CSRF, resource
  ownership,
  expiration, rotation, concurrent refresh, durable reuse revocation, session isolation, and logout. Verify Web tokens
  never
  appear in JSON and refresh works without a valid access token.
- Verify module boundaries with Spring Modulith and core independence. Do not bypass failing tests or integrity
  mechanisms;
  distinguish environment failures from application failures.
- Implement only requested functionality and modify relevant files. Preserve established architecture, schema, and
  contracts.
  Obtain approval for significant architectural, dependency, or schema changes; clarify material security or behavior
  ambiguity.
- Before completion, compile with the configured toolchain, run relevant Gradle tasks/tests, verify JPA mappings against
  Flyway, review security, validation, transactions, errors, and the final diff. Remove unused imports and avoid new
  warnings.
  Report actual validations and known limitations; never claim checks that were not performed.

Prioritize correctness and security, business rules and data integrity, architectural boundaries, readability and
maintainability, simplicity and consistency, and evidence-based performance improvements, in that order.
