# Changelog

<!-- One section per release, newest first, headed `## <version>` exactly: the Release workflow (release.yml) takes
     the section as the GitHub release's notes, and stops if it is missing. Write it for users: what changed for them,
     and whether they need to do anything. Links are absolute, so they work on the release page too. Merge the section
     in a pull request before release:prepare, so the tag holds it. -->

All notable changes. All modules share one version. Versions do not follow semantic versioning: a release that
breaks anything says so here, and the migration guide has a section for it.

## 3.3.0

Released 2026-12-23. Built on safe-buffers 0.3.0, with post-quantum TLS that also offers ML-KEM-1024. The secrets
client's own API, configuration and exceptions are unchanged. safe-buffers' API comes with the client
(`requires transitive`), and its 0.2.0 and 0.3.0 break parts of it, so an application that pins safe-buffers, or
uses it directly, has something to do: see
[Migrating from 3.2](https://github.com/descoped/secrets-client-project/blob/master/docs/migrating.md#migrating-from-32-to-33).

### Changed

- Built and tested on safe-buffers 0.3.0 (was 0.1.0). Pin that version if another library in your application uses
  safe-buffers too. Its 0.2.0 and 0.3.0 add new enum constants and change some messages
  ([safe-buffers' CHANGELOG](https://github.com/descoped/safe-buffers-project/blob/main/CHANGELOG.md)).
- When OpenSSL is first loaded, usually as the first client with an https endpoint is created, safe-buffers proves
  with self-tests what the platform's OpenSSL can do and logs it once at INFO. A platform without TLS fails when the
  client is created, and an operation whose algorithm is missing is refused before it starts, with a
  `SafeBuffersException`.
- TLS 1.3 offers the hybrid post-quantum SecP384r1MLKEM1024 after X25519MLKEM768, on OpenSSL 3.5 or later.
- [Protocols](https://github.com/descoped/secrets-client-project/blob/master/docs/protocols.md#settings) lists the
  TLS settings as they are: the TLS 1.3 suites and TLS 1.2 ciphers with 256-bit keys first (as in safe-buffers
  0.1.0 too), and the key exchange groups.

## 3.2.0

Released 2026-12-09. Guarded memory, TLS and SHA-256/HMAC-SHA256 moved out of the API module into
[safe-buffers](https://github.com/descoped/safe-buffers-project), a library of their own that the API module requires. They
work as before; their package, the JVM flag, their configuration keys and their exception changed. A breaking
release: see
[Migrating from 3.1](https://github.com/descoped/secrets-client-project/blob/master/docs/migrating.md#migrating-from-31-to-32).

### Changed

- Built and tested on safe-buffers 0.1.0. Pin that version if another library in your application uses safe-buffers
  too ([safe-buffers, and other libraries that use it](https://github.com/descoped/secrets-client-project/blob/master/docs/getting-started.md#safe-buffers-and-other-libraries-that-use-it)).
- `Secret` and `SecretMemory` are `io.descoped.safe.Secret` and `io.descoped.safe.SecretMemory`, from
  `io.descoped.safe:safe-buffers`. The API module requires it transitively, so an application that requires
  `io.descoped.secrets.api` reads them and gets the jar with the API.
- Native access is for safe-buffers' module, the only one that makes native calls:
  `--enable-native-access=io.descoped.safe` (still `ALL-UNNAMED` on the class path).
- The guarded-memory configuration keys are `safe.memory.guard` and `safe.memory.lock` (were `secrets.memory.guard`
  and `secrets.memory.lock`), with the same values and defaults. The old names are ignored, so rename them: a test
  with `secrets.memory.guard=off` would get guarded memory, and a container with `secrets.memory.lock=preferred` and a
  low locked-memory limit would fail with "Cannot lock".
- Failures of guarded memory and OpenSSL are `io.descoped.safe.SafeBuffersException`, from every provider: no native
  access, an unsupported platform, memory that cannot be locked, OpenSSL 3 missing, and invalid UTF-8 in `withChars`.
  Every other failure is a `SecretManagerException` as before, and so is a CA file (`secrets.tls.ca-file`) that cannot
  be read.

### Removed

- `secrets-test-support`, never published: the canary heap-dump harness is `io.descoped.safe:safe-buffers-test-support`.
- The API module's qualified exports `io.descoped.secrets.api.tls` and `io.descoped.secrets.api.crypto`: TLS and
  SHA-256 are safe-buffers' public `io.descoped.safe.tls` and `io.descoped.safe.crypto`.

## 3.1.0

Released 2026-12-03. 3.1 keeps secrets, and the tokens and keys that grant access to them, off the Java heap: in
guarded native memory, over TLS too, proven by heap-dump tests for every path. A breaking release: see
[Migrating from 3.0](https://github.com/descoped/secrets-client-project/blob/master/docs/migrating.md#migrating-from-30-to-31)
and [the security model](https://github.com/descoped/secrets-client-project/blob/master/docs/security.md).

### Added

- `SecretMemory` and `Secret`: secret values in guarded off-heap memory (Foreign Function & Memory API), with guard
  pages, `mlock`, no access outside a callback, and on Linux no core dumps, nothing in a forked child, and
  `memfd_secret` memory (removed from the kernel's direct map) where the kernel offers it. Needs
  `--enable-native-access=io.descoped.secrets.api`. Configuration `secrets.memory.guard` and `secrets.memory.lock`.
- `SecretManagerClient.read(name)`/`read(name, version)` return a `Secret`, and `addVersion(name, Secret)` writes
  one. Closing the client closes the secrets it returned.
- safe-configuration reads, parses, holds and writes in guarded memory: no value is on the Java heap unless the caller
  makes a heap copy, proven by a canary heap-dump test.
- Google Secret Manager on guarded memory, with the library's own HTTP/1.1 client, JSON reader and Base64, and TLS through the
  system's OpenSSL 3 (FFM) instead of the JDK's `SSLEngine`, which copies plaintext through heap arrays: values, the
  access token and the refresh token are never on the Java heap, over TLS too (proven by canary tests over HTTP and
  TLS). TLS 1.3 or 1.2, AES-GCM or ChaCha20-Poly1305 with ECDHE, the certificate verified against the system's roots
  or `secrets.tls.ca-file`, and the host name or IP address. Needs OpenSSL 3 (`libssl.so.3`; `brew install
  openssl@3` on macOS); `javax.net.ssl.trustStore` does not apply. Credentials: an `authorized_user` file (`gcloud auth application-default
  login`), `GOOGLE_APPLICATION_CREDENTIALS`, gcloud's file, or the metadata server; `secrets.credentials=metadata`
  for the metadata server only. New keys `secrets.credentials`, `secrets.credentials-path`, `secrets.token-endpoint`,
  `secrets.metadata-endpoint`. Verified against real Google Cloud: with `authorized_user` credentials, and on Cloud
  Run (second-generation) with the metadata server and locked guarded memory.
- `SecretMemory.read(channel, maxLength)`: reads a channel to its end into guarded memory. On `memfd_secret` memory
  it goes through a small guarded buffer of ordinary pages. The kernel cannot pin `memfd_secret` pages, so a read from
  a FUSE or virtiofs file, such as Cloud Run's secret volumes, or with direct I/O failed with `EFAULT`. Every
  provider reads its files this way.
- Provider `mounted` (`secrets-provider-mounted`): read-only, for secrets the platform mounts as files (Cloud Run
  secret volumes, Kubernetes secret volumes, the Secrets Store CSI driver on GKE and EKS). Each `read` reads the file
  into guarded memory with a `FileChannel`, never cached, so rotated values are seen; no network code and no
  credential in the process. Names are paths under `secrets.mounted.directory`; links may not lead outside it.
  Proven by a canary heap-dump test, and verified on Cloud Run with a Secret Manager secret volume.
- Provider `aws-secrets-manager` (`secrets-provider-aws-secrets-manager`): AWS Secrets Manager through its JSON API,
  signed with SigV4, with no AWS SDK and no dependency but the API. The secret access key, the session token and the
  values stay in guarded memory: requests are built and signed there, with SHA-256 and HMAC-SHA256 through OpenSSL's
  libcrypto (the JDK's `Mac` copies its key to the heap), and TLS through OpenSSL. Reads by the current version,
  version ID or staging label; `addVersion` creates the secret if needed (`secrets.kms-key-id`,
  `secrets.replica-regions`). Credentials from the shared credentials file (`secrets.credentials-path`,
  `secrets.aws-profile`), the container credentials endpoint (ECS task role, EKS Pod Identity) or EC2 instance
  metadata (IMDSv2 only), chosen by `secrets.credentials` or a default chain; tokens and keys on the way stay in
  guarded memory. Keys in environment variables are refused unless `secrets.credentials=environment`, since the JVM
  holds its environment on the heap. Proven by canary heap-dump tests over http and TLS, for every credential source,
  against a fake that checks every signature. Verified against real AWS: on ECS Fargate with the task role, and on
  EC2 with the instance profile (IMDSv2), both arm64. Fargate blocks `memfd_secret`, so there guarded memory uses
  locked anonymous pages.
- [The security model](https://github.com/descoped/secrets-client-project/blob/master/docs/security.md): what is
  protected and where protection ends, the credentials each provider accepts and refuses, what the platform must
  provide, the platforms verified, and what the canary tests prove.
- Nullness for Kotlin: the API is `@NullMarked` ([JSpecify](https://jspecify.dev)), with `@Nullable` only where
  `null` is allowed (the version to read, `SecretNotFoundException.secretVersion()`, a cause), so Kotlin sees
  non-null types. Annotations only: nothing changes for Java callers. JSpecify is optional and `requires static`:
  users get no extra jar.

### Changed

- Java 25 or later (was 17).
- `SecretManagerClient` reads and writes only `Secret`s: `read(name)`, `read(name, version)` and
  `addVersion(name, Secret)` are what is left besides `close()` and `create`. A provider implements `read(String,
  String)` and `addVersion(String, Secret)`. See
  [Migrating from 3.0](https://github.com/descoped/secrets-client-project/blob/master/docs/migrating.md#migrating-from-30-to-31).
- safe-configuration needs native access: `SecretManagerClient.create` fails without
  `--enable-native-access=io.descoped.secrets.api` (`ALL-UNNAMED` on the class path) unless
  `secrets.memory.guard=off`. Every provider needs it.
- safe-configuration is for local development and tests, not for production.
- Google Secret Manager: service-account keys are refused, and `secrets.service-account-key-path` is an error (signing
  with a key would put it on the Java heap); use the metadata server, or an `authorized_user` file for development.
  The provider needs native access to start.
- Google Secret Manager: `secrets.connect-timeout` and `secrets.request-timeout` include the host name lookup and are
  at most one hour.
- Closing a client inside a callback of a secret it returned throws `IllegalStateException`; a later `close()` wipes.
- Linux or macOS only, on x86_64 or aarch64: elsewhere, including Windows, a client refuses to start unless
  `secrets.memory.guard=off`.
- A token with a control character (such as a line break) is refused before it is sent, so it cannot inject a header.
- service-provider-api 3.1.1.

### Removed

- `readBytes`, `readChars`, `readString`, and `addVersion` with a `byte[]`, `char[]` or `String`: they put values on the
  Java heap. Use `read` with `Secret.withBytes`/`withChars`, and `SecretMemory.fromBytes`/`fromChars` to write.
- The dynamic-configuration provider (`secrets-provider-dynamic-configuration`): it held values as strings, which
  cannot be kept off the heap. Use safe-configuration for a local file, or `mounted` for a directory of secret files.
- google-auth (with google-http-client, Guava, Gson) and Jackson from the Google provider: it depends on the API
  module only.

## 3.0.0

Released 2026-11-17. A breaking release: the four module repositories are now one, and every module is revised. The
Maven coordinates are unchanged. See
[Migrating from 2.x](https://github.com/descoped/secrets-client-project/blob/master/docs/migrating.md).

### Changed

- Java 17 or later (was 11). Every module is a named JPMS module with a new name, `io.descoped.secrets.api` and
  `io.descoped.secrets.provider.{safe,dynamic,google}`, and the provider packages are renamed to match.
- One contract for every provider: a missing secret or version is `SecretNotFoundException`, any other failure
  `SecretManagerException`, a read-only provider throws `UnsupportedOperationException` from `addVersion`, a closed
  client throws `IllegalStateException`. Messages never contain a value.
- Arrays returned by a client are new arrays the caller owns; arrays passed in are copied.
- `service-provider-api` 3.x: providers are named with `@ProviderName`.
- dynamic-configuration provider: renamed `dynamic-configuration` (was `dynamic-secret-configuration`), read-only, on
  dynamic-configuration 3.x, reading a properties file, a directory of secret files and inline values.
- Google provider: Application Default Credentials when `secrets.service-account-key-path` is not set (was Compute
  Engine only); the key file must be a service-account key, and other credential files (such as
  `external_account`) are refused. New secrets get automatic replication unless `secrets.replication-locations` is
  set (was always `europe-north1`). Jackson 3.
- Provider implementation classes are package-private; only the initializers are public.

### Added

- `secrets-client-bom`.
- `readChars`, decoding UTF-8 into an array that is wiped on every intermediate step; replaces
  `safeCharArrayAsUTF8`.
- Google provider: `secrets.endpoint`, `secrets.connect-timeout`, `secrets.request-timeout`,
  `secrets.replication-locations`; CRC32C checksums on values in both directions.
- Documentation in `docs/`.

### Fixed

- safe-configuration: `addVersion` rewrote the file with `java.util.Properties` escapes, corrupting every value that
  held `=`, `:`, `#`, `!` or non-Latin-1 characters on the next read. It now keeps the file's own format, replaces the
  file atomically, and makes it readable by its owner only.
- safe-configuration: returned its internal arrays, kept the caller's arrays, and was not thread-safe.
- dynamic-configuration: `addVersion` wrote Base64 to the file, which then read back as the Base64 text; without a
  file, the whole configuration (including `secrets.provider`) became readable as secrets.
- `readString` of a missing secret threw `NullPointerException`.
- `safeCharArrayAsUTF8` left the decoded value in an internal buffer.
- Google provider: the access token was never refreshed, so every call failed after about an hour; secret names went
  unvalidated into the request URL; there were no timeouts; error messages included the response body.
- A provider module on the module path was not found unless the application required it (the API module now
  declares `uses`).

### Removed

- Apache HttpClient 4, httpcore and commons-codec from the Google provider's dependencies (unused by google-auth).
