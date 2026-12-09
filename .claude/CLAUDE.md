# CLAUDE.md

Guidance for Claude Code in this repository.

## What this is

The Descoped secrets client: `SecretManagerClient`, a provider based API for reading and writing secrets, and its
providers. One Maven reactor, group `io.descoped.secrets`, owned by Descoped. `README.md` is the short
introduction (what it is, how it works, working with the code); `docs/` is the user documentation, which the site at
https://ssc.descoped.io publishes (`site/`). `README.md` and `docs/` must stay true when behaviour changes.
Maintainer documents (`RELEASING.md`, `SECURITY.md`) stay at the root, out of the site.

| Module | JPMS module | Role |
|---|---|---|
| `secrets-client-project` (root) | n/a | parent and aggregator |
| `secrets-client-bom` | n/a | BOM of the modules below |
| `secrets-client-api` | `io.descoped.secrets.api` | `SecretManagerClient`, `SecretManagerClientInitializer` (the provider service, on `io.descoped.spi:service-provider-api`), and for the network providers HTTP/1.1, JSON and Base64 on guarded memory (`io.descoped.secrets.api.http`, a qualified export); `requires transitive io.descoped.safe` (safe-buffers: `Secret`, `SecretMemory`, TLS, SHA-256) |
| `secrets-provider-safe-configuration` | `io.descoped.secrets.provider.safe` | local `key=value` file, for development and tests; read, parsed, held and written in guarded memory |
| `secrets-provider-google-secret-manager` | `io.descoped.secrets.provider.google` | Google Secret Manager REST API on guarded memory, through the API module's HTTP and safe-buffers' TLS; tokens from an `authorized_user` file or the metadata server; no dependency but the API |
| `secrets-provider-mounted` | `io.descoped.secrets.provider.mounted` | read-only: secrets the platform mounts as files (Cloud Run, Kubernetes, Secrets Store CSI), read into guarded memory on every read; no network, no credential |
| `secrets-provider-aws-secrets-manager` | `io.descoped.secrets.provider.aws` | AWS Secrets Manager JSON API on guarded memory, signed with SigV4 (HMAC/SHA-256 through `io.descoped.safe.crypto`), through the API module's HTTP and safe-buffers' TLS; credentials from the shared credentials file; no dependency but the API |

Guarded memory, the OpenSSL binding, TLS (`io.descoped.safe.tls`), SHA-256/HMAC-SHA256 (`io.descoped.safe.crypto`)
and the canary heap-dump harness (`safe-buffers-test-support`) are in
[safe-buffers](https://github.com/descoped/safe-buffers-project) (`io.descoped.safe`, version in the root POM's
`safe-buffers.version`), extracted from this repository for 3.2.0. Changes to them are made there, not here (ask the
safe-buffers session); this repository makes no native call. safe-buffers states what it guarantees and what an
application must do itself (its `docs/compatibility.md`: semantic versioning from 0.1.0, a breaking change raises the
minor version while it is 0.x). This repository is such an application, and takes on that part for its users: each
release names in its `CHANGELOG.md` section the safe-buffers version it is built and tested on, a move to another one
happens only in a release and is documented (CHANGELOG, `docs/migrating.md`) when it changes anything for users, and
`docs/getting-started.md#safe-buffers-and-other-libraries-that-use-it` stays true: what the client guarantees, and
what the application owns (the version Maven picks, the shared locked-memory limit).

Until 2026-11 every module was a repository of its own; their histories were imported here with `git filter-repo`
(old tags prefixed with the module name, e.g. `secrets-client-api/2.0.3`). 3.0.0 (2026-11-17) is the first release
from this repository, with new module and package names, a revised API and revised providers; `CHANGELOG.md` and
`docs/migrating.md` describe the changes. The owner chooses each version number; it does not follow semantic
versioning. 3.1.0 follows 3.0.0 although it breaks the API and the providers' documented behaviour (the owner's
decision, 2026-12-03). So a release that breaks anything says so in its `CHANGELOG.md` section, and
`docs/migrating.md` has a section for moving to it.

## Invariants (never violate)

- **Java 25 baseline** (`java.version` 25 in the root POM, the same number in `.java-version`): every class file is
  Java 25 whatever JDK builds it. CI and the Claude workflow set up the JDK from `.java-version`, and the JPMS smoke
  test compiles with it. Change the baseline in both files together.
- **One reactor, one version.** Every module inherits the root POM and is released with it; modules depend on each
  other with `${project.version}`. Dependency versions are properties in the root POM, not `dependencyManagement`, so
  the BOM manages the secrets modules only.
- **JPMS.** Every module is a named module. A module whose exported API exposes another module's types `requires
  transitive` it. Providers are registered both with `provides` in `module-info.java` and in `META-INF/services`, so
  they work on the module path and the class path.
- **Secrets stay secret.** Secret values are never logged, never put in exception messages, `toString` or test
  output. A client takes and returns values only as a `Secret`; `read` returns a new one the caller owns, the client
  copies the one `addVersion` is given, and it wipes its own copies when it no longer needs them and on `close()`.
- **No secret on the Java heap (from 3.1).** Library code keeps secret values, and credentials that grant
  access to secrets (access and refresh tokens), only in guarded native memory (FFM, `java.lang.foreign`): never in a
  heap array, a `String` or a heap `ByteBuffer`, except the hand-over copy a caller asks for, wiped when its callback
  returns. No runtime dependency that holds them on the heap. A canary heap-dump test proves each read and write path.
  Network providers do TLS through the system's OpenSSL 3 (safe-buffers' `io.descoped.safe.tls`), never the JDK's
  `SSLEngine`, which copies plaintext through heap arrays; the providers' canary tests over TLS prove it.
- **One contract for every provider.** A missing secret, a closed client and a write the provider cannot do are
  reported the same way by every provider. Failures of guarded memory and OpenSSL are safe-buffers'
  `SafeBuffersException` everywhere; configuration the provider reads (a CA file, say) is a `SecretManagerException`.
- **Always the latest stable version** of every library, plugin and action. Pre-releases only on request. Old and
  outdated code and configuration is removed, not carried along.
- **Publishing.** Releases only on the owner's word ("release X.Y.Z" approves every step), to Maven Central, from
  master only, by the `Release` workflow (`release.yml`: signed with the organization's release signing subkey,
  published by the Portal itself), with `CHANGELOG.md`'s section for the version merged first; `ci.yml` never
  publishes to Central, and the `central` profile refuses a SNAPSHOT version or dependency. Only artifacts users need
  go to Central: every file counts against the namespace's monthly limit, so a module that is not a library (coverage,
  tests, samples) is never in the bundle, and checksums are only the required MD5 and SHA-1. SNAPSHOTs only from CI on
  master to maven.descoped.io (AWS CodeArtifact). Never add
  `<distributionManagement>`, and no AWS account ID or CodeArtifact endpoint in any public file (POM, workflow,
  deployed POM, CI log). Tags are `v<version>` from `v3.1.0` on; 3.0.0 and the modules' older tags
  (`secrets-client-api/2.0.3`) stay. How: [RELEASING.md](../RELEASING.md).
- **SonarCloud**: one project, `descoped_secrets-client-project`, for the whole reactor, with one JaCoCo report over
  every module (`secrets-coverage`, never published), so the providers' tests count for the API module's code.

## Testing

- JUnit 6. Tests must not touch fixed paths such as `/tmp/...`; use `@TempDir`.
- Guarded memory is safe-buffers' (`io.descoped.safe`), the only module that makes restricted calls: surefire runs
  with `--enable-native-access=io.descoped.safe` (root POM). Its own tests (guard pages, the memory, TLS, SHA-256)
  are in safe-buffers.
- **The canary gate.** Every path that reads or writes a secret (a provider's read, `addVersion`, token handling) has
  a `HeapCanary` test (`io.descoped.safe:safe-buffers-test-support`, test scope): a child JVM reads a random canary
  only through that path, uses it, and dumps its heap; the dump must hold no copy of the canary in any encoding
  (`assertClean`). A path is not done until its canary test passes. The harness proves itself in safe-buffers' tests.
- The Google Secret Manager tests run against `FakeGoogle`, a local server (http, or https with keytool-made
  certificates in `GoogleSecretManagerTlsTest`) that also serves the OAuth refresh-token grant and the metadata
  server's token. `GoogleSecretManagerLiveTest` calls Google only when `SECRETS_GOOGLE_TEST_PROJECT`
  is set; it is not run in CI.
- Each module's tests are a named module of their own, `<module>.test` (`src/test/java/module-info.java`), in package
  `<package>.test`. They require `io.descoped.secrets.api` and reach a provider only through
  `SecretManagerClient.create` and `ServiceLoader`, as an application does (the API module's `uses` resolves the
  provider module). A provider's test module also `requires` the provider, which exports nothing: IntelliJ puts on
  the module path only what the test module reaches, and a provider on the class path cannot use the API's qualified
  exports. The tests must pass in IntelliJ as well as in Maven. Never put tests in a module's own package (a split
  package) or test providers in `META-INF/services` (a named module ignores it).

## Maven Wrapper

- `./mvnw` pins Maven (`.mvn/wrapper/maven-wrapper.properties`, type `only-script`, so no jar in the repository) and
  checks the download against `distributionSha256Sum`. CI runs `./mvnw`. When Maven is bumped, by Renovate or by hand,
  set `distributionSha256Sum` to the SHA-256 of the new `apache-maven-<version>-bin.zip`, after checking that zip
  against the `.sha512` Maven publishes next to it. A stale checksum fails the build, it never skips the check.

## Commands

The `justfile` holds every regular task; `just` lists them. It uses `JAVA_HOME`, or on macOS finds the JDK of
`.java-version`, and every recipe that builds fails unless the JDK in use is that baseline.

```sh
just build                       # compile with -Xlint:all -Werror, tests (JUnit 6)
just check                       # what CI checks: build, Javadoc with doclint, the JPMS smoke test
just test <module> [pattern]     # one module (and what it needs), optionally some tests
just repeat <module> <pattern> [n]  # a test n times in a row, one result per run (flakiness)
just coverage [module]           # JaCoCo per module in <module>/target/site/jacoco, a summary of one
just smoke                       # JPMS smoke test: every provider on the module path and the class path; jdeps
just linux [modules] [tests]     # the tests on Linux in Docker, where memfd_secret is in use
just live-google                 # the Google live test (needs SECRETS_GOOGLE_TEST_PROJECT)
just live-aws                    # the AWS live test (SECRETS_AWS_TEST_REGION; _PROFILE, _CREDENTIALS as the test documents)
just checks|wait|review|sonar <pr>  # a pull request's checks, waiting for them, the Claude review, SonarCloud
just ci-log <run>                # the failing lines of a CI run
just release-prepare <v> <next>  # release, only on the owner's word: tag v<v>, push (RELEASING.md step 1)
just release-rollback            # undo a release-prepare that failed before it pushed
just release-central <v>         # the Release workflow signs and checks the tag's bundle and uploads it; the Portal publishes it (step 2)
just release-dry-run <v>         # the Release workflow's dry run from master: builds, signs and checks, uploads nothing
just central <v> [minutes]       # whether <v> is on Maven Central yet, waiting up to [minutes]
just release-github <v>          # the GitHub release from CHANGELOG.md (step 3)
just release-snapshot            # CI on master by hand: the next SNAPSHOT after a release (step 4)
```

## Working in this repository (Claude Code)

- Run regular tasks through `just` recipes, and read-only `git` and `gh` commands; `.claude/settings.json` allows
  them without asking. A task that comes back often and has no recipe gets one, rather than an ad-hoc command line
  (an environment prefix, `docker`, `curl`, an inline script), which makes the owner approve it.
- Edit files with the editor tools, not with `python3`, `sed` or heredocs.
- `.claude/settings.json` holds the team rules, set up like apomesh's for long autonomous work: auto mode, and
  regular operations (`git`, `gh`, `just`, `./mvnw`, `docker`, file tools) run without asking. Only what destroys
  work asks (`git reset --hard`, `git clean`, force pushes), and only what destroys or exposes is refused (deleting
  a repository or release, `gh secret`, keychain reads). Keep it that minimal: never add `ask` or `deny` rules for
  regular operations. Pushing branches, creating, commenting on and merging pull requests (after the gate:
  CI, SonarCloud, the review triaged) are authorized; say in the same message what is applied and why. Releases still
  wait for the owner's word (see the invariants), and then run only through the release recipes, never as ad-hoc
  command lines: an operation never makes the owner approve a prompt.
