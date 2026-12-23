---
title: Getting started
description: Add the secrets client to a Java 25 project, start the JVM with native access, and read a first secret.
order: 2
---

# Getting started

## Dependencies

All modules share one version, aligned by the BOM `secrets-client-bom`. Import it, compile against the API, and add
the providers you use at runtime. These pages describe 3.3, on Maven Central and built on safe-buffers 0.3.0;
3.2.0 is built on safe-buffers 0.1.0, 3.1.0 has guarded memory in the API module itself, and 3.0.0 the earlier API
([what changed](migrating.md)).

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>io.descoped.secrets</groupId>
            <artifactId>secrets-client-bom</artifactId>
            <version>3.3.0</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>

<dependencies>
    <dependency>
        <groupId>io.descoped.secrets</groupId>
        <artifactId>secrets-client-api</artifactId>
    </dependency>
    <dependency>
        <groupId>io.descoped.secrets</groupId>
        <artifactId>secrets-provider-google-secret-manager</artifactId>
        <scope>runtime</scope>
    </dependency>
</dependencies>
```

Gradle: `implementation(platform("io.descoped.secrets:secrets-client-bom:3.3.0"))`, then the modules
without a version.

The BOM manages the secrets modules only. The modules have no third-party dependency. They have two Descoped ones,
which come through the API module: [service-provider-api](https://github.com/descoped/service-provider-api), and
[safe-buffers](https://github.com/descoped/safe-buffers-project) (guarded memory, TLS and SHA-256 through OpenSSL).

### safe-buffers, and other libraries that use it

safe-buffers is a library of its own, released on its own; what it guarantees, and what an application must do
itself, is in its [compatibility](https://github.com/descoped/safe-buffers-project/blob/main/docs/compatibility.md)
page: semantic versioning from 0.1.0, so while it is 0.x a breaking change raises the minor version. What the secrets
client takes responsibility for, and what it leaves to the application:

- **One safe-buffers version per release.** Each secrets-client release is built and tested against one
  safe-buffers version, named in its [CHANGELOG](https://github.com/descoped/secrets-client-project/blob/master/CHANGELOG.md)
  section. The secrets client moves to another safe-buffers version only in a release, and when that move changes
  anything for you (a package, a configuration key, an exception), the CHANGELOG says so and
  [Migrating](migrating.md) has a section for it. The guarantees on this site, the canary heap-dump tests included,
  hold for that version.
- **Its configuration is safe-buffers'.** The client passes its configuration map to `SecretMemory.create`, so the
  memory keys (`safe.memory.guard`, `safe.memory.lock`) are safe-buffers' names and behaviour. Keys it does not know,
  old names included, are ignored without a warning.
- **The application owns the version.** Maven keeps one safe-buffers jar per application and chooses it by "nearest
  wins", not "newest wins". If another library also uses safe-buffers, the version
  Maven picks may not be the one the secrets client was built against, and a mismatch shows only at runtime
  (`NoSuchMethodError`, a missing class, a key that is ignored). Pin safe-buffers yourself to the version the
  secrets client names, and have the build fail when a dependency needs a newer one:

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>io.descoped.safe</groupId>
            <artifactId>safe-buffers</artifactId>
            <version><!-- the version in the secrets client's CHANGELOG --></version>
        </dependency>
    </dependencies>
</dependencyManagement>
```

  and `maven-enforcer-plugin`'s `requireUpperBoundDeps` rule. A safe-buffers version other than the one a release
  names is not tested with it.
- **Locked memory is shared.** The locked-memory limit (`RLIMIT_MEMLOCK`) is the process's, and every `SecretMemory`
  counts against it, whichever library created it: each client locks at least one slab when it is created, plus the
  secrets it holds. While a provider reads a file (a mounted secret, the local file, a credentials or token file), it
  briefly holds two to three times its content, plus a buffer of up to 64 KiB where `memfd_secret` is in use. Size
  the limit for every client and every other library that uses safe-buffers in the process, or set
  `safe.memory.lock=preferred` to accept swap. Neither the secrets client nor safe-buffers changes the limit.
- **Native access** is one flag for all of them: `--enable-native-access=io.descoped.safe` on the module path,
  `--enable-native-access=ALL-UNNAMED` on the class path.

### Releases and SNAPSHOTs

Releases are on Maven Central. **No SNAPSHOT goes to Maven Central.** SNAPSHOTs of `master`, and only of `master`,
are published by CI to `https://maven.descoped.io/` after a green build; releases never go there. Builds older than
the newest are deleted after 14 days, so depend on `X.Y.Z-SNAPSHOT`, never on a timestamped build. To use one, put
the `<repository>`
element below in your POM's `<repositories>`, or the whole profile in your `~/.m2/settings.xml`:

```xml
<profiles>
    <profile>
        <id>descoped-snapshots-public</id>
        <repositories>
            <repository>
                <id>descoped-snapshots-public</id>
                <url>https://maven.descoped.io/</url>
                <releases>
                    <enabled>false</enabled>
                </releases>
            </repository>
        </repositories>
    </profile>
</profiles>
<!-- activeProfiles, not activeByDefault: activeByDefault turns off whenever another profile is activated with -P. -->
<activeProfiles>
    <activeProfile>descoped-snapshots-public</activeProfile>
</activeProfiles>
```

The id is `descoped-snapshots-public`, never `descoped-snapshots`: in CI a server with that id holds the publishing
token, and Maven would send it to this URL.

## Modules

Artifact | JPMS module | Documentation
---|---|---
`secrets-client-api` | `io.descoped.secrets.api` | [The API](api.md)
`secrets-provider-safe-configuration` | `io.descoped.secrets.provider.safe` | [safe-configuration](providers/safe-configuration.md)
`secrets-provider-google-secret-manager` | `io.descoped.secrets.provider.google` | [google-secret-manager](providers/google-secret-manager.md)
`secrets-provider-mounted` | `io.descoped.secrets.provider.mounted` | [mounted](providers/mounted.md)
`secrets-provider-aws-secrets-manager` | `io.descoped.secrets.provider.aws` | [aws-secrets-manager](providers/aws-secrets-manager.md)
`secrets-client-bom` | | the BOM above

## A first client

```java
Map<String, String> configuration = Map.of(
        "secrets.provider", "google-secret-manager",
        "secrets.project-id", "my-project");          // Application Default Credentials

try (SecretManagerClient client = SecretManagerClient.create(configuration);
     Secret password = client.read("db-password")) {
    password.withChars(chars -> {
        connect(chars);
        return null;
    });
}
```

`read` keeps the value in guarded native memory, which needs native access: start the JVM with
`--enable-native-access=io.descoped.safe` (`--enable-native-access=ALL-UNNAMED` on the class path). Without
it, no provider starts. See [guarded memory](api.md#guarded-memory-secretmemory-and-secret).
The Google and AWS providers also need OpenSSL 3, for TLS and AWS's request signing: `libssl.so.3` on Linux (the
`libssl3` package on Debian and Ubuntu), `brew install openssl@3` on macOS (only Homebrew's locations are searched
there). It runs on Linux and macOS. Secrets are
locked in memory, so a container needs a locked-memory limit that fits them; Cloud Run, ECS on Fargate and Docker on
EC2 work with their defaults. [What the platform must provide](security.md#what-the-platform-must-provide) has the
details.

On the module path, the application module `requires io.descoped.secrets.api` only; provider modules are found
without being required. On the class path, providers are found through `META-INF/services`.

## Choosing a provider

Provider | Reads | Writes | Holds values as | Use it for
---|---|---|---|---
`safe-configuration` | a local `key=value` file | yes, atomically, owner-only | guarded memory | local development and tests
`google-secret-manager` | Google Secret Manager | yes, creating secrets as needed | guarded memory; TLS through OpenSSL 3 | production on Google Cloud
`aws-secrets-manager` | AWS Secrets Manager | yes, creating secrets as needed | guarded memory; SigV4 and TLS through OpenSSL 3 | AWS: ECS, EKS, EC2, or a laptop with the shared credentials file
`mounted` | files the platform mounts (Cloud Run, Kubernetes, Secrets Store CSI) | no | guarded memory, read on every `read` | production where the platform mounts secrets: no credential in the process

Every provider follows the same contract, so switching is a configuration change; see
[The API](api.md#the-contract).
