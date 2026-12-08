# Releasing

Releases are made **only by the owner, or on his explicit word**, and go only to Maven Central. A SNAPSHOT never goes
to Central: the Portal limits monthly publishing, and the `central` profile refuses a SNAPSHOT version or a SNAPSHOT
dependency.

SNAPSHOTs go only to Descoped's AWS CodeArtifact repository, read publicly at `https://maven.descoped.io/`, for
development across repositories. CI's `snapshot` job publishes them after a green build:

- a push to master publishes the current `X.Y.Z-SNAPSHOT`;
- a run by hand on another branch (`gh workflow run ci.yml --ref <branch>`) publishes `X.Y.Z-<branch>-SNAPSHOT`, so
  it never replaces master's;
- a pull request or a tag publishes nothing.

The POM has no `<distributionManagement>`, so `deploy` without a target fails, and a release version can never go
to maven.descoped.io. The job names the target on its command line (`-DaltSnapshotDeploymentRepository`, SNAPSHOTs
only). The publishing endpoint is in no file of this repository: CI assumes the role from the organization secret
`CODEARTIFACT_SNAPSHOTS_ROLE_ARN`, looks up the endpoint, and writes a `settings.xml` with the token bound to the
endpoint's origin; the account and the endpoint are masked in the log.

A release is these things, in this order:

1. **Maven Central**: seven artifacts, with sources, Javadoc and GPG signatures: the parent `secrets-client-project`,
   the BOM `secrets-client-bom`, `secrets-client-api`, and the providers `secrets-provider-safe-configuration`,
   `secrets-provider-google-secret-manager`, `secrets-provider-mounted` and `secrets-provider-aws-secrets-manager`.
   `secrets-coverage` is never published (`skipPublishing`). All modules share one
   version. Signed and uploaded from the owner's machine; CI never publishes to Central.
2. **The GitHub release** for the tag `v<version>`, for example `v3.1.0`, with the version's section of
   `CHANGELOG.md` as its notes. The `Release` workflow publishes it once the version is on Central.

The tag is the version with a `v`. Releases up to 3.0.0 were tagged without the `v` (`3.0.0`), and the modules'
older tags carry their module's name (`secrets-client-api/2.0.3`); those tags stay.

## Before a release

- `master` is green: CI (build, tests, Javadoc, the JPMS smoke test), SonarCloud with no open issues, and the
  automated review triaged.
- `just linux` passes: the tests on Linux, where `memfd_secret` is in use.
- The live tests passed on the code being released, or on code whose network and credential paths are the same:
  Google Secret Manager (`just live-google`, and on Cloud Run with the metadata server) and AWS Secrets Manager
  (`just live-aws`, and on ECS and EC2 with role credentials). CI cannot run these.
- `CHANGELOG.md` has a section `## <version>` with what changed for users, merged in a pull request.
- The root POM's `safe-buffers.version` is a release on Maven Central (the `central` profile refuses a SNAPSHOT) and
  is the safe-buffers version that section names as built and tested on.
- `~/.m2/settings.xml` has the server `central` with the Central Portal token and
  `<repositoryOrigins><repositoryOrigin>https://central.sonatype.com</repositoryOrigin></repositoryOrigins>`. Maven
  3.10 only sends a server's credentials to the hosts it knows for that id. The owner's `secrets` profile
  (`-P secrets`) loads the token.
- The Portal's Usage Center (Publishing Settings) has room this month: a release costs 7 of the namespace's
  releases and 88 of its files (each jar module: the jar, sources, Javadoc and POM, each with a signature, an MD5 and
  a SHA-1, 16 files; each `pom` module 4). Read the namespace's row under "Usage by Namespace": it has the
  namespace's raised limits, while the overview cards above it show the organisation's standard ones.
- GPG signs with its default key, and the key's public part is on a key server Central checks
  (`keys.openpgp.org` or `keyserver.ubuntu.com`).

## The steps

### 1. Prepare: version, tag

```sh
just release-prepare 3.1.0 3.1.1-SNAPSHOT
```

It runs `release:prepare` in batch mode with the release version (`3.1.0`, tagged `v3.1.0`) and the next development
version (`3.1.1-SNAPSHOT`). It builds and tests, commits the release version, tags it, commits the next SNAPSHOT and
pushes both commits and the tag to master. The tag push runs CI on the tag. Then `release:clean` removes the files it
leaves (`release.properties`, `pom.xml.releaseBackup`).

### 2. Sign and upload to Central

```sh
just release-deploy 3.1.0
```

It clones the tag into a temporary directory, runs `./mvnw -B -P central,sign,secrets deploy` there, prints the
deployment id and whether it was validated, and removes the clone; the full log is in `target/just/release-deploy.log`.
A clone in a temporary directory, never a git worktree: a worktree is registered in this repository and shows up in
IntelliJ.

Never `release:perform`: for its forked build it writes the settings, with the Portal token in plain text, to a
temporary `release-settings*.xml`. A deploy from a clone of the tag does the same work and writes no settings file.
`release:prepare` writes such a file too, but `just release-prepare` runs it with `MAVEN_SKIP_RC=1`, so
`~/.mavenrc` does not run, no token is loaded, and the file holds only the unresolved `${env.…}` references.

The recipes run on JDK 25, the JDK of `.java-version` (the justfile finds it, and refuses another): the build is
reproducible (`project.build.outputTimestamp`), and another JDK writes another `Build-Jdk-Spec` into the jars, so
they would no longer be the bytes a rebuild of the tag gives.

It builds the tag with the profiles `central` and `sign`: every artifact is signed with the GPG key (gpg-agent asks
for the passphrase), and the bundle is uploaded to the Central Portal. It is not published: the upload waits until the
Portal has validated it. The log ends with the deployment id and `has been validated`. `-P secrets` is not a profile
of this POM, so Maven's warning that the profile `secrets` could not be activated is expected.

### 3. Publish on Central

In the Central Portal, under Deployments, check the deployment (88 files: for each jar module the jar, sources,
Javadoc and POM with their signatures and their MD5 and SHA-1 checksums, and for the parent and the BOM the POM;
nothing else) and press Publish. Publishing is final: a version on Central can never be changed or removed. It is on
`repo1.maven.org` once it is synced, usually within a minute, at most about half an hour.

### 4. Publish the GitHub release

```sh
just central 3.1.0
just release-github 3.1.0
```

`just central` (optional) says whether the version is on Maven Central yet; `just central 3.1.0 45` waits up to 45
minutes for it. `just release-github` runs the `Release`
workflow (`release.yml`) and waits for that run. The workflow checks that the version is on Maven Central (and stops
if it is not yet: run it again later), takes the section `## 3.1.0` of `CHANGELOG.md` at the tag as the notes, and
publishes the release `v3.1.0`.

Then, in a pull request, set the version in the README and in [Getting started](docs/getting-started.md) to the new
release.

## If something goes wrong

- **`release:prepare` fails before it pushes**: `just release-rollback`, fix, and prepare again.
- **The deploy fails, or the Portal rejects the deployment**: never just run it again; every upload may count
  against the monthly file count. First look in the Portal under Deployments: is there a deployment for the version,
  and in what state? Find the cause and fix it. Drop a failed deployment, then run step 2 once more; the tag was
  tested by `release:prepare`, so it can skip the tests (`just release-deploy <version> -DskipTests`). A deployment
  that is only validated is published or dropped, never uploaded again.
- **The upload fails with `401`**: the token was not sent. Check the `central` server and its `repositoryOrigins` in
  `settings.xml`, that the run had `-P secrets`, and that the token is still valid.
- **A tag was pushed but nothing is published**: fix forward, or delete the tag and revert the release commits, only
  while nothing for the version is on Central.
- **The `Release` workflow fails**: fix the cause and run `just release-github <version>` again; a rerun updates the
  release it created. If the tag has no section for the version, make the release by hand: `gh release create
  v<version> --verify-tag` with the notes.
