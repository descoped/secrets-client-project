# Releasing

Releases are made **only by the owner, or on his explicit word**, and go only to Maven Central. A SNAPSHOT never goes
to Central: the Portal limits monthly publishing, and the `central` profile refuses a SNAPSHOT version or a SNAPSHOT
dependency.

SNAPSHOTs go only to Descoped's AWS CodeArtifact repository, read publicly at `https://maven.descoped.io/`, for
development across repositories. CI's `snapshot` job publishes them after a green build, from master only:

- a push to master, or a run by hand on master (`just release-snapshot`), publishes the current `X.Y.Z-SNAPSHOT`;
- another branch, a pull request or a tag publishes nothing.

The POM has no `<distributionManagement>`, so `deploy` without a target fails, and a release version can never go
to maven.descoped.io. The job names the target on its command line (`-DaltSnapshotDeploymentRepository`, SNAPSHOTs
only). The publishing endpoint is in no file of this repository: CI assumes the role from the organization secret
`CODEARTIFACT_SNAPSHOTS_ROLE_ARN`, looks up the endpoint, and writes a `settings.xml` with the token bound to the
endpoint's origin; the account and the endpoint are masked in the log.

A release is these things, in this order:

1. **Maven Central**: seven artifacts, with sources, Javadoc and GPG signatures: the parent `secrets-client-project`,
   the BOM `secrets-client-bom`, `secrets-client-api`, and the providers `secrets-provider-safe-configuration`,
   `secrets-provider-google-secret-manager`, `secrets-provider-mounted` and `secrets-provider-aws-secrets-manager`.
   `secrets-coverage` is never published (`skipPublishing`). All modules share one version. The `Release` workflow
   signs them with the release signing subkey, checks the bundle, uploads it and lets the Portal publish it.
2. **The GitHub release** for the tag `v<version>`, for example `v3.2.0`, with the version's section of
   `CHANGELOG.md` as its notes. A second run of the `Release` workflow (step `github-release`) publishes it once the
   version is on Central.

The tag is the version with a `v`. Releases up to 3.0.0 were tagged without the `v` (`3.0.0`), and the modules'
older tags carry their module's name (`secrets-client-api/2.0.3`); those tags stay.

## Before a release

- `master` is green: CI (build, tests, Javadoc, the JPMS smoke test), SonarCloud with no open issues, and the
  automated review triaged. The release runs no tests after `release:prepare`.
- `just linux` passes: the tests on Linux, where `memfd_secret` is in use.
- The live tests passed on the code being released, or on code whose network and credential paths are the same:
  Google Secret Manager (`just live-google`, and on Cloud Run with the metadata server) and AWS Secrets Manager
  (`just live-aws`, and on ECS and EC2 with role credentials). CI cannot run these.
- `CHANGELOG.md` has a section `## <version>`, merged in a pull request, which becomes the GitHub release's notes.
  Write it for the people who use the library: what the release brings and why it matters, what to do when upgrading
  from the last version, and the main fixes in a line each.
- The root POM's `safe-buffers.version` is a release on Maven Central (the `central` profile refuses a SNAPSHOT) and
  is the safe-buffers version that section names as built and tested on.
- The organization secrets the `Release` workflow uses reach this repository; they go only to the repositories that
  release. What keeps them from another branch's workflow is who can change workflow files: only the owner, and an
  app with the `workflows` permission (the Claude app that pushes branches here does not have it). The secrets are:
  `GPG_SIGNING_KEY` and `GPG_PASSPHRASE`
  (a signing subkey of the owner's key, whose public key with the subkey and the owner's user ID, the email verified
  there, is on `keys.openpgp.org`, fingerprint `91AC8EF67A3C2615B47B68C7D25CC8C8B6DAF1D4`, which `release.yml`'s dry
  run names too: change both when the key changes), `CENTRAL_TOKEN_USER` and `CENTRAL_TOKEN_PASSWORD` (the Central
  Portal token). The workflow runs only from master, and releases only a tag in master's history. A
  dry run checks them without uploading: `just release-dry-run <version>` (`gh workflow run release.yml --ref master
  -f version=<version> -f dry_run=true`). It builds, signs and checks the bundle as a release does, and reports "The
  bundle holds 7 modules (5 jar, 2 pom) in 88 files, signed" and `Good signature`; it never gets the Portal token.
- The Portal's Usage Center (Publishing Settings) has room this month: a release costs 7 of the namespace's
  releases and 88 of its files (each jar module: the jar, sources, Javadoc and POM, each with a signature, an MD5 and
  a SHA-1, 16 files; each `pom` module 4). Read the namespace's row under "Usage by Namespace": it has the
  namespace's raised limits, while the overview cards above it show the organisation's standard ones.

## The steps

### 1. Prepare: version, tag

```sh
just release-prepare 3.2.0 3.2.1-SNAPSHOT
```

It runs `release:prepare` in batch mode with the release version (`3.2.0`, tagged `v3.2.0`) and the next development
version (`3.2.1-SNAPSHOT`), on JDK 25, the JDK of `.java-version` (the justfile finds it, and refuses another). It
builds and tests, commits the release version, tags it, commits the next SNAPSHOT and pushes both commits and the tag
to master. This is the release's only test run: its commits carry the release plugin's prefix that skips CI, and CI
doesn't run on tags. `release:clean` then removes the files it leaves (`release.properties`, `pom.xml.releaseBackup`).

Never `release:perform`: the `Release` workflow builds the tag instead.

### 2. Maven Central

```sh
just release-central 3.2.0
```

It runs the `Release` workflow (`.github/workflows/release.yml`) and follows the run. The workflow checks out the tag
`v3.2.0` and builds it on the JDK of its `.java-version` with the profiles `central` and `sign`, without tests and
without an upload (`-DskipUpload=true`): every artifact is signed with the release signing subkey. It then checks the
bundle with `.github/scripts/check-central-bundle.sh`: exactly the seven modules at the version, each file with its
MD5, SHA-1 and signature, 88 files and nothing else, so a module or a file more never reaches Central. It verifies a
signature against the owner's public key on `keys.openpgp.org`, and uploads that very bundle with the Portal's
publisher API (`publishingType=AUTOMATIC`); Maven never gets the Portal token. The job waits until the Portal has
validated it, a few minutes, so a rejected bundle fails the run. The Portal then publishes it by itself, in 10 to 60
minutes, with no runner waiting. Publishing is final: a version on Central can never be changed or removed. A version
already on Central is not uploaded again.

A module added to or removed from the list in `check-central-bundle.sh` changes what a release costs: the owner's
decision.

The build is reproducible (`project.build.outputTimestamp`): the jars are the bytes a rebuild of the tag on JDK 25
gives.

### 3. The GitHub release

```sh
just central 3.2.0 45
just release-github 3.2.0
```

`just central` says whether the version is on Maven Central yet; with minutes, it waits up to that long, locally,
with no runner waiting. `just release-github` runs the step `github-release` of the `Release` workflow and follows
it: it checks that the version is on `repo1.maven.org` and fails at once if not (run it again later), then publishes
the GitHub release `v3.2.0` with the section `## 3.2.0` of `CHANGELOG.md` at the tag as its notes.

Then publish the next SNAPSHOT, since the release's commits start no CI, and in a pull request set the version in the
README and in [Getting started](docs/getting-started.md) to the new release:

```sh
just release-snapshot
```

## If something goes wrong

- **`release:prepare` fails before it pushes**: `just release-rollback`, fix, and prepare again.
- **The bundle check fails** ("does not hold the published modules", with a diff): nothing was uploaded. A file more
  or less, such as a classifier a plugin update attaches or a new module, is fixed in the build, or, for a module
  that should be published, added to `check-central-bundle.sh` on the owner's word; then release a new version, since
  the tag's code is fixed. "The bundle is not signed": the `sign` profile or the key did not take effect.
- **The upload fails, or the Portal rejects the deployment**: never just run it again; every upload may count
  against the monthly file count. First look in the Portal under Deployments: is there a deployment for the version,
  and in what state? Find the cause and fix it, drop a failed deployment, then run step 2 again. A `401` means the
  Portal token in `CENTRAL_TOKEN_USER` and `CENTRAL_TOKEN_PASSWORD` was not sent or is no longer valid; a signature
  Central rejects, that `keys.openpgp.org` does not serve the subkey (or the owner's user ID).
- **The version is not on Central an hour after step 2**: never run that step again before looking in the Portal
  under Deployments. A deployment still publishing finishes by itself; a second upload would count against the
  monthly file count. Once the version is on Central, step 2 skips the upload.
- **A tag was pushed but nothing is published**: fix forward, or delete the tag and revert the release commits, only
  while nothing for the version is on Central.
- **The GitHub release fails**: fix the cause and run `just release-github <version>` again; it updates a release it
  created already. It reads the CHANGELOG from the tag, so if the tag has no section for the version, create the
  release by hand: `gh release create v<version> --verify-tag` with the notes.
