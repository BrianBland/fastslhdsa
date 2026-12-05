# Releasing fastslhdsa

Every package installs straight from this GitHub repository: no package
registry is involved. A release is a tag `vX.Y.Z` on master; GitHub Actions
tests it on every operating system and publishes a GitHub release with the
prebuilt C libraries, every binding's built package, `SHA256SUMS` and signed
build provenance.

- [Install from GitHub](#install-from-github)
- [What CI runs](#what-ci-runs)
- [Cut a release](#cut-a-release)
- [One-time GitHub setup](#one-time-github-setup)
- [Appendix: package registries (optional, not set up)](#appendix-package-registries-optional-not-set-up)

## Install from GitHub

One line per language, pinned to a release tag (`v0.1.0` here; any tag or
commit works the same way). Bindings build the native library from source
with Zig `0.17.1` (`minimum_zig_version` in build.zig.zon) at install time unless a
row says otherwise; prebuilt libraries from the release assets are an
optional accelerator whose sha256 is checked against `SHA256SUMS`.

| Language | Install |
| --- | --- |
| Zig | `zig fetch --save git+https://github.com/gakonst/fastslhdsa#v0.1.0`, then `b.dependency("fastslhdsa", .{}).module("fastslhdsa")` |
| C / C++ | download `fastslhdsa-0.1.0-<target>.tar.gz` (`.zip` on Windows) from the [release](https://github.com/gakonst/fastslhdsa/releases/tag/v0.1.0), or build: `git clone --branch v0.1.0 https://github.com/gakonst/fastslhdsa && cd fastslhdsa && zig build lib` |
| Python | `pip install "fastslhdsa @ git+https://github.com/gakonst/fastslhdsa@v0.1.0#subdirectory=bindings/python"` (pip fetches the `ziglang` build dependency) |
| Node.js | `git clone --depth 1 --branch v0.1.0 https://github.com/gakonst/fastslhdsa && cd fastslhdsa/bindings/node && npm install && npm pack`, then `npm install <path>/fastslhdsa-0.1.0.tgz`; prebuilt for every platform: `npm install https://github.com/gakonst/fastslhdsa/releases/download/v0.1.0/fastslhdsa-0.1.0.tgz` |
| Rust | `fastslhdsa = { git = "https://github.com/gakonst/fastslhdsa", tag = "v0.1.0" }` in Cargo.toml |
| Go | `go get github.com/gakonst/fastslhdsa/bindings/go@v0.1.0` (cgo and a C compiler; the tag `bindings/go/v0.1.0` carries prebuilt static libraries, so no Zig) |
| Ruby | `gem "fastslhdsa", git: "https://github.com/gakonst/fastslhdsa", tag: "v0.1.0", glob: "bindings/ruby/*.gemspec"` in the Gemfile |
| .NET | `git clone --branch v0.1.0 https://github.com/gakonst/fastslhdsa && dotnet add reference fastslhdsa/bindings/dotnet/src/FastSlhDsa/FastSlhDsa.csproj`; prebuilt for every platform: download `FastSlhDsa.0.1.0.nupkg` from the release and `dotnet add package FastSlhDsa --version 0.1.0 --source <its directory>` |
| Java / Kotlin | Gradle source dependency: in settings.gradle `sourceControl { gitRepository(uri("https://github.com/gakonst/fastslhdsa")) { producesModule("io.github.gakonst:fastslhdsa"); rootDir = "bindings/java" } }`, then `implementation("io.github.gakonst:fastslhdsa") { version { branch = "master" } }` (or a tag); Maven: `git clone --branch v0.1.0 https://github.com/gakonst/fastslhdsa && cd fastslhdsa/bindings/java && ./gradlew publishToMavenLocal`; prebuilt for every platform: `fastslhdsa-0.1.0.jar` and its POM from the release |
| Swift | `.package(url: "https://github.com/gakonst/fastslhdsa", from: "0.1.0")`, then once per checkout `sh .build/checkouts/fastslhdsa/bindings/swift/scripts/build-native --prefix .fastslhdsa` and `PKG_CONFIG_PATH=$PWD/.fastslhdsa/lib/pkgconfig swift build` |

The release workflow and `bindings.yml` install each binding with the line
above, pointing at the commit under test, in a clean environment on Linux,
macOS and Windows, x86_64 and arm64, and run its tests and KATs against what
got installed (`.github/scripts/bindings/<language>.sh`). Two go through a
local clone at that commit: Node's script clones a branch, and Go needs the
release tag commit that carries the libraries.

## What CI runs

GitHub Actions is used only for releases and for testing on the operating
systems a developer machine does not cover. `scripts/check` stays the gate for
every commit.

| Workflow | When | What |
| --- | --- | --- |
| `.github/workflows/build-and-test.yml` | called by the two below | `native`: Zig (pinned sha256 and minisign signature), `scripts/set-version --check`, `zig fmt --check`, unit tests and KATs in ReleaseSafe and ReleaseFast, C ABI tests (static, shared, wasm32 under Node), `zig build dist` uploaded as the `dist` artifact. `platforms`: unit tests, KATs and C ABI tests on ubuntu-24.04, ubuntu-24.04-arm, macos-15 (arm64), macos-15-intel, windows-2025 and windows-11-arm. One job per binding on the same runners: install from git, run the binding's tests and KATs. |
| `.github/workflows/bench.yml` | manual run | `bench/run` for every language on each GitHub-hosted runner (the six above); each job uploads `bench/results/github-<os>-<arch>.json`, which `scripts/charts` draws once copied into `bench/results/` |
| `.github/workflows/bindings.yml` | push to master touching `bindings/`, `src/`, `include/`, `tools/`, `vectors/`, `build.zig`, `build.zig.zon`, `Package.swift`, `scripts/set-version` or `.github/`; manual run | build-and-test.yml; publishes nothing |
| `.github/workflows/solidity.yml`, `formal.yml` | push to master touching `solidity/` or `formal/` (or `vectors/acvp/`); manual run; called by release.yml | `solidity/check` with Foundry v1.10.1 (bundles Solar 0.3.1) from a sha256-pinned tarball; `formal/check` with elan v4.5.0 from a sha256-pinned tarball and the toolchain of `formal/lean-toolchain` |
| `.github/workflows/release.yml` | push of a tag `v*`; manual run (`dry_run` defaults to true) | `verify` (tag equals `v` + build.zig.zon version, every manifest agrees, the commit is on master), build-and-test.yml, solidity.yml, formal.yml, one `package-<language>` job per binding (built from the tested dist, tested again as installed), `assets`, then (not on a dry run) `github-release` and `go-module-tag` |

Runners a binding skips, on purpose (every other binding runs on all six):

- Go on windows-11-arm, in both workflows: cgo needs a C compiler for the target, and the
  image has MinGW-w64 gcc only for x64 (Windows on Arm would need llvm-mingw).
- Swift runs on ubuntu-24.04, macos-15 and macos-15-intel only: those images ship
  Swift 6; ubuntu-24.04-arm and the Windows images do not.

Supply chain: every action is pinned to a full commit SHA with its version in
a comment; every workflow starts from `permissions: {}` and each job asks
for what it uses; checkouts keep no credentials; no `pull_request_target`;
inputs reach scripts through environment variables only. Check with
[actionlint](https://github.com/rhysd/actionlint) and
[zizmor](https://docs.zizmor.sh) (`scripts/release-check` runs both).

## Cut a release

1. On an up-to-date master:

   ```sh
   scripts/set-version 0.1.0      # every manifest; --check verifies, --print shows it
   git commit -am "chore(release): 0.1.0"
   scripts/check                  # the local gate
   scripts/release-check          # what the release runs, short of publishing (installs HEAD)
   git push origin master
   git tag -a v0.1.0 -m "fastslhdsa 0.1.0"
   git push origin v0.1.0
   ```

   `scripts/release-check` builds `zig build dist` (or takes `--dist DIR`), lints the
   workflows (actionlint, zizmor, shellcheck), builds the release archives twice
   and compares them, runs `solidity/check` and `formal/check`, and for each binding
   installs it from git at HEAD with its install line (a git config only the
   script reads maps the GitHub URL to the checkout), runs its tests and KATs,
   and builds its release package. Name parts to run only those, e.g.
   `scripts/release-check --dist zig-out/dist python rust`. It needs each
   toolchain on PATH and prints the SwiftPM checksum of the XCFramework zip.

2. The tag starts `release.yml`:
   - `verify` fails unless the tag is `v` plus the build.zig.zon version,
     `scripts/set-version --check` passes and the tagged commit is on master.
   - `build-and-test` builds `zig build dist` once and runs every test job on
     every runner. Nothing is published unless all of them pass.
   - `assets` packs `fastslhdsa-<version>-<target>.tar.gz` (`.zip` for Windows; each
     holds `lib/`, `include/fastslhdsa.h` and its own `SHA256SUMS`),
     `fastslhdsa-<version>-wasm32.wasm` and every binding's built package, writes
     `SHA256SUMS` and uploads them as the `release-assets` artifact. Archives
     are reproducible (sorted, fixed owner, the commit time as every mtime).
   - `github-release` waits for approval in the `release` environment, checks
     `SHA256SUMS`, signs SLSA build provenance for every asset with
     [actions/attest](https://github.com/actions/attest) (attached as
     `fastslhdsa-<version>.intoto.sigstore.json` and stored in the repository's
     attestations), writes release notes from the commits since the previous
     `v*` tag, and creates the release.

3. Re-running: use "Re-run failed jobs" on the run. `github-release` creates the
   release as a draft, uploads, then publishes; a re-run completes a draft
   left by a failed run and leaves a published release untouched (it only
   checks that its `SHA256SUMS` matches). A published version is never
   replaced: fix forward with a new patch version.

4. Swift binary target (optional). The release attaches
   `fastslhdsa-<version>-FastSLHDSANative.xcframework.zip`, assembled
   deterministically from the dist libraries. For Apple platforms to use it
   without Zig, Package.swift at the tagged commit must name it: before
   tagging, run `scripts/release-check` (it prints the zip's SwiftPM checksum),
   set `xcframeworkURL` to
   `https://github.com/gakonst/fastslhdsa/releases/download/v<version>/fastslhdsa-<version>-FastSLHDSANative.xcframework.zip`
   and `xcframeworkChecksum` to that checksum in the release commit. The
   `package-swift` job fails unless both match what CI built, so a tag can
   never point SwiftPM at a zip it does not get. Left empty, every platform
   builds from source.

5. Dry run: Actions > release > Run workflow, branch master, `dry_run` checked.
   Everything up to `assets` runs; download the `release-assets` artifact to
   inspect what would be published.

6. Verify a release:

   ```sh
   sha256sum --check --ignore-missing SHA256SUMS
   gh attestation verify fastslhdsa-0.1.0-x86_64-linux-gnu.tar.gz --repo gakonst/fastslhdsa        --signer-workflow gakonst/fastslhdsa/.github/workflows/release.yml
   ```

## One-time GitHub setup

At https://github.com/gakonst/fastslhdsa/settings, as a repository admin.
Paths follow GitHub's docs as of December 2026.

1. Environment `release` ([docs](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)):
   Settings > Environments > New environment > Name: `release` > Configure environment.
   - Tick "Required reviewers", add the people who approve releases, tick
     "Prevent self-review" if more than one person can approve, "Save protection rules".
   - "Deployment branches and tags": choose "Selected branches and tags" >
     "Add deployment branch or tag rule" > Ref type: Tag > Name pattern: `v*` > "Add rule".
   - Add no secrets: the GitHub-only release needs none.
2. Tag rulesets ([docs](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository)):
   Settings > Rules > Rulesets > New ruleset > New tag ruleset.
   - Ruleset name `release tags`, Enforcement status: Active, Bypass list: add
     "Repository admin". Target tags > Add target > Include by pattern: `v*`.
     Rules: "Restrict creations", "Restrict updates", "Restrict deletions",
     "Block force pushes". Create.
   - Ruleset name `go module tags`, Active, no bypass, Include by pattern:
     `bindings/go/v*`. Rules: "Restrict updates", "Restrict deletions", "Block
     force pushes" (not "Restrict creations": the release workflow creates
     these tags). Create.
3. Actions (Settings > Actions > General): Workflow permissions "Read repository
   contents and packages permissions"; leave "Allow GitHub Actions to create and
   approve pull requests" unticked. If offered, tick "Require actions to be
   pinned to a full-length commit SHA".
4. Releases (Settings > General > Releases): enable release immutability if
   offered, so a published release's assets and tag cannot change. The
   workflow publishes a draft only after every asset is uploaded, which is
   what immutable releases need.

No repository variables or secrets are needed for the GitHub-only flow.

## Appendix: package registries (optional, not set up)

Nothing in this appendix is configured, and nobody needs to do it for the
GitHub-only flow. `release.yml` keeps one publish job per registry, which runs
only from a manual run on a tag with `dry_run` off and `publish_registries` on;
a tag push never runs them. If a registry is ever wanted, set up its section
below first. Facts checked against the linked official docs on 2026-12-04.

Common values for every trusted publisher form: owner `gakonst`, repository
`fastslhdsa`, workflow `release.yml` (file name only), environment `release`.

| Registry | Package | Configure before the first publish? | Long-lived secret |
| --- | --- | --- | --- |
| PyPI | `fastslhdsa` | yes (pending publisher) | none |
| npm | `fastslhdsa` | no: the package must exist; first publish by hand | none after the first publish |
| crates.io | `fastslhdsa-sys`, `fastslhdsa` | no: each crate must exist; first publish by hand with an API token | none after the first publish |
| RubyGems | `fastslhdsa` (all platform gems) | yes (pending publisher) | none |
| NuGet | `FastSlhDsa` | yes (policies cover packages that do not exist yet) | none; repository variable `NUGET_USER` |
| Maven Central | `io.github.gakonst:fastslhdsa` | namespace and token first | `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD`, `MAVEN_GPG_PRIVATE_KEY`, `MAVEN_GPG_PASSPHRASE` |

Put secrets on the `release` environment (Settings > Environments > release >
Environment secrets > Add environment secret), not on the repository, so only
approved release jobs can read them.

### PyPI

Docs: https://docs.pypi.org/trusted-publishers/adding-a-publisher/ and
https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/

1. Before the first upload: https://pypi.org/manage/account/publishing/ >
   GitHub tab. After it exists:
   https://pypi.org/manage/project/fastslhdsa/settings/publishing/.
2. Fields: "PyPI Project Name" `fastslhdsa` (pending form only), "Owner"
   `gakonst`, "Repository name" `fastslhdsa`, "Workflow name" `release.yml`,
   "Environment name" `release`. Add.
3. A pending publisher does not reserve the name: if someone registers
   `fastslhdsa` first it is invalidated.
4. Workflow: `id-token: write` on the job;
   [pypa/gh-action-pypi-publish](https://github.com/pypa/gh-action-pypi-publish)
   v1.14.3 (`7245906fb61fa33a13554f9d5fb856fe61758086`) uploads with PEP 740
   attestations by default; `skip-existing: true` makes re-runs idempotent.

### npm

Docs: https://docs.npmjs.com/trusted-publishers and
https://docs.npmjs.com/cli/v11/commands/npm-trust

1. The package must already exist. First publish by hand from a clean checkout
   of the tag, with 2FA: `npm publish --access public` (the built tarball from the
   release assets).
2. https://www.npmjs.com/package/fastslhdsa > Settings > "Trusted Publisher" >
   GitHub Actions. Fields (case-sensitive): "Organization or user" `gakonst`,
   "Repository" `fastslhdsa`, "Workflow filename" `release.yml`, "Environment
   name" `release`. Under allowed actions tick `npm publish` (configs created
   after 2026-09-03 allow only `npm stage publish` by default). Or with npm
   11.15.0+: `npm trust github fastslhdsa --file release.yml --repo gakonst/fastslhdsa --env release --allow-publish`.
3. A new configuration expires unless a publish uses it within 2 days.
   Existing configurations cannot be edited, only deleted and recreated.
4. `package.json` `repository.url` must match `https://github.com/gakonst/fastslhdsa`.
5. Workflow: `id-token: write`; npm CLI 11.5.1+ on Node 22.14.0+ on a
   GitHub-hosted runner. Provenance is automatic for a public package from a
   public repository.
6. Afterwards: package Settings > Publishing access > "Require two-factor
   authentication and disallow tokens".

### crates.io

Docs: https://crates.io/docs/trusted-publishing and
https://github.com/rust-lang/crates-io-auth-action

1. Each crate must already exist and you must own it: first publish by hand
   with an API token from https://crates.io/settings/tokens, in dependency
   order: `cargo publish -p fastslhdsa-sys`, wait until the index has it, then
   `cargo publish -p fastslhdsa`. There is no pending publisher.
2. For each crate: https://crates.io/crates/fastslhdsa-sys/settings and
   https://crates.io/crates/fastslhdsa/settings > "Add". Fields: "Publisher"
   GitHub, "Repository owner" `gakonst`, "Repository name" `fastslhdsa`,
   "Workflow filename" `release.yml`, "Environment name (optional)" `release`.
3. Optional: tick "Require trusted publishing for all new versions" to reject
   API-token publishes; revoke the token used for step 1.
4. Workflow: `id-token: write`; rust-lang/crates-io-auth-action v1.0.6
   (`3268eb413133e2960fa4ae0e963ca76380c54cd9`) gives a 30-minute token as
   `steps.auth.outputs.token` for `CARGO_REGISTRY_TOKEN`.

### RubyGems

Docs: https://guides.rubygems.org/trusted-publishing/ and
https://github.com/rubygems/configure-rubygems-credentials

1. Before the first push: https://rubygems.org/profile/oidc/pending_trusted_publishers
   > "Create". After it exists: https://rubygems.org/gems/fastslhdsa/trusted_publishers > "Create".
2. Fields: "RubyGem name" `fastslhdsa` (pending only), "Repository owner"
   `gakonst`, "Repository name" `fastslhdsa`, "Workflow filename" `release.yml`,
   "Environment" `release`; leave "Workflow Repository Owner" and "Workflow
   Repository Name" empty. One publisher covers every platform gem of the name.
3. A brand-new gem through a pending publisher needs the RubyGems account ID
   (shown on the pending publishers page) as the action's `owner` input; store
   it as repository variable `RUBYGEMS_OWNER_ID`.
4. Workflow: `id-token: write`; rubygems/configure-rubygems-credentials v2.2.0
   (`c6ca7f4bac0e29c9bde8eeae0a0a986b27efa05f`), then `gem push` of each `.gem`.

### NuGet

Docs: https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing

1. nuget.org > sign in > your user name (top right) > "Trusted Publishing" >
   add a policy. Fields: "Repository Owner" `gakonst`, "Repository"
   `fastslhdsa`, "Workflow File" `release.yml`, "Environment" `release`. The policy
   covers every package its owner owns, including `FastSlhDsa` before it exists.
2. The first successful publish makes the policy permanent; for private
   repositories it is only active for 7 days until then.
3. Repository variable `NUGET_USER` = the nuget.org profile name (not the
   e-mail): Settings > Secrets and variables > Actions > Variables > New
   repository variable.
4. Workflow: `id-token: write`; NuGet/login v1.2.0
   (`8d196754b4036150537f80ac539e15c2f1028841`) with `user: ${{ vars.NUGET_USER }}`
   gives a one-hour key as `steps.login.outputs.NUGET_API_KEY`;
   `dotnet nuget push --skip-duplicate` makes re-runs idempotent.

### Maven Central

Docs: https://central.sonatype.org/register/namespace/,
https://central.sonatype.org/publish/generate-portal-token/,
https://central.sonatype.org/publish/publish-portal-api/,
https://central.sonatype.org/publish/requirements/gpg/

Central has no OIDC trusted publishing; it needs secrets.

1. Sign in at https://central.sonatype.com with the GitHub account `gakonst`:
   the namespace `io.github.gakonst` is verified automatically.
2. https://central.sonatype.com/usertoken > "Generate User Token". Store the
   token's user name as `MAVEN_CENTRAL_USERNAME` and its password as
   `MAVEN_CENTRAL_PASSWORD` (environment secrets of `release`). It cannot be shown again.
3. Signing key: `gpg --quick-generate-key 'fastslhdsa releases' ed25519 sign 2y`,
   `gpg --keyserver keyserver.ubuntu.com --send-keys <KEYID>`, then
   `gpg --armor --export-secret-keys <KEYID>` as `MAVEN_GPG_PRIVATE_KEY` and its
   passphrase as `MAVEN_GPG_PASSPHRASE`.
4. The upload is `POST https://central.sonatype.com/api/v1/publisher/upload?publishingType=AUTOMATIC`
   with the signed bundle (jar, sources, javadoc, POM with name, description,
   url, licenses, developers and scm, plus checksums and signatures).

### Go and Swift

Neither has a registry to set up: the Go module proxy and SwiftPM read tags
from this repository (see [Install from GitHub](#install-from-github)).
https://pkg.go.dev/github.com/gakonst/fastslhdsa/bindings/go lists the module
after its first fetch through proxy.golang.org.
