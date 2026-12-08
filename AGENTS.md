# fastslhdsa

Fast, zero-allocation SLH-DSA (FIPS 205) in Zig, std only. Many agents work on master at once.

## Code

- Zig pinned in build.zig.zon (minimum_zig_version). Std only; no dependencies, no C in the library.
- No allocator anywhere in the library. Callers pass every buffer; large caches are caller-owned structs whose sizes are comptime constants.
- TigerStyle: assert arguments, results and invariants, paired pre/postconditions, split compound asserts; bounded loops whose bounds come from FIPS 205 parameters; no magic numbers (name every constant for the spec quantity it is); no hidden fallbacks, truncation or clamping; typed errors for bad external input (lengths, context size), panics for broken internal invariants.
- Small functions (about 70 lines), whole-word names, units last. Minimal comments: code names the spec quantity.
- Output must be byte-identical to FIPS 205. Every speed path is checked against the portable path.
- Signing is hardened by default (docs/HARDENING.md). Unhardened signing (hardening.Mode.unhardened) is public only as an explicit opt-in under names that say so (SlhDsa(p).Unhardened, Scheduled(c).Unhardened, *_unhardened C functions, Hardening::Unhardened in bindings); never make it a default, a fallback or an implicit choice, and keep its bytes equal to the hardened path (tested). Speed work on signing measures the hardened path first.
- SIMD/hardware backends are selected explicitly at comptime or by a runtime CPU check that is itself tested; never a silent fallback that hides a wrong result.

## Checks

- `scripts/check` is the gate for every commit: tests natively in ReleaseSafe and ReleaseFast, cross-builds x86_64 with and without SHA-NI, x86_64_v4, aarch64 with and without SHA2, KATs, DST sweep, `zig fmt --check`.
- No branches, no PRs: commit small to master, `git pull --rebase` before push, never force-push.
- GitHub Actions runs only releases (`.github/workflows/release.yml`) and the cross-OS binding tests (`bindings.yml`); `scripts/check` stays the gate for every commit. Versions: `scripts/set-version`. Releases: docs/RELEASING.md.
- Commit messages: `type(scope): summary`, then why, the commands run, and measurements. Performance commits carry interleaved before/after numbers with CPU model, cores and flags.
- Repository is public: no internal links or names, no security findings.
