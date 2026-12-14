# Changelog

## Unreleased

### Outputs that change (read before upgrading)

Keys you already use keep working with the flags in the last column.

| Command | What changes | Old output with this release |
|---|---|---|
| `--algo blake3`, any mode, input longer than 1024 bytes | Earlier releases computed BLAKE3 wrongly for multi-chunk inputs. Now matches the BLAKE3 reference (`b3sum`). | `--algo blake3-legacy` |
| `--process 1 --algo blake3`, input of 16 bytes or more | The internal block (65 bytes per input byte) exceeds 1024 bytes, so the BLAKE3 fix applies. | `--algo blake3-legacy` |
| `--explode --algo blake3` | Now stretches 50000 rounds before the XOF; earlier releases did no stretching. | `--algo blake3-legacy` (defaults to 0 rounds) or `--algo blake3 --rounds 0` for inputs up to 1024 bytes |
| `--simple --algo blake3 --length N` with N > 32 | Was silently capped at 32 bytes; now returns N bytes. The first 32 bytes are unchanged. | `--length 32` |
| `--explode --algo sha256/sha512 --length N` with N > digest size | Was silently capped at the digest size; now expanded in counter mode. The first bytes are unchanged. | `--length 32` (SHA-256) / `--length 64` (SHA-512) |

Unchanged: every SHA-256 / SHA-512 output with default options, `--simple`, `--process 1` and `--process 2` with SHA, BLAKE3 for inputs up to 1024 bytes in `--simple`.

Commands that used to be accepted and now fail with an error: `--length` outside 1-4096 or not a number, `--rounds` / `--salt` without `--explode`.

### Fixed
- BLAKE3 finalization for inputs longer than 1024 bytes (the root parent was compressed twice). Verified against the official test vectors.
- `--explode` expands SHA output beyond the digest size, stretches BLAKE3, and accepts `--rounds` and `--salt`. The procedure is documented in README.md and checked by `tests/cli_tests.sh` against a coreutils-only recipe.

### Added
- `--rounds` and `--salt` for `--explode`.
- `--algo blake3-legacy` to recover keys made by earlier releases.
