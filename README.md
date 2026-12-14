# Amnesic Hasher

**Amnesic Hasher** is an air-gapped, modular Command-Line Interface (CLI) utility written in pure C (C99). It is designed to deterministically transform simple input vectors into high-entropy passkeys and cryptographic seeds while guaranteeing strict anti-forensic security.

---

## Security & Anti-Forensic Principles

1. **Zero Volatile Footprint**
   - Mandatory `explicit_bzero` memory sanitization wipes all sensitive input, intermediate buffers, and output buffers before process exit.
2. **Swap Paging Prevention**
   - Memory pages are locked in physical RAM using `mlockall(MCL_CURRENT | MCL_FUTURE)` to prevent secret data from being written to Linux swap partitions or swap files (`VmSwap = 0`).
3. **Dedicated Popup Terminal Mode (`-t` / `--terminal`)**
   - Spawns an isolated interactive terminal window.
   - Leaves **zero trace** of passkeys, algorithms, or output hashes in your main shell history (`~/.bash_history`).
   - Automatically sanitizes memory and destroys the terminal window upon completion.
4. **Terminal Hygiene & Echo Suppression**
   - Disables TTY echo during interactive passkey entry to prevent shoulder surfing.
   - Clears terminal screens using VT100 control sequences (`\033[2J\033[1;1H`) before displaying output.
5. **Air-Gapped & Offline Compilation**
   - 100% self-contained code base. Requires zero external runtime or cryptographic dynamic libraries (no OpenSSL, libsodium, or network dependencies).
   - Statically compiled binary using `-static` and stripped of debug symbols.

---

## Directory Structure

```text
Amnesic_Hash_Pass/
├── Makefile                 # Static compilation rules (-static, strip, tests)
├── README.md                # Project documentation
├── DEVELOPMENT_LOG.md       # Development iteration log
├── include/
│   ├── amnesic.h            # Global macros and core definitions
│   ├── crypto_api.h         # Unified interface for cryptographic hash engines
│   ├── io_handler.h         # Silent input vector ingestion prototypes
│   ├── memory.h            # Memory locking and zeroization prototypes
│   ├── module_registry.h    # Static plugin registry prototypes
│   ├── pipeline.h          # Execution pipeline prototypes
│   └── terminal.h          # TTY echo control and VT100 clearing prototypes
├── src/
│   ├── main.c               # CLI router and argument parser
│   ├── memory.c             # mlock & explicit_bzero implementations
│   ├── terminal.c           # termios, VT100, and standalone terminal launcher
│   ├── io_handler.c         # STDIN, file, and TTY input processing
│   └── pipeline.c           # Mode -> Hash -> Encoder pipeline orchestration
├── modules_crypto/          # Standalone C Hash Engines
│   ├── sha256.c / .h        # Pure C SHA-256 implementation
│   ├── sha512.c / .h        # Pure C SHA-512 implementation
│   ├── blake3.c / .h        # Pure C BLAKE3 (XOF capable) implementation
│   └── crypto_api.c         # Unified hash dispatcher
├── modules_process/         # Operation Modes & Dispatcher
│   ├── mode_simple.c        # Direct 1:1 hashing mode
│   ├── mode_explode.c       # Iterative/XOF entropy expansion mode
│   ├── process_dispatcher.c # Variant registry lookup and routing
│   └── variants/            # Drop-in folder for custom transformation modules
│       ├── variant_1_sequential.c # Sequential Cascade Hashing (Manual Fallback)
│       └── variant_2_xor.c        # Bifurcated XOR Folding
├── modules_encode/          # Standalone Output Encoders
│   ├── encode_hex.c / .h    # Lowercase hexadecimal formatting
│   ├── encode_base64.c / .h # RFC 4648 Base64 encoding
│   └── encode_base85.c / .h # Base85 / Ascii85 encoding
└── tests/
    └── test_suite.c         # Automated unit and security verification suite
```

---

## Compilation

The utility can be compiled locally in any Linux environment with standard `gcc` tools without internet connectivity.

```bash
# Build release binary (statically linked and stripped)
make

# Build debug binary (with debugging symbols)
make debug

# Run unit and cryptographic vector tests
make test

# Clean build artifacts
make clean
```

---

## Usage & CLI Options

```bash
amnesic_hasher [MODE] [OPTIONS]
```

### Modes (Select One)
- `--simple` : Direct 1:1 hash mapping (Default mode).
- `--process <N>` : Process input using registered transformation variant `<N>`.
- `--explode` : Key stretching followed by output expansion (see the specification below).

### Explode Options
- `--rounds <N>` : Stretching rounds (default 50000, `0` disables stretching).
- `--salt <text>` : Text prepended to the input before stretching. It is a domain separator (for example the volume name), not a secret: it is visible in the process list and in shell history.

### Terminal & Anti-Forensics
- `-t`, `--terminal` : Launch interactive popup window; leaves zero trace in main shell history.

### Cryptographic Algorithms (`--algo`)
- `sha512` : SHA-512 (default algorithm)
- `sha256` : SHA-256
- `blake3` : BLAKE3 (supports arbitrary output lengths)
- `blake3-legacy` : compatibility only. Reproduces keys made with releases before the BLAKE3 fix (see `CHANGELOG.md`).

### Encoders (`--encode`)
- `hex` : Hexadecimal format (default)
- `base64` : Standard Base64 format
- `base85` : High-density Ascii85 format

### Additional Options
- `--length <N>` : Output size in bytes, 1 to 4096 (BLAKE3 / Explode mode)
- `--file <PATH>` : Read input vector from file instead of interactive TTY / STDIN
- `--list-variants` : List all registered drop-in processing variants
- `-h`, `--help` : Show help screen

---

## Examples

1. **Interactive popup terminal window (Leaves 0 trace in shell history):**
   ```bash
   ./amnesic_hasher -t --algo sha512 --encode base64
   ```

2. **Fast simple mode piped input (Default: SHA-512 Hex):**
   ```bash
   echo -n "secret" | ./amnesic_hasher --simple
   ```

3. **Execute Variant 1 (Sequential Cascade Hashing - Human Reproducible Protocol):**
   ```bash
   echo -n "secret" | ./amnesic_hasher --process 1 --algo sha512 --encode hex
   ```

4. **Expand entropy to 64 bytes using BLAKE3 XOF in Explode mode:**
   ```bash
   echo -n "MasterKey" | ./amnesic_hasher --explode --algo blake3 --length 64 --encode hex
   ```

---

## Explode Mode Specification

Explode mode is defined so that every output can be reproduced by hand with standard tools. `H` is the selected hash with its full digest (SHA-256: 32 bytes, SHA-512: 64 bytes, BLAKE3: 32 bytes).

1. `T = salt || input` (the salt is empty unless `--salt` is given)
2. Repeat `rounds` times: `T = H(T)` (raw digest bytes)
3. Expand `T` to `length` bytes:
   - **SHA-256 / SHA-512**, counter mode: `block_0 = H(T)`, `block_i = H(T || "i")` where `"i"` is the decimal counter as ASCII (`1`, `2`, ...). The output is `block_0 || block_1 || ...` truncated to `length`.
   - **BLAKE3**: `BLAKE3-XOF(T, length)`.

Defaults: 50000 rounds; length is the digest size for SHA (32 or 64) and 64 bytes for BLAKE3. With the defaults, the SHA outputs are identical to earlier releases.

Reproducing SHA-512 explode with bash and coreutils (slow with 50000 rounds, but independent of this binary):

```bash
hex2bin() { printf "$(printf '%s' "$1" | sed 's/../\\x&/g')"; }
T=$(printf '%s%s' "$SALT" "$INPUT" | od -An -v -tx1 | tr -d ' \n')
for ((i = 0; i < 50000; i++)); do T=$(hex2bin "$T" | sha512sum | cut -d' ' -f1); done
hex2bin "$T" | sha512sum                     # block 0 (the default 64-byte output)
{ hex2bin "$T"; printf 1; } | sha512sum      # block 1, only for --length > 64
```

For BLAKE3, use `b3sum --raw` for the rounds and `b3sum --length <N>` for the last step. `tests/cli_tests.sh` checks the binary against this recipe.

---

## Creating Drop-in Processing Variants

To add a new custom transformation variant:
1. Create a new `.c` file inside `modules_process/variants/` (e.g., `variant_3_custom.c`).
2. Implement a function matching the `ProcessVariantFunc` signature:
   ```c
   int process_variant_3(CryptoAlgo algo, const unsigned char *input, size_t input_len,
                         unsigned char *output, size_t max_out_len, size_t *out_len);
   ```
3. Register the function in `modules_process/process_dispatcher.c` within the static registry array `g_variants`.
4. Recompile with `make`.
