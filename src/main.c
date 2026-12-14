#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "amnesic.h"
#include "pipeline.h"
#include "terminal.h"
#include "module_registry.h"

#define DEFAULT_EXPLODE_ROUNDS 50000UL
#define MAX_EXPLODE_ROUNDS 100000000UL
#define MAX_SALT_LEN 1024

/* Strict decimal parser: the whole string must be a number within [min, max]. */
static bool parse_ulong(const char *s, unsigned long min, unsigned long max, unsigned long *out) {
    if (!s || *s == '\0' || *s == '-' || *s == '+' || *s == ' ') {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < min || v > max) {
        return false;
    }
    *out = v;
    return true;
}

static void print_usage(const char *prog_name) {
    printf("================================================================================\n");
    printf("  AMNESIC HASHER - Air-Gapped High-Entropy Passkey Generator\n");
    printf("================================================================================\n\n");
    printf("USAGE:\n");
    printf("  %s [MODE] [OPTIONS]\n\n", prog_name);
    printf("MODES (Select One):\n");
    printf("  --simple              Direct 1:1 hashing (Default mode)\n");
    printf("  --process <N>         Execute drop-in transformation variant <N>\n");
    printf("  --explode             Key stretching + output expansion (see README)\n\n");
    printf("EXPLODE OPTIONS:\n");
    printf("  --rounds <N>          Stretching rounds T = H(T) (default %lu; 0 = none)\n", DEFAULT_EXPLODE_ROUNDS);
    printf("  --salt <text>         Prepended to the input before stretching (not secret:\n");
    printf("                        it is visible in the process list and shell history)\n\n");
    printf("TERMINAL & ANTI-FORENSICS:\n");
    printf("  -t, --terminal        Launch interactive popup window; leaves zero trace in\n");
    printf("                        your main terminal history. Self-destructs on completion.\n\n");
    printf("CRYPTOGRAPHIC ENGINES:\n");
    printf("  --algo <engine>       Hash engine: sha512 (default), sha256, blake3\n");
    printf("                        blake3-legacy: compatibility only, reproduces keys made\n");
    printf("                        by releases before the BLAKE3 fix (see CHANGELOG.md)\n\n");
    printf("OUTPUT ENCODERS & FORMATTING:\n");
    printf("  --encode <format>     Output encoder: hex (default), base64, base85\n");
    printf("  --length <bytes>      Output length in bytes, 1-%d (BLAKE3 / Explode)\n\n", MAX_LENGTH);
    printf("INPUT SOURCES & UTILITIES:\n");
    printf("  --file <path>         Read raw input vector from file\n");
    printf("  --list-variants       List all registered drop-in processing variants\n");
    printf("  -h, --help            Display this comprehensive help menu\n\n");
    printf("EXAMPLES:\n");
    printf("  # Interactive popup terminal mode (Leaves 0 trace in shell history):\n");
    printf("  %s -t --algo sha512 --encode base64\n\n", prog_name);
    printf("  # Fast simple mode piped input (Default: SHA-512 Hex):\n");
    printf("  echo -n \"secret\" | %s --simple\n\n", prog_name);
    printf("  # Execute Variant 1 (Sequential Cascade Hashing):\n");
    printf("  echo -n \"secret\" | %s --process 1 --algo sha512 --encode hex\n\n", prog_name);
    printf("================================================================================\n");
}

int main(int argc, char *argv[]) {
    PipelineConfig config = {
        .mode = MODE_SIMPLE,
        .algo = ALGO_SHA512,  /* Default algorithm: SHA-512 */
        .encoding = ENCODE_HEX,
        .variant_id = 0,
        .length = 0,
        .file_path = NULL,
        .use_terminal = false,
        .is_child_terminal = false,
        .salt = NULL,
        .rounds = DEFAULT_EXPLODE_ROUNDS
    };

    bool mode_selected = false;
    bool salt_given = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return AMNESIC_SUCCESS;
        }

        if (strcmp(argv[i], "--list-variants") == 0) {
            list_registered_variants();
            return AMNESIC_SUCCESS;
        }

        if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--terminal") == 0) {
            config.use_terminal = true;
        } else if (strcmp(argv[i], "--child-terminal") == 0) {
            config.is_child_terminal = true;
        } else if (strcmp(argv[i], "--simple") == 0) {
            config.mode = MODE_SIMPLE;
            config.mode_explicit = true;
            mode_selected = true;
        } else if (strcmp(argv[i], "--process") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --process requires variant ID argument.\n");
                return AMNESIC_ERR_ARGS;
            }
            config.mode = MODE_PROCESS;
            config.variant_id = atoi(argv[++i]);
            config.mode_explicit = true;
            config.variant_explicit = true;
            mode_selected = true;
        } else if (strcmp(argv[i], "--explode") == 0) {
            config.mode = MODE_EXPLODE;
            config.mode_explicit = true;
            mode_selected = true;
        } else if (strcmp(argv[i], "--algo") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --algo requires algorithm name.\n");
                return AMNESIC_ERR_ARGS;
            }
            i++;
            config.algo_explicit = true;
            if (strcmp(argv[i], "sha256") == 0) {
                config.algo = ALGO_SHA256;
            } else if (strcmp(argv[i], "sha512") == 0) {
                config.algo = ALGO_SHA512;
            } else if (strcmp(argv[i], "blake3") == 0) {
                config.algo = ALGO_BLAKE3;
            } else if (strcmp(argv[i], "blake3-legacy") == 0) {
                config.algo = ALGO_BLAKE3_LEGACY;
            } else {
                fprintf(stderr, "Error: Unknown algorithm '%s'.\n", argv[i]);
                return AMNESIC_ERR_ALGO;
            }
        } else if (strcmp(argv[i], "--encode") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --encode requires encoding format.\n");
                return AMNESIC_ERR_ARGS;
            }
            i++;
            config.encode_explicit = true;
            if (strcmp(argv[i], "hex") == 0) {
                config.encoding = ENCODE_HEX;
            } else if (strcmp(argv[i], "base64") == 0) {
                config.encoding = ENCODE_BASE64;
            } else if (strcmp(argv[i], "base85") == 0) {
                config.encoding = ENCODE_BASE85;
            } else {
                fprintf(stderr, "Error: Unknown encoder '%s'.\n", argv[i]);
                return AMNESIC_ERR_ENCODER;
            }
        } else if (strcmp(argv[i], "--length") == 0) {
            unsigned long len = 0;
            if (i + 1 >= argc || !parse_ulong(argv[i + 1], 1, MAX_LENGTH, &len)) {
                fprintf(stderr, "Error: --length requires a byte count between 1 and %d.\n", MAX_LENGTH);
                return AMNESIC_ERR_ARGS;
            }
            i++;
            config.length = (size_t)len;
        } else if (strcmp(argv[i], "--rounds") == 0) {
            if (i + 1 >= argc || !parse_ulong(argv[i + 1], 0, MAX_EXPLODE_ROUNDS, &config.rounds)) {
                fprintf(stderr, "Error: --rounds requires a number between 0 and %lu.\n", MAX_EXPLODE_ROUNDS);
                return AMNESIC_ERR_ARGS;
            }
            i++;
            config.rounds_explicit = true;
        } else if (strcmp(argv[i], "--salt") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --salt requires a value.\n");
                return AMNESIC_ERR_ARGS;
            }
            config.salt = argv[++i];
            if (strlen(config.salt) > MAX_SALT_LEN) {
                fprintf(stderr, "Error: --salt is limited to %d bytes.\n", MAX_SALT_LEN);
                return AMNESIC_ERR_ARGS;
            }
            salt_given = true;
        } else if (strcmp(argv[i], "--file") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --file requires file path.\n");
                return AMNESIC_ERR_ARGS;
            }
            config.file_path = argv[++i];
        } else {
            fprintf(stderr, "Error: Unknown argument '%s'. Use --help for usage.\n", argv[i]);
            return AMNESIC_ERR_ARGS;
        }
    }

    if (!mode_selected) {
        config.mode = MODE_SIMPLE;
    }

    /* Earlier releases did no stretching for BLAKE3 in explode mode. */
    if (config.algo == ALGO_BLAKE3_LEGACY && !config.rounds_explicit) {
        config.rounds = 0;
    }

    /* In the popup terminal the mode may still be chosen interactively. */
    bool mode_known = config.mode_explicit || !(config.use_terminal || config.is_child_terminal);
    if (mode_known && config.mode != MODE_EXPLODE && (config.rounds_explicit || salt_given)) {
        fprintf(stderr, "Error: --rounds and --salt only apply to --explode.\n");
        return AMNESIC_ERR_ARGS;
    }

    if (config.use_terminal && !config.is_child_terminal) {
        return launch_in_standalone_terminal(argc, argv);
    }

    return run_amnesic_pipeline(&config);
}
