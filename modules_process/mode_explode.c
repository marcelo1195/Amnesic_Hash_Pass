/*
 * Explode mode: key stretching followed by output expansion.
 *
 * The whole procedure is defined so that it can be reproduced by hand with
 * standard tools (sha256sum / sha512sum / b3sum, printf). See README.md,
 * section "Explode mode specification", and tests/reproduce_explode.sh.
 *
 *   1. T = salt || input                      (salt is empty by default)
 *   2. Repeat `rounds` times: T = H(T)        (raw digest bytes, full size)
 *   3. Expand T to `length` bytes:
 *        SHA-256 / SHA-512 (counter mode):
 *          block_0 = H(T)
 *          block_i = H(T || decimal(i))       for i = 1, 2, 3, ...
 *          output  = block_0 || block_1 || ... truncated to `length`
 *        BLAKE3:
 *          output  = BLAKE3-XOF(T, length)
 *
 * With the default rounds (50000), an empty salt and length <= digest size,
 * the SHA output is identical to earlier releases (H applied 50001 times).
 * Earlier releases did no stretching for BLAKE3: --algo blake3-legacy defaults
 * to 0 rounds and reproduces those outputs.
 */
#include <stdio.h>
#include <string.h>
#include "amnesic.h"
#include "crypto_api.h"
#include "blake3.h"
#include "sha256.h"
#include "sha512.h"
#include "memory.h"

#define EXPLODE_MAX_DIGEST 64
/* Largest salt accepted: keeps salt || input inside one fixed, wiped buffer. */
#define EXPLODE_MAX_SALT 1024

static void hash_full(CryptoAlgo algo, const uint8_t *in, size_t in_len, uint8_t *out) {
    switch (algo) {
        case ALGO_SHA256: sha256_hash(in, in_len, out); break;
        case ALGO_SHA512: sha512_hash(in, in_len, out); break;
        case ALGO_BLAKE3_LEGACY: blake3_hash_legacy(in, in_len, out, BLAKE3_OUT_LEN); break;
        default:          blake3_hash(in, in_len, out, BLAKE3_OUT_LEN); break;
    }
}

size_t explode_default_length(CryptoAlgo algo) {
    /* SHA defaults keep the output of earlier releases (digest size).
     * BLAKE3 keeps its earlier default of 64 bytes. */
    return (algo == ALGO_BLAKE3 || algo == ALGO_BLAKE3_LEGACY) ? 64 : get_crypto_digest_size(algo);
}

int execute_mode_explode(CryptoAlgo algo,
                         const unsigned char *input, size_t input_len,
                         const unsigned char *salt, size_t salt_len,
                         unsigned long rounds,
                         size_t req_length,
                         unsigned char *output, size_t max_out_len, size_t *out_len) {
    if (!input || !output || !out_len || (salt_len > 0 && !salt)) {
        return AMNESIC_ERR_ARGS;
    }
    if (algo != ALGO_SHA256 && algo != ALGO_SHA512 && algo != ALGO_BLAKE3 && algo != ALGO_BLAKE3_LEGACY) {
        return AMNESIC_ERR_ALGO;
    }
    if (salt_len > EXPLODE_MAX_SALT || input_len > MAX_INPUT_SIZE) {
        return AMNESIC_ERR_ARGS;
    }

    size_t target_len = (req_length > 0) ? req_length : explode_default_length(algo);
    if (target_len > max_out_len || target_len > MAX_LENGTH) {
        return AMNESIC_ERR_LENGTH;
    }

    size_t digest_size = get_crypto_digest_size(algo);

    /* Step 1: T = salt || input. T starts as the message and becomes a digest
     * after the first round. */
    static unsigned char message[EXPLODE_MAX_SALT + MAX_INPUT_SIZE];
    size_t t_len = 0;
    if (salt_len > 0) {
        memcpy(message, salt, salt_len);
    }
    memcpy(message + salt_len, input, input_len);
    t_len = salt_len + input_len;

    uint8_t t[EXPLODE_MAX_DIGEST];
    uint8_t tmp[EXPLODE_MAX_DIGEST + 16];
    const uint8_t *t_ptr = message;

    /* Step 2: stretching. */
    for (unsigned long r = 0; r < rounds; r++) {
        hash_full(algo, t_ptr, t_len, tmp);
        memcpy(t, tmp, digest_size);
        t_ptr = t;
        t_len = digest_size;
    }

    /* Step 3: expansion. */
    if (algo == ALGO_BLAKE3) {
        blake3_hash(t_ptr, t_len, output, target_len);
    } else if (algo == ALGO_BLAKE3_LEGACY) {
        blake3_hash_legacy(t_ptr, t_len, output, target_len);
    } else {
        /* Counter mode block input: T || decimal(i). T here is either the
         * stretched digest or, with --rounds 0, the original message. */
        static unsigned char block_in[EXPLODE_MAX_SALT + MAX_INPUT_SIZE + 16];
        memcpy(block_in, t_ptr, t_len);

        size_t produced = 0;
        for (unsigned long i = 0; produced < target_len; i++) {
            size_t in_len = t_len;
            if (i > 0) {
                int n = snprintf((char *)block_in + t_len, 16, "%lu", i);
                in_len += (size_t)n;
            }
            hash_full(algo, block_in, in_len, tmp);
            size_t take = target_len - produced;
            if (take > digest_size) take = digest_size;
            memcpy(output + produced, tmp, take);
            produced += take;
        }
        secure_wipe(block_in, sizeof(block_in));
    }

    *out_len = target_len;
    secure_wipe(message, sizeof(message));
    secure_wipe(t, sizeof(t));
    secure_wipe(tmp, sizeof(tmp));
    return AMNESIC_SUCCESS;
}
