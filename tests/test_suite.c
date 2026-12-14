#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "amnesic.h"
#include "crypto_api.h"
#include "sha256.h"
#include "sha512.h"
#include "blake3.h"
#include "module_registry.h"
#include "encode_hex.h"
#include "encode_base64.h"
#include "encode_base85.h"
#include "memory.h"

static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        if (cond) { \
            printf("[PASS] %s\n", msg); \
            g_tests_passed++; \
        } else { \
            printf("[FAIL] %s (line %d)\n", msg, __LINE__); \
            g_tests_failed++; \
        } \
    } while (0)

static void test_sha256_vector(void) {
    const char *input = "Amnesic";
    uint8_t digest[32];
    sha256_hash((const uint8_t*)input, strlen(input), digest);

    char hex[65];
    size_t hex_len = 0;
    encode_hex(digest, 32, hex, sizeof(hex), &hex_len);

    const char *expected = "14a383d9bfda75749c94daccd6b3f8d435b6124d6c37dc24f5eb558509200dd7";
    TEST_ASSERT(strcmp(hex, expected) == 0, "SHA-256 digest vector match for 'Amnesic'");
}

static void test_sha512_vector(void) {
    const char *input = "Amnesic";
    uint8_t digest[64];
    sha512_hash((const uint8_t*)input, strlen(input), digest);

    char hex[129];
    size_t hex_len = 0;
    encode_hex(digest, 64, hex, sizeof(hex), &hex_len);

    const char *expected = "fdd302ae85f0382d3b3836eada0afd689ecc2b7094ee67cd3bbc1a3aa73f9eeab7697e16a0b41c361b5a9e10db0ab49bc1ffd7ce103216e6fd9197bc2870371e";
    TEST_ASSERT(strcmp(hex, expected) == 0, "SHA-512 digest vector match for 'Amnesic'");
}

int execute_mode_explode(CryptoAlgo algo,
                         const unsigned char *input, size_t input_len,
                         const unsigned char *salt, size_t salt_len,
                         unsigned long rounds,
                         size_t req_length,
                         unsigned char *output, size_t max_out_len, size_t *out_len);

static void to_hex(const uint8_t *in, size_t len, char *hex, size_t hex_size) {
    size_t hex_len = 0;
    encode_hex(in, len, hex, hex_size, &hex_len);
}

/* Official BLAKE3 test vectors: input byte i is (i % 251); first 40 bytes of
 * the XOF output. Covers single chunk, chunk boundaries and multi-level trees. */
static void test_blake3_official_vectors(void) {
    static const struct { size_t len; const char *hex; } vectors[] = {
        { 0,    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b" },
        { 1,    "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213c3a6cb8bf623e20c" },
        { 1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11a182d27a591b0559" },
        { 1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af71cf8107265ecdaf8" },
        { 1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155" },
        { 2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a9a60bf80001410ec" },
        { 2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b687952256303096de31d71d741034" },
        { 3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd29a3f6b0b978d6608" },
        { 3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd39a27ae3b79d68d89" },
        { 4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e9690289e9409ddb1b99" }
    };
    static uint8_t input[4096];
    for (size_t i = 0; i < sizeof(input); i++) input[i] = (uint8_t)(i % 251);

    for (size_t v = 0; v < sizeof(vectors) / sizeof(vectors[0]); v++) {
        uint8_t out[40];
        char hex[81], msg[96];
        blake3_hash(input, vectors[v].len, out, sizeof(out));
        to_hex(out, sizeof(out), hex, sizeof(hex));
        snprintf(msg, sizeof(msg), "BLAKE3 official vector, %lu-byte input", (unsigned long)vectors[v].len);
        TEST_ASSERT(strcmp(hex, vectors[v].hex) == 0, msg);
    }

    /* The legacy engine must match for single-chunk inputs and differ beyond. */
    uint8_t a[32], b[32];
    blake3_hash(input, 1024, a, 32);
    blake3_hash_legacy(input, 1024, b, 32);
    TEST_ASSERT(memcmp(a, b, 32) == 0, "BLAKE3 legacy equals BLAKE3 up to 1024 bytes");
    blake3_hash(input, 1025, a, 32);
    blake3_hash_legacy(input, 1025, b, 32);
    TEST_ASSERT(memcmp(a, b, 32) != 0, "BLAKE3 legacy keeps the old (wrong) result above 1024 bytes");
}

static void test_explode_vectors(void) {
    static uint8_t out[128];
    size_t out_len = 0;
    char hex[257];
    const unsigned char *in = (const unsigned char *)"secret";

    /* Default SHA-512 explode must match earlier releases. */
    int ret = execute_mode_explode(ALGO_SHA512, in, 6, NULL, 0, 50000, 0, out, sizeof(out), &out_len);
    to_hex(out, out_len, hex, sizeof(hex));
    TEST_ASSERT(ret == AMNESIC_SUCCESS && out_len == 64 && strcmp(hex,
        "b49552bd80b15e01fa1b0f7362260e18ea6edffb12370cfd1c26ed5823c6b7e0"
        "760b21a1e31dbe16585e751bd524ac32602f2a0fd7a78a686e2e9cefb32c7419") == 0,
        "Explode SHA-512 default output unchanged from earlier releases");

    /* BLAKE3 explode: 50000 rounds of BLAKE3, then 64-byte XOF. */
    ret = execute_mode_explode(ALGO_BLAKE3, in, 6, NULL, 0, 50000, 0, out, sizeof(out), &out_len);
    to_hex(out, out_len, hex, sizeof(hex));
    TEST_ASSERT(ret == AMNESIC_SUCCESS && out_len == 64 && strcmp(hex,
        "ace011f8c82fc7bd5de055d6c6febad11c2defa818df3259209371bf8969dc71"
        "53b3daf892b6d77810515298fce0b4dc1259ba114d4b9d307c68e5f89d534083") == 0,
        "Explode BLAKE3 stretches 50000 rounds (matches python blake3)");

    /* SHA-256 with salt, 1000 rounds, 80-byte counter-mode expansion. */
    ret = execute_mode_explode(ALGO_SHA256, in, 6, (const unsigned char *)"vault", 5, 1000, 80, out, sizeof(out), &out_len);
    to_hex(out, out_len, hex, sizeof(hex));
    TEST_ASSERT(ret == AMNESIC_SUCCESS && out_len == 80 && strcmp(hex,
        "fadcba66500a9766439783296f306349af6e5efa08efe3e1f9e034617e8bce03"
        "50eea48a95c279ba82931321f03497b33355ffc5ecbe7a7c7d44667ac6c209ee"
        "2e6677e560826b31c380b9ccc286013a") == 0,
        "Explode SHA-256 salt + rounds + expansion matches the documented recipe");
}

static void test_base64_encoder(void) {
    const char *input = "Amnesic Hasher Test";
    char b64[128];
    size_t out_len = 0;
    encode_base64((const unsigned char*)input, strlen(input), b64, sizeof(b64), &out_len);

    /* RFC 4648 Base64 for "Amnesic Hasher Test" */
    const char *expected = "QW1uZXNpYyBIYXNoZXIgVGVzdA==";
    TEST_ASSERT(strcmp(b64, expected) == 0, "Base64 encoder RFC 4648 output match");
}

static void test_base85_encoder(void) {
    const unsigned char input[] = { 0x01, 0x02, 0x03, 0x04 };
    char b85[32];
    size_t out_len = 0;
    encode_base85(input, 4, b85, sizeof(b85), &out_len);

    TEST_ASSERT(out_len == 5, "Base85 4-byte chunk encodes to exactly 5 characters");
}

static void test_memory_zeroization(void) {
    char secret[64];
    memset(secret, 'A', sizeof(secret));
    secure_wipe(secret, sizeof(secret));

    int non_zero_count = 0;
    for (size_t i = 0; i < sizeof(secret); i++) {
        if (secret[i] != 0) non_zero_count++;
    }

    TEST_ASSERT(non_zero_count == 0, "secure_wipe zeroizes memory completely");
}

static void test_variant_1_cascade(void) {
    const ProcessVariant *v1 = get_variant_by_id(1);
    TEST_ASSERT(v1 != NULL && v1->process_func != NULL, "Variant 1 function pointer valid");

    if (v1 && v1->process_func) {
        const char *input = "test";
        unsigned char raw_out[64];
        size_t out_len = 0;

        int ret = v1->process_func(ALGO_SHA512, (const unsigned char*)input, strlen(input), raw_out, sizeof(raw_out), &out_len);
        TEST_ASSERT(ret == AMNESIC_SUCCESS, "Variant 1 execution success");

        char hex[129];
        size_t hex_len = 0;
        encode_hex(raw_out, out_len, hex, sizeof(hex), &hex_len);

        const char *expected = "b168776df40a395b01945999770ff8f6e7ba5b721d09d967ab9a08feeec68906fb727db283079242fc5a811c42ef82afa8c1ebfb1742fd7cf0eefd733cb1fff0";
        TEST_ASSERT(strcmp(hex, expected) == 0, "Variant 1 SHA-512 cascade vector matches manual bash calculation");
    }
}

static void test_variant_registry(void) {
    size_t count = get_registered_variants_count();
    TEST_ASSERT(count >= 2, "Module registry contains at least 2 variants");

    const ProcessVariant *v1 = get_variant_by_id(1);
    TEST_ASSERT(v1 != NULL && v1->id == 1, "Variant 1 registry retrieval");

    const ProcessVariant *v2 = get_variant_by_id(2);
    TEST_ASSERT(v2 != NULL && v2->id == 2, "Variant 2 registry retrieval");
}

int main(void) {
    printf("=== AMNESIC HASHER AUTOMATED TEST SUITE ===\n\n");

    test_sha256_vector();
    test_sha512_vector();
    test_blake3_official_vectors();
    test_explode_vectors();
    test_base64_encoder();
    test_base85_encoder();
    test_memory_zeroization();
    test_variant_registry();
    test_variant_1_cascade();

    printf("\nTest Summary: %d Passed, %d Failed\n", g_tests_passed, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
