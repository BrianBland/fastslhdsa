/*
 * CBMC harness: the library's splitDigest, Fors.indices and
 * Wots.chainLengths (emitted from the Zig source by the C backend, digest.c)
 * against a bit-level reading of FIPS 205, for every possible input of each
 * SHA-2 parameter set's sizes. Also: no safety check of that code fails.
 */
#include <stdint.h>
#include <stddef.h>

unsigned char nondet_uchar(void);

void fsl_panic(void) { __CPROVER_assert(0, "a safety check of the Zig code fails"); __CPROVER_assume(0); }

/* bits start..start+count-1 of x, most significant first (FIPS 205 4.4) */
static uint64_t bits_at(const uint8_t *x, unsigned start, unsigned count)
{
  uint64_t v = 0;
  for (unsigned j = 0; j < count; j++)
  {
    unsigned bit = start + j;
    v = (v << 1) | ((x[bit / 8] >> (7 - bit % 8)) & 1u);
  }
  return v;
}

#define DEFINE_CHECK(NAME, N, H, D, A, K, M)                                        \
  void fsl_split_##NAME(const void *, void *, uint64_t *, uint32_t *);            \
  void fsl_indices_##NAME(const void *, void *);                                  \
  void fsl_lengths_##NAME(const void *, void *);                                  \
  void check_split_##NAME(void)                                                   \
  {                                                                               \
    enum { md_bytes = (K * A + 7) / 8, hp = H / D, tree_bits = H - hp,            \
           tree_bytes = (tree_bits + 7) / 8, leaf_bytes = (hp + 7) / 8 };         \
    uint8_t digest[M];                                                            \
    for (unsigned i = 0; i < M; i++) digest[i] = nondet_uchar();                   \
    uint8_t md[md_bytes];                                                         \
    uint64_t tree;                                                                \
    uint32_t leaf;                                                                \
    fsl_split_##NAME(digest, md, &tree, &leaf);                                   \
    for (unsigned i = 0; i < md_bytes; i++) __CPROVER_assert(md[i] == digest[i], "md"); \
    __CPROVER_assert(tree == bits_at(digest, 8 * (md_bytes + tree_bytes) - tree_bits, tree_bits), "idx_tree"); \
    __CPROVER_assert(leaf == bits_at(digest, 8 * (md_bytes + tree_bytes + leaf_bytes) - hp, hp), "idx_leaf"); \
  }                                                                               \
  void check_indices_##NAME(void)                                                 \
  {                                                                               \
    enum { md_bytes = (K * A + 7) / 8 };                                          \
    uint8_t md[md_bytes];                                                         \
    for (unsigned i = 0; i < md_bytes; i++) md[i] = nondet_uchar();                \
    uint32_t indices[K];                                                          \
    fsl_indices_##NAME(md, indices);                                              \
    for (unsigned i = 0; i < K; i++) __CPROVER_assert(indices[i] == bits_at(md, i * A, A), "FORS index"); \
  }                                                                               \
  void check_lengths_##NAME(void)                                                 \
  {                                                                               \
    enum { len1 = 2 * N, len = 2 * N + 3 };                                       \
    uint8_t message[N];                                                           \
    for (unsigned i = 0; i < N; i++) message[i] = nondet_uchar();                  \
    uint32_t lengths[len];                                                        \
    fsl_lengths_##NAME(message, lengths);                                         \
    uint32_t checksum = 0;                                                        \
    for (unsigned i = 0; i < len1; i++)                                           \
    {                                                                             \
      uint32_t digit = (uint32_t)bits_at(message, 4 * i, 4);                      \
      __CPROVER_assert(lengths[i] == digit, "message digit");                    \
      checksum += 15 - digit;                                                     \
    }                                                                             \
    /* len2 = 3 digits of the checksum shifted left by 4 (Algorithm 7) */         \
    checksum <<= 4;                                                               \
    __CPROVER_assert(lengths[len1] == ((checksum >> 12) & 15), "checksum digit 0"); \
    __CPROVER_assert(lengths[len1 + 1] == ((checksum >> 8) & 15), "checksum digit 1"); \
    __CPROVER_assert(lengths[len1 + 2] == ((checksum >> 4) & 15), "checksum digit 2"); \
  }

DEFINE_CHECK(128s, 16, 63, 7, 12, 14, 30)
DEFINE_CHECK(128f, 16, 66, 22, 6, 33, 34)
DEFINE_CHECK(192s, 24, 63, 7, 14, 17, 39)
DEFINE_CHECK(192f, 24, 66, 22, 8, 33, 42)
DEFINE_CHECK(256s, 32, 64, 8, 14, 22, 47)
DEFINE_CHECK(256f, 32, 68, 17, 9, 35, 49)
