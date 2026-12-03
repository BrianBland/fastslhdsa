/*
 * Line-oriented driver around the slhdsa-c reference implementation of
 * FIPS 205, used only by the differential harness under dst/.
 *
 * One request per line on stdin, one response per line on stdout.
 * Byte strings are hex; "-" is the empty string.
 *
 *   keygen ALG SK_SEED SK_PRF PK_SEED   -> ok SK PK
 *   sign   ALG MODE SK MSG CTX RND      -> ok SIG | err REASON
 *   verify ALG MODE PK MSG CTX SIG      -> ok 1 | ok 0 | err REASON
 *   sizes  ALG                          -> ok N PK_BYTES SK_BYTES SIG_BYTES
 *
 * ALG is a FIPS 205 name such as SLH-DSA-SHA2-128s. MODE is "internal"
 * (CTX must be "-"), "pure", or "hash:PH" with PH an ACVP hash name such as
 * SHA2-256. RND "-" selects the deterministic variant (opt_rand = PK.seed).
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "slh_dsa.h"
#include "slh_param.h"
#include "slh_prehash.h"

#define FIELD_COUNT_MAX 8
#define CONTEXT_BYTES_MAX 255
#define SECRET_KEY_BYTES_MAX 128
#define PUBLIC_KEY_BYTES_MAX 64
#define HASH_MODE_PREFIX "hash:"

typedef struct
{
  uint8_t *bytes;
  size_t length;
} buffer_t;

static const slh_param_t *const parameter_sets[] = {
    &slh_dsa_sha2_128s,  &slh_dsa_shake_128s, &slh_dsa_sha2_128f,
    &slh_dsa_shake_128f, &slh_dsa_sha2_192s,  &slh_dsa_shake_192s,
    &slh_dsa_sha2_192f,  &slh_dsa_shake_192f, &slh_dsa_sha2_256s,
    &slh_dsa_shake_256s, &slh_dsa_sha2_256f,  &slh_dsa_shake_256f,
};

static const slh_param_t *find_parameter_set(const char *name)
{
  size_t index;
  for (index = 0; index < sizeof(parameter_sets) / sizeof(parameter_sets[0]);
       index++)
  {
    if (strcmp(slh_alg_id(parameter_sets[index]), name) == 0)
    {
      return parameter_sets[index];
    }
  }
  return NULL;
}

static int hex_value(char digit)
{
  if (digit >= '0' && digit <= '9') return digit - '0';
  if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
  if (digit >= 'A' && digit <= 'F') return digit - 'A' + 10;
  return -1;
}

/* Returns 0 on success; the caller frees buffer->bytes in every case. */
static int parse_hex(buffer_t *buffer, const char *hex)
{
  size_t digits = strlen(hex);
  size_t index;
  buffer->length = 0;
  buffer->bytes = malloc(digits / 2 + 1);
  if (buffer->bytes == NULL) return -1;
  if (strcmp(hex, "-") == 0) return 0;
  if (digits % 2 != 0) return -1;
  for (index = 0; index < digits / 2; index++)
  {
    int high = hex_value(hex[2 * index]);
    int low = hex_value(hex[2 * index + 1]);
    if (high < 0 || low < 0) return -1;
    buffer->bytes[index] = (uint8_t)((high << 4) | low);
  }
  buffer->length = digits / 2;
  return 0;
}

static void print_hex(const uint8_t *bytes, size_t length)
{
  size_t index;
  if (length == 0)
  {
    fputs(" -", stdout);
    return;
  }
  fputc(' ', stdout);
  for (index = 0; index < length; index++)
  {
    printf("%02x", bytes[index]);
  }
}

static int has_length(const buffer_t *buffer, size_t length)
{
  return buffer->length == length;
}

static void respond_error(const char *reason) { printf("err %s\n", reason); }

static void handle_sizes(const slh_param_t *prm)
{
  printf("ok %u %zu %zu %zu\n", prm->n, slh_pk_sz(prm), slh_sk_sz(prm),
         slh_sig_sz(prm));
}

/* fields: SK_SEED SK_PRF PK_SEED */
static void handle_keygen(const slh_param_t *prm, const buffer_t *fields)
{
  uint8_t sk[SECRET_KEY_BYTES_MAX];
  uint8_t pk[PUBLIC_KEY_BYTES_MAX];
  if (!has_length(&fields[0], prm->n) || !has_length(&fields[1], prm->n) ||
      !has_length(&fields[2], prm->n))
  {
    respond_error("seed_length");
    return;
  }
  if (slh_keygen_internal(sk, pk, fields[0].bytes, fields[1].bytes,
                          fields[2].bytes, prm) != 0)
  {
    respond_error("keygen_failed");
    return;
  }
  fputs("ok", stdout);
  print_hex(sk, slh_sk_sz(prm));
  print_hex(pk, slh_pk_sz(prm));
  fputc('\n', stdout);
}

static int is_hash_mode(const char *mode)
{
  return strncmp(mode, HASH_MODE_PREFIX, strlen(HASH_MODE_PREFIX)) == 0;
}

static size_t sign_in_mode(uint8_t *sig, const slh_param_t *prm,
                           const char *mode, const buffer_t *fields,
                           const uint8_t *rnd)
{
  if (strcmp(mode, "internal") == 0)
  {
    if (fields[2].length != 0) return 0;
    return slh_sign_internal(sig, fields[1].bytes, fields[1].length,
                             fields[0].bytes, rnd, prm);
  }
  if (strcmp(mode, "pure") == 0)
  {
    return slh_sign(sig, fields[1].bytes, fields[1].length, fields[2].bytes,
                    fields[2].length, fields[0].bytes, rnd, prm);
  }
  if (is_hash_mode(mode))
  {
    return hash_slh_sign(sig, fields[1].bytes, fields[1].length,
                         fields[2].bytes, fields[2].length,
                         mode + strlen(HASH_MODE_PREFIX), fields[0].bytes, rnd,
                         prm);
  }
  return 0;
}

/* fields: SK MSG CTX RND */
static void handle_sign(const slh_param_t *prm, const char *mode,
                        const buffer_t *fields)
{
  const uint8_t *rnd = NULL;
  uint8_t *sig;
  size_t sig_length;
  if (!has_length(&fields[0], slh_sk_sz(prm)))
  {
    respond_error("sk_length");
    return;
  }
  if (fields[3].length != 0)
  {
    if (!has_length(&fields[3], prm->n))
    {
      respond_error("rnd_length");
      return;
    }
    rnd = fields[3].bytes;
  }
  if (fields[2].length > CONTEXT_BYTES_MAX)
  {
    respond_error("ctx_length");
    return;
  }
  sig = malloc(slh_sig_sz(prm));
  if (sig == NULL)
  {
    respond_error("out_of_memory");
    return;
  }
  sig_length = sign_in_mode(sig, prm, mode, fields, rnd);
  if (sig_length != slh_sig_sz(prm))
  {
    respond_error("sign_failed");
  }
  else
  {
    fputs("ok", stdout);
    print_hex(sig, sig_length);
    fputc('\n', stdout);
  }
  free(sig);
}

/* fields: PK MSG CTX SIG */
static void handle_verify(const slh_param_t *prm, const char *mode,
                          const buffer_t *fields)
{
  int valid = 0;
  if (!has_length(&fields[0], slh_pk_sz(prm)))
  {
    respond_error("pk_length");
    return;
  }
  if (fields[2].length > CONTEXT_BYTES_MAX)
  {
    respond_error("ctx_length");
    return;
  }
  if (strcmp(mode, "internal") == 0)
  {
    if (fields[2].length != 0)
    {
      respond_error("ctx_in_internal");
      return;
    }
    valid = slh_verify_internal(fields[1].bytes, fields[1].length,
                                fields[3].bytes, fields[3].length,
                                fields[0].bytes, prm);
  }
  else if (strcmp(mode, "pure") == 0)
  {
    valid = slh_verify(fields[1].bytes, fields[1].length, fields[3].bytes,
                       fields[3].length, fields[2].bytes, fields[2].length,
                       fields[0].bytes, prm);
  }
  else if (is_hash_mode(mode))
  {
    valid = hash_slh_verify(fields[1].bytes, fields[1].length,
                            fields[3].bytes, fields[3].length,
                            fields[2].bytes, fields[2].length,
                            mode + strlen(HASH_MODE_PREFIX), fields[0].bytes,
                            prm);
  }
  else
  {
    respond_error("mode");
    return;
  }
  printf("ok %d\n", valid == 1 ? 1 : 0);
}

static size_t split_fields(char *line, char **tokens)
{
  size_t count = 0;
  char *token = strtok(line, " \t\r\n");
  while (token != NULL)
  {
    if (count == FIELD_COUNT_MAX) return FIELD_COUNT_MAX + 1;
    tokens[count] = token;
    count++;
    token = strtok(NULL, " \t\r\n");
  }
  return count;
}

static void dispatch(const slh_param_t *prm, char **tokens, size_t count)
{
  buffer_t fields[FIELD_COUNT_MAX];
  size_t first_hex = strcmp(tokens[0], "keygen") == 0 ? 2 : 3;
  size_t parsed = 0;
  size_t index;
  int ok = 1;
  for (index = first_hex; index < count && ok; index++)
  {
    ok = parse_hex(&fields[parsed], tokens[index]) == 0;
    parsed++;
  }
  if (!ok)
  {
    respond_error("hex");
  }
  else if (strcmp(tokens[0], "keygen") == 0)
  {
    handle_keygen(prm, fields);
  }
  else if (strcmp(tokens[0], "sign") == 0)
  {
    handle_sign(prm, tokens[2], fields);
  }
  else
  {
    handle_verify(prm, tokens[2], fields);
  }
  for (index = 0; index < parsed; index++)
  {
    free(fields[index].bytes);
  }
}

static void handle_line(char *line)
{
  char *tokens[FIELD_COUNT_MAX];
  size_t count = split_fields(line, tokens);
  const slh_param_t *prm;
  if (count < 2 || count > FIELD_COUNT_MAX)
  {
    respond_error("field_count");
    return;
  }
  prm = find_parameter_set(tokens[1]);
  if (prm == NULL)
  {
    respond_error("parameter_set");
    return;
  }
  if (strcmp(tokens[0], "sizes") == 0 && count == 2)
  {
    handle_sizes(prm);
  }
  else if ((strcmp(tokens[0], "keygen") == 0 && count == 5) ||
           (strcmp(tokens[0], "sign") == 0 && count == 7) ||
           (strcmp(tokens[0], "verify") == 0 && count == 7))
  {
    dispatch(prm, tokens, count);
  }
  else
  {
    respond_error("command");
  }
}

int main(void)
{
  char *line = NULL;
  size_t capacity = 0;
  while (getline(&line, &capacity, stdin) != -1)
  {
    handle_line(line);
    fflush(stdout);
  }
  free(line);
  return 0;
}
