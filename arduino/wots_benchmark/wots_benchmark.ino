/*
 * Time-Duration Benchmark of Cryptographic Methods -- MCU / Arduino port
 * =====================================================================
 * Companion to crypto_benchmark.py (Pauth "Trust Primitives" comparison).
 *
 * This sketch times the HASH-BASED trust primitive on a microcontroller:
 *   * SHA-256        the building block of every hash-based scheme
 *   * WOTS+          (n=32, w=16) the raw one-time signature the Pauth doc
 *                    centers on -- same parameters and construction as the
 *                    WOTS+ row in crypto_benchmark.py (fixed checksum +
 *                    per-chain addressing).
 *
 * Why only these on an MCU:
 *   ECDSA needs a bignum/EC library (e.g. micro-ecc); see README.
 *   ML-DSA / SLH-DSA (FIPS 204/205) need tens of KB of RAM for keys and
 *   signatures and a real PQC build -- use pqm4 on a Cortex-M4. See README.
 *
 * Self-contained: no external libraries, compiles on AVR / ESP32 / M4 / RP2040.
 *
 * RAM: holds sk + pk + sig (3 x 2144 B ~= 6.5 KB). Fits ESP32, M4, RP2040,
 *      SAMD. Does NOT fit an Uno (2 KB) -- use a bigger board, or see README
 *      for the streamed-key variant.
 *
 * Output: prints results over Serial (115200) in the same layout as the
 *         Python harness (median over many trials, plus key/signature sizes).
 */

#include <Arduino.h>
#include <string.h>
#include <stdint.h>

// ===========================================================================
// SHA-256  (public-domain implementation, Brad Conte)
// ===========================================================================

typedef struct {
  uint8_t  data[64];
  uint32_t datalen;
  uint64_t bitlen;
  uint32_t state[8];
} SHA256_CTX;

#define ROTR(a, b) (((a) >> (b)) | ((a) << (32 - (b))))
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)  (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define EP1(x)  (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static const uint32_t k256[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]) {
  uint32_t a, b, c, d, e, f, g, h, i, j, t1, t2, m[64];
  for (i = 0, j = 0; i < 16; ++i, j += 4)
    m[i] = (data[j] << 24) | (data[j+1] << 16) | (data[j+2] << 8) | (data[j+3]);
  for (; i < 64; ++i)
    m[i] = SIG1(m[i-2]) + m[i-7] + SIG0(m[i-15]) + m[i-16];

  a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
  e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

  for (i = 0; i < 64; ++i) {
    t1 = h + EP1(e) + CH(e, f, g) + k256[i] + m[i];
    t2 = EP0(a) + MAJ(a, b, c);
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
  ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(SHA256_CTX *ctx) {
  ctx->datalen = 0; ctx->bitlen = 0;
  ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
  ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
  ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
  ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(SHA256_CTX *ctx, const uint8_t *data, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    ctx->data[ctx->datalen] = data[i];
    ctx->datalen++;
    if (ctx->datalen == 64) {
      sha256_transform(ctx, ctx->data);
      ctx->bitlen += 512;
      ctx->datalen = 0;
    }
  }
}

static void sha256_final(SHA256_CTX *ctx, uint8_t hash[]) {
  uint32_t i = ctx->datalen;
  ctx->data[i++] = 0x80;
  if (ctx->datalen < 56) {
    while (i < 56) ctx->data[i++] = 0x00;
  } else {
    while (i < 64) ctx->data[i++] = 0x00;
    sha256_transform(ctx, ctx->data);
    memset(ctx->data, 0, 56);
  }
  ctx->bitlen += (uint64_t)ctx->datalen * 8;
  for (int b = 0; b < 8; ++b)
    ctx->data[63 - b] = (uint8_t)(ctx->bitlen >> (8 * b));
  sha256_transform(ctx, ctx->data);
  for (i = 0; i < 8; ++i)
    for (int b = 0; b < 4; ++b)
      hash[i * 4 + b] = (uint8_t)(ctx->state[i] >> (24 - b * 8));
}

// ===========================================================================
// WOTS+  (n=32, w=16) -- mirrors WOTSPlus in crypto_benchmark.py
// ===========================================================================

#define WN    32           // hash output bytes (SHA-256)
#define WW    16           // Winternitz parameter
#define WLGW  4            // log2(w)
#define WLEN1 64           // ceil(8n / lg w)
#define WLEN2 3            // checksum digits
#define WLEN  (WLEN1 + WLEN2)   // 67

static uint8_t g_sk[WLEN][WN];
static uint8_t g_pk[WLEN][WN];
static uint8_t g_sig[WLEN][WN];
static uint8_t g_pub_seed[WN];

// H(out) = SHA256(pub_seed || addr8 || idx_2be || x)
static void wots_H(uint8_t out[WN], const uint8_t pub_seed[WN],
                   const uint8_t addr[8], uint16_t idx, const uint8_t x[WN]) {
  SHA256_CTX ctx;
  uint8_t idx_be[2] = { (uint8_t)(idx >> 8), (uint8_t)(idx & 0xFF) };
  sha256_init(&ctx);
  sha256_update(&ctx, pub_seed, WN);
  sha256_update(&ctx, addr, 8);
  sha256_update(&ctx, idx_be, 2);
  sha256_update(&ctx, x, WN);
  sha256_final(&ctx, out);
}

// 8-byte big-endian per-chain address (domain separation).
static void wots_addr(uint8_t out[8], uint16_t chain) {
  memset(out, 0, 8);
  out[6] = (uint8_t)(chain >> 8);
  out[7] = (uint8_t)(chain & 0xFF);
}

// hash chain: out = H^steps(in), stepping the step-index from `start`.
static void wots_chain(uint8_t out[WN], const uint8_t in[WN],
                       uint16_t start, uint16_t steps,
                       const uint8_t pub_seed[WN], const uint8_t addr[8]) {
  uint8_t tmp[WN];
  memcpy(tmp, in, WN);
  for (uint16_t i = start; i < start + steps; ++i)
    wots_H(tmp, pub_seed, addr, i, tmp);
  memcpy(out, tmp, WN);
}

// message -> WLEN base-w digits, with left-aligned checksum (RFC 8391).
static void wots_msg_to_base_w(const uint8_t *msg, size_t msglen, uint8_t b[WLEN]) {
  SHA256_CTX ctx;
  uint8_t digest[WN];
  sha256_init(&ctx);
  sha256_update(&ctx, msg, msglen);
  sha256_final(&ctx, digest);

  // w=16 -> each digit is a nibble; 32 bytes -> 64 digits = WLEN1
  for (int i = 0; i < WN; ++i) {
    b[2 * i]     = digest[i] >> 4;
    b[2 * i + 1] = digest[i] & 0x0F;
  }
  uint32_t checksum = 0;
  for (int i = 0; i < WLEN1; ++i) checksum += (WW - 1 - b[i]);
  // left-align: shift = (8 - (WLEN2*WLGW) % 8) % 8 = 4 for these params
  checksum <<= ((8 - (WLEN2 * WLGW) % 8) % 8);
  // ceil(WLEN2*WLGW / 8) = 2 bytes -> 3 nibbles
  uint8_t cs[2] = { (uint8_t)((checksum >> 8) & 0xFF), (uint8_t)(checksum & 0xFF) };
  b[WLEN1 + 0] = cs[0] >> 4;
  b[WLEN1 + 1] = cs[0] & 0x0F;
  b[WLEN1 + 2] = cs[1] >> 4;
}

static void wots_keygen(void) {
  uint8_t sk_seed[WN];
  random_bytes(sk_seed, WN);
  random_bytes(g_pub_seed, WN);
  for (uint16_t i = 0; i < WLEN; ++i) {
    // sk[i] = SHA256(sk_seed || i_2be)
    SHA256_CTX ctx;
    uint8_t i_be[2] = { (uint8_t)(i >> 8), (uint8_t)(i & 0xFF) };
    sha256_init(&ctx);
    sha256_update(&ctx, sk_seed, WN);
    sha256_update(&ctx, i_be, 2);
    sha256_final(&ctx, g_sk[i]);
  }
  uint8_t addr[8];
  for (uint16_t i = 0; i < WLEN; ++i) {
    wots_addr(addr, i);
    wots_chain(g_pk[i], g_sk[i], 0, WW - 1, g_pub_seed, addr);
  }
}

static void wots_sign(const uint8_t *msg, size_t msglen) {
  uint8_t b[WLEN], addr[8];
  wots_msg_to_base_w(msg, msglen, b);
  for (uint16_t i = 0; i < WLEN; ++i) {
    wots_addr(addr, i);
    wots_chain(g_sig[i], g_sk[i], 0, b[i], g_pub_seed, addr);
  }
}

static bool wots_verify(const uint8_t *msg, size_t msglen) {
  uint8_t b[WLEN], addr[8], val[WN];
  wots_msg_to_base_w(msg, msglen, b);
  for (uint16_t i = 0; i < WLEN; ++i) {
    wots_addr(addr, i);
    wots_chain(val, g_sig[i], b[i], (WW - 1) - b[i], g_pub_seed, addr);
    if (memcmp(val, g_pk[i], WN) != 0) return false;
  }
  return true;
}

// ===========================================================================
// RNG -- xorshift32 (benchmark only; NOT cryptographically secure)
// ===========================================================================
static uint32_t g_rng = 0;
static uint32_t xorshift32(void) {
  g_rng ^= g_rng << 13; g_rng ^= g_rng >> 17; g_rng ^= g_rng << 5;
  return g_rng;
}
void random_bytes(uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(xorshift32() & 0xFF);
}

// ===========================================================================
// Timing harness -- mirrors time_op() in the Python version (median of N)
// ===========================================================================

#define WARMUP        3
#define ITERS_SHA     200
#define ITERS_KEYGEN  20
#define ITERS_SIGN    40
#define ITERS_VERIFY  40

// message: same content/length (110 B) as the Python MESSAGE
static const char *MESSAGE =
  "Pauth tactical-edge authentication payload :: "
  "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
static size_t MSGLEN;

static unsigned long g_samples[ITERS_SHA];  // largest sample buffer

static unsigned long median_us(unsigned long *s, int n) {
  // insertion sort (n is small)
  for (int i = 1; i < n; ++i) {
    unsigned long key = s[i];
    int j = i - 1;
    while (j >= 0 && s[j] > key) { s[j + 1] = s[j]; --j; }
    s[j + 1] = key;
  }
  return (n & 1) ? s[n / 2] : (s[n / 2 - 1] + s[n / 2]) / 2;
}

static void print_ms(const char *label, unsigned long us) {
  Serial.print(label);
  Serial.print(us / 1000.0, 4);
  Serial.println(" ms");
}

void setup() {
  Serial.begin(115200);
  while (!Serial) { /* wait for USB serial on native-USB boards */ }
  delay(200);

  // seed RNG from boot timing (benchmark-only entropy)
  g_rng = (uint32_t)micros() ^ 0xA5A5A5A5u;
  if (g_rng == 0) g_rng = 1;
  MSGLEN = strlen(MESSAGE);

  Serial.println(F("=============================================================="));
  Serial.println(F("MCU BENCHMARK -- hash-based trust primitive (Pauth)"));
  Serial.println(F("=============================================================="));
  Serial.print(F("message size: ")); Serial.print(MSGLEN); Serial.println(F(" bytes"));
  Serial.println();

  // --- SHA-256 (one 110-byte message) ---
  uint8_t digest[WN];
  for (int i = 0; i < WARMUP; ++i) {
    SHA256_CTX c; sha256_init(&c);
    sha256_update(&c, (const uint8_t*)MESSAGE, MSGLEN); sha256_final(&c, digest);
  }
  for (int i = 0; i < ITERS_SHA; ++i) {
    unsigned long t0 = micros();
    SHA256_CTX c; sha256_init(&c);
    sha256_update(&c, (const uint8_t*)MESSAGE, MSGLEN); sha256_final(&c, digest);
    g_samples[i] = micros() - t0;
  }
  print_ms("  SHA-256          hash   ", median_us(g_samples, ITERS_SHA));

  // --- WOTS+ keygen ---
  for (int i = 0; i < WARMUP; ++i) wots_keygen();
  for (int i = 0; i < ITERS_KEYGEN; ++i) {
    unsigned long t0 = micros(); wots_keygen(); g_samples[i] = micros() - t0;
  }
  unsigned long kg = median_us(g_samples, ITERS_KEYGEN);

  // --- WOTS+ sign (re-uses the last keypair) ---
  for (int i = 0; i < WARMUP; ++i) wots_sign((const uint8_t*)MESSAGE, MSGLEN);
  for (int i = 0; i < ITERS_SIGN; ++i) {
    unsigned long t0 = micros();
    wots_sign((const uint8_t*)MESSAGE, MSGLEN);
    g_samples[i] = micros() - t0;
  }
  unsigned long sg = median_us(g_samples, ITERS_SIGN);

  // --- WOTS+ verify ---
  bool ok = wots_verify((const uint8_t*)MESSAGE, MSGLEN);
  for (int i = 0; i < WARMUP; ++i) wots_verify((const uint8_t*)MESSAGE, MSGLEN);
  for (int i = 0; i < ITERS_VERIFY; ++i) {
    unsigned long t0 = micros();
    wots_verify((const uint8_t*)MESSAGE, MSGLEN);
    g_samples[i] = micros() - t0;
  }
  unsigned long vf = median_us(g_samples, ITERS_VERIFY);

  Serial.print(F("  WOTS+ (n=32,w=16)"));
  Serial.println();
  print_ms("    keygen ", kg);
  print_ms("    sign   ", sg);
  print_ms("    verify ", vf);
  Serial.print(F("    pub key ")); Serial.print(WLEN * WN + WN); Serial.print(F(" B   sig "));
  Serial.print(WLEN * WN); Serial.print(F(" B   self-check "));
  Serial.println(ok ? F("PASS") : F("FAIL"));

  Serial.println();
  Serial.println(F("done. (ML-DSA / SLH-DSA: use pqm4 on Cortex-M4 -- see README)"));
}

void loop() { /* one-shot benchmark in setup() */ }
