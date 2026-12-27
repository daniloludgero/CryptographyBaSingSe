/*
 * Karatsuba diádico para a camada MDS da RSD-S, em lote de 16 blocos, contra a
 * base de bits que o núcleo usa hoje.
 *
 * A matriz é M[i][j] = alpha^i * c[i ^ p(j)], com c[k] = 1/(32+k) e
 * p(j) = (5j+1) mod 32 — ou seja, a menos de permutação de colunas e escala de
 * linhas, ela é DIADICA: depende só de i ^ j. Produto diádico é convolução XOR,
 * e convolução XOR aceita recursão de Karatsuba: T(2n) = 3 T(n), logo 32x32 =
 * 1024 multiplicações caem para 3^5 = 243.
 *
 * As 243 multiplicações são por CONSTANTE (as folhas da recursão são
 * combinações fixas dos c[k]), e multiplicar por constante em GF(2^16) é um
 * mapa F2-linear, que cabe em 4 tabelas de nibble lidas por vpshufb — a mesma
 * máquina que o núcleo usa na S-box.
 *
 * O lote existe porque a recursão opera sobre escalares: com 16 blocos, cada
 * "escalar" vira um ymm de 16 palavras e o AVX2 fica ocupado.
 *
 * Compilar: gcc -O3 -mavx2 -o kara kara.c
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <immintrin.h>
#include <x86intrin.h>

#define W 32
#define LOTE 16
#define POLY 0x1100Bu
#define NFOLHAS 243   /* 3^5 */

/* ---------------- GF(2^16) escalar ---------------- */
static uint16_t gmul(uint16_t a, uint16_t b) {
    uint32_t r = 0, x = a;
    for (int i = 0; i < 16; ++i) r ^= (uint32_t)(-(int32_t)((b >> i) & 1u)) & (x << i);
    for (int i = 31; i >= 16; --i) if (r >> i & 1u) r ^= (uint32_t)POLY << (i - 16);
    return (uint16_t)r;
}
static uint16_t gpow(uint16_t a, unsigned e) {
    uint16_t r = 1; while (e) { if (e & 1u) r = gmul(r, a); a = gmul(a, a); e >>= 1; } return r;
}
static uint16_t ginv(uint16_t x) { return x ? gpow(x, 65534u) : 0; }

/* ---------------- a matriz de referência ---------------- */
static uint16_t M[W][W], CDIAD[W], ALPHA[W];
static void montar_matriz(void) {
    uint16_t a = 1;
    for (int i = 0; i < W; ++i) { ALPHA[i] = a; a = gmul(a, 2); }
    for (int k = 0; k < W; ++k) CDIAD[k] = ginv((uint16_t)(W + k));
    for (int i = 0; i < W; ++i)
        for (int j = 0; j < W; ++j) {
            int pj = (5 * j + 1) % W;
            M[i][j] = gmul(ALPHA[i], ginv((uint16_t)(i ^ (W + pj))));
        }
    /* confere a forma diádica: M[i][j] == alpha^i * c[i ^ p(j)] */
    for (int i = 0; i < W; ++i)
        for (int j = 0; j < W; ++j) {
            int pj = (5 * j + 1) % W;
            if (M[i][j] != gmul(ALPHA[i], CDIAD[i ^ pj])) {
                fprintf(stderr, "forma diadica falhou em (%d,%d)\n", i, j); exit(2);
            }
        }
}

/* ---------------- tabelas de nibble, uma por constante ---------------- */
static __m256i TLO[NFOLHAS + W][4], THI[NFOLHAS + W][4];
static uint16_t FOLHA[NFOLHAS];
static int nfolha;

static void tabela_de(int slot, uint16_t c) {
    for (int p = 0; p < 4; ++p) {
        uint8_t lo[16], hi[16];
        for (int n = 0; n < 16; ++n) {
            uint16_t v = gmul(c, (uint16_t)((unsigned)n << (4 * p)));
            lo[n] = (uint8_t)(v & 0xFF); hi[n] = (uint8_t)(v >> 8);
        }
        TLO[slot][p] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)lo));
        THI[slot][p] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)hi));
    }
}

static inline __m256i mulconst(int slot, __m256i x) {
    const __m256i quinze = _mm256_set1_epi16(0x000F);
    const __m256i mb = _mm256_set1_epi16((short)0x8000);
    const __m256i ma = _mm256_set1_epi16((short)0x0080);
    __m256i acc = _mm256_setzero_si256();
    for (int p = 0; p < 4; ++p) {
        __m256i n = _mm256_and_si256(_mm256_srli_epi16(x, 4 * p), quinze);
        acc = _mm256_xor_si256(acc, _mm256_shuffle_epi8(TLO[slot][p], _mm256_or_si256(n, mb)));
        acc = _mm256_xor_si256(acc, _mm256_shuffle_epi8(THI[slot][p],
                 _mm256_or_si256(_mm256_slli_epi16(n, 8), ma)));
    }
    return acc;
}

/* ---------------- árvore de constantes: mesma ordem DFS da recursão ---------------- */
static void folhas(int n, const uint16_t *c) {
    if (n == 1) { FOLHA[nfolha++] = c[0]; return; }
    int h = n / 2;
    uint16_t cs[W / 2];
    for (int i = 0; i < h; ++i) cs[i] = (uint16_t)(c[i] ^ c[i + h]);
    folhas(h, c);       /* P */
    folhas(h, c + h);   /* Q */
    folhas(h, cs);      /* R */
}

static int ponteiro;
static void kar(int n, const __m256i *x, __m256i *out) {
    if (n == 1) { out[0] = mulconst(ponteiro++, x[0]); return; }
    int h = n / 2;
    __m256i P[W / 2], Q[W / 2], R[W / 2], xs[W / 2];
    for (int i = 0; i < h; ++i) xs[i] = _mm256_xor_si256(x[i], x[i + h]);
    kar(h, x, P);
    kar(h, x + h, Q);
    kar(h, xs, R);
    for (int i = 0; i < h; ++i) {
        __m256i pq = _mm256_xor_si256(P[i], Q[i]);
        out[i] = pq;
        out[i + h] = _mm256_xor_si256(R[i], pq);
    }
}

/* MDS em lote: permuta, Karatsuba, escala de linhas. */
static void mds_lote(const __m256i *x, __m256i *out) {
    __m256i xs[W], y[W];
    for (int j = 0; j < W; ++j) xs[(5 * j + 1) % W] = x[j];
    ponteiro = 0;
    kar(W, xs, y);
    for (int i = 0; i < W; ++i) out[i] = mulconst(NFOLHAS + i, y[i]);
}

/* ---------------- a rota atual: base de bits, um bloco por vez ---------------- */
static uint16_t BASE[W][16][W] __attribute__((aligned(32)));
static void montar_base(void) {
    for (int j = 0; j < W; ++j)
        for (int b = 0; b < 16; ++b)
            for (int i = 0; i < W; ++i)
                BASE[j][b][i] = gmul(M[i][j], (uint16_t)(1u << b));
}
static void mds_base(const uint16_t in[W], uint16_t out[W]) {
    __m256i lo = _mm256_setzero_si256(), hi = _mm256_setzero_si256();
    for (int j = 0; j < W; ++j) {
        uint16_t vj = in[j];
        for (int b = 0; b < 16; ++b) {
            __m256i m = _mm256_set1_epi16((short)(uint16_t)(-(int16_t)((vj >> b) & 1u)));
            lo = _mm256_xor_si256(lo, _mm256_and_si256(
                 _mm256_load_si256((const __m256i *)&BASE[j][b][0]), m));
            hi = _mm256_xor_si256(hi, _mm256_and_si256(
                 _mm256_load_si256((const __m256i *)&BASE[j][b][16]), m));
        }
    }
    _mm256_storeu_si256((__m256i *)&out[0], lo);
    _mm256_storeu_si256((__m256i *)&out[16], hi);
}

static uint64_t ns(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC_RAW,&t);
    return (uint64_t)t.tv_sec*1000000000ull+t.tv_nsec;}
static int cmpd(const void*a,const void*b){double x=*(const double*)a,y=*(const double*)b;return (x>y)-(x<y);}

int main(void) {
    montar_matriz();
    montar_base();
    nfolha = 0; folhas(W, CDIAD);
    if (nfolha != NFOLHAS) { fprintf(stderr, "folhas=%d\n", nfolha); return 2; }
    for (int i = 0; i < NFOLHAS; ++i) tabela_de(i, FOLHA[i]);
    for (int i = 0; i < W; ++i) tabela_de(NFOLHAS + i, ALPHA[i]);

    /* ---- paridade ---- */
    uint64_t s = 0x243F6A8885A308D3ull;
    #define RND() (s^=s<<13,s^=s>>7,s^=s<<17,(uint16_t)s)
    int casos = 0, iguais = 0;
    for (int t = 0; t < 300; ++t) {
        uint16_t blocos[LOTE][W];
        for (int b = 0; b < LOTE; ++b) for (int j = 0; j < W; ++j) blocos[b][j] = RND();
        __m256i x[W], y[W];
        for (int j = 0; j < W; ++j) {
            uint16_t tmp[LOTE];
            for (int b = 0; b < LOTE; ++b) tmp[b] = blocos[b][j];
            x[j] = _mm256_loadu_si256((const __m256i *)tmp);
        }
        mds_lote(x, y);
        uint16_t got[W][LOTE];
        for (int i = 0; i < W; ++i) _mm256_storeu_si256((__m256i *)got[i], y[i]);
        for (int b = 0; b < LOTE; ++b) {
            uint16_t esp[W];
            mds_base(blocos[b], esp);
            ++casos;
            int ok = 1;
            for (int i = 0; i < W; ++i) if (got[i][b] != esp[i]) ok = 0;
            iguais += ok;
        }
    }
    printf("{\"paridade\": \"%d/%d\",\n", iguais, casos);
    if (iguais != casos) { printf(" \"erro\": \"karatsuba difere da base de bits\"}\n"); return 1; }

    /* ---- medição ---- */
    __m256i x[W], y[W];
    for (int j = 0; j < W; ++j) { uint16_t tmp[LOTE];
        for (int b = 0; b < LOTE; ++b) tmp[b] = RND();
        x[j] = _mm256_loadu_si256((const __m256i *)tmp);
    }
    uint16_t blocos[LOTE][W], saida[W];
    for (int b = 0; b < LOTE; ++b) for (int j = 0; j < W; ++j) blocos[b][j] = RND();

    const int ITER = 20000, REPS = 21;
    double tk[64], tb[64];
    volatile uint16_t dreno = 0;
    for (int r = 0; r < REPS; ++r) {
        uint64_t a = ns();
        for (int it = 0; it < ITER; ++it) { mds_lote(x, y); x[0] = _mm256_xor_si256(x[0], y[1]); }
        tk[r] = (double)(ns() - a) / 1000.0 / ITER / LOTE;   /* us por bloco */
        a = ns();
        for (int it = 0; it < ITER; ++it)
            for (int b = 0; b < LOTE; ++b) { mds_base(blocos[b], saida); dreno ^= saida[0]; }
        tb[r] = (double)(ns() - a) / 1000.0 / ITER / LOTE;
    }
    qsort(tk, REPS, sizeof(double), cmpd); qsort(tb, REPS, sizeof(double), cmpd);
    printf(" \"us_por_bloco_base_de_bits\": %.6f,\n", tb[REPS/2]);
    printf(" \"us_por_bloco_karatsuba_lote16\": %.6f,\n", tk[REPS/2]);
    printf(" \"ganho\": \"%.3fx\",\n", tb[REPS/2] / tk[REPS/2]);
    printf(" \"tabelas_base_de_bits_kib\": %.1f,\n", sizeof(BASE) / 1024.0);
    printf(" \"tabelas_karatsuba_kib\": %.1f,\n", (sizeof(TLO) + sizeof(THI)) / 1024.0);
    printf(" \"multiplicacoes_base\": %d, \"multiplicacoes_karatsuba\": %d}\n",
           W * W, NFOLHAS + W);
    return 0;
}
