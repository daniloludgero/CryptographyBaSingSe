/*
 * rsd_s_v5_ct.c
 *
 * Núcleo criptográfico RSD-S v5.2 em C99 estritamente CONSTANT-TIME, TABLE-FREE
 * e com aceleração SIMD (AVX2 / Bitsliced Paralelo em GF(2^16)).
 *
 * Remediações implementadas (Rodada 1 + Rodada 2 / Lotes A, B, C, D):
 *   - VULN-02 (TVLA): zero ramificações dependentes de dados secretos (branchless).
 *   - VULN-03 (Cache L1): zero tabelas LUT dependentes de segredo; inversão em GF(2^16)
 *     via cadeia de adição de Itoh-Tsujii (15 quadrados + 6 multiplicações).
 *   - VULN-04 (Algébrico): transformação afim F_2-linear A_16 + constante 0x63A9.
 *   - VULN-01 (DFA): execução redundante em dois fluxos (A e B) por todas as rodadas R1..R, com
 *     comparação constant-time ao final; qualquer divergência limpa buffers e retorna -2 (FAULT_DETECTED).
 *   - VULN-05 (Memória): limpeza segura via barreira volatile (secure_wipe).
 *   - LOTE-B (Invariante M^2 = 0x5E26*I): permutação assimétrica de colunas
 *     p(j) = (5*j + 1) mod 32 na matriz Cauchy MDS 32x32, preservando Branch Number 33
 *     e tornando 100% das 992 posições fora da diagonal de M^2 não-nulas.
 *   - LOTE-C (Throughput): pré-cálculo das matrizes binárias de multiplicação no corpo
 *     e redução de grau constante + vetorização SIMD AVX2 (-mavx2) nas 32 S-boxes
 *     paralelas em Itoh-Tsujii.
 *
 * Compilação recomendada (Linux):
 *   gcc -O3 -mavx2 -Wall -Wextra -Werror -shared -fPIC rsd_s_v5_ct.c -o lib_rsd_s_v5.so
 */

#include <stddef.h>
#include <stdint.h>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

#define RSD_W 32
#define GF16_POLY 0x1100Bu
#define AFFINE_CONST_V5 0x63A9u

/* Limpeza segura resistente a eliminação de código morto (DCE) pelo compilador. */
static void secure_wipe(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}

/* Multiplicação 100% constant-time escalar em GF(2^16) mod 0x1100B (laço fixo, sem if). */
static inline uint16_t gf16_mul_ct(uint16_t a, uint16_t b) {
    uint32_t aa = (uint32_t)a;
    uint32_t bb = (uint32_t)b;
    uint32_t res = 0u;
    for (int i = 0; i < 16; ++i) {
        uint32_t mask = (uint32_t)(-(int32_t)(bb & 1u));
        res ^= (aa & mask);
        uint32_t hi = (uint32_t)(-(int32_t)((aa >> 15) & 1u));
        aa = ((aa << 1) ^ (GF16_POLY & hi)) & 0xFFFFu;
        bb >>= 1;
    }
    return (uint16_t)(res & 0xFFFFu);
}

#if defined(__AVX2__)
/*
 * Multiplicação SIMD AVX2 constant-time de 16 palavras uint16_t em paralelo em GF(2^16).
 * Processa metade do estado (16 palavras = 256 bits) por instrução vetorial, sem LUT em memória.
 */
static inline __m256i gf16_mul_avx2(__m256i a, __m256i b) {
    const __m256i one = _mm256_set1_epi16(1);
    const __m256i zero = _mm256_setzero_si256();
    const __m256i poly = _mm256_set1_epi16((short)0x100B);
    __m256i res = zero;

    for (int i = 0; i < 16; ++i) {
        __m256i lsb = _mm256_and_si256(b, one);
        __m256i mask = _mm256_cmpeq_epi16(lsb, one);
        res = _mm256_xor_si256(res, _mm256_and_si256(a, mask));

        /* Carry do bit 15 via comparação com sinal < 0 */
        __m256i hi_mask = _mm256_cmpgt_epi16(zero, a);
        a = _mm256_xor_si256(_mm256_slli_epi16(a, 1), _mm256_and_si256(poly, hi_mask));
        b = _mm256_srli_epi16(b, 1);
    }
    return res;
}

/*
 * Elevacao a potencia de 2 em GF(2^16) por tabela de nibble (v5.3, otimizacao de
 * implementacao: NAO muda nenhuma saida).
 *
 * x -> x^(2^k) e F2-LINEAR, porque (a+b)^2 = a^2 + b^2 em caracteristica 2. Logo
 * L(x) = XOR_p T_p[nibble_p(x)] com quatro tabelas de 16 entradas, lidas por vpshufb.
 * A cadeia de Itoh-Tsujii existe justamente para trocar multiplicacoes gerais por
 * quadrados; calcular cada quadrado como gf16_mul_avx2(a, a) jogava fora essa
 * vantagem. Os 15 quadrados da cadeia viram 7 mapas lineares: x^2, x^8 e x^128.
 *
 * Nota de seguranca de cache: vpshufb e embaralhamento de registrador, SEM acesso
 * a memoria indexado por valor secreto. As tabelas sao carregadas uma vez, de
 * enderecos publicos fixos, e vivem em registradores durante a avaliacao.
 */
enum { LIN_SQ = 0, LIN_POW8 = 1, LIN_POW128 = 2, LIN_MAPAS = 3 };
static __m256i LIN_LO[LIN_MAPAS][4], LIN_HI[LIN_MAPAS][4];

static uint16_t gf16_pow2k_ct(uint16_t x, int k) {
    for (int i = 0; i < k; ++i) {
        x = gf16_mul_ct(x, x);
    }
    return x;
}

static void init_lin_pow2(void) {
    static const int EXPO[LIN_MAPAS] = {1, 3, 7};  /* x^2, x^8 = (x^2)^(2^2), x^128 */
    for (int m = 0; m < LIN_MAPAS; ++m) {
        for (int p = 0; p < 4; ++p) {
            uint8_t lo[16], hi[16];
            for (int n = 0; n < 16; ++n) {
                uint16_t v = gf16_pow2k_ct((uint16_t)((unsigned)n << (4 * p)), EXPO[m]);
                lo[n] = (uint8_t)(v & 0xFFu);
                hi[n] = (uint8_t)(v >> 8);
            }
            LIN_LO[m][p] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)lo));
            LIN_HI[m][p] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)hi));
        }
    }
}

static inline __m256i gf16_lin_avx2(__m256i x, int mapa) {
    const __m256i quinze = _mm256_set1_epi16(0x000F);
    const __m256i so_byte_baixo = _mm256_set1_epi16((short)0x8000);
    const __m256i so_byte_alto = _mm256_set1_epi16((short)0x0080);
    __m256i acc = _mm256_setzero_si256();
    for (int p = 0; p < 4; ++p) {
        __m256i n = _mm256_and_si256(_mm256_srli_epi16(x, 4 * p), quinze);
        acc = _mm256_xor_si256(
            acc, _mm256_shuffle_epi8(LIN_LO[mapa][p], _mm256_or_si256(n, so_byte_baixo)));
        acc = _mm256_xor_si256(
            acc, _mm256_shuffle_epi8(LIN_HI[mapa][p],
                                     _mm256_or_si256(_mm256_slli_epi16(n, 8), so_byte_alto)));
    }
    return acc;
}

static inline __m256i rotl16_avx2(__m256i x, int k) {
    return _mm256_or_si256(_mm256_slli_epi16(x, k), _mm256_srli_epi16(x, 16 - k));
}

/* Avalia 16 S-boxes v5 em paralelo via AVX2 (Itoh-Tsujii + A_16 + 0x63A9). */
static inline __m256i sbox_v5_avx2(__m256i x) {
    __m256i a2  = gf16_mul_avx2(gf16_lin_avx2(x,   LIN_SQ),     x);    /* x^3     */
    __m256i a3  = gf16_mul_avx2(gf16_lin_avx2(a2,  LIN_SQ),     x);    /* x^7     */
    __m256i a6  = gf16_mul_avx2(gf16_lin_avx2(a3,  LIN_POW8),   a3);   /* x^63    */
    __m256i a7  = gf16_mul_avx2(gf16_lin_avx2(a6,  LIN_SQ),     x);    /* x^127   */
    __m256i a14 = gf16_mul_avx2(gf16_lin_avx2(a7,  LIN_POW128), a7);   /* x^16383 */
    __m256i a15 = gf16_mul_avx2(gf16_lin_avx2(a14, LIN_SQ),     x);    /* x^32767 */
    __m256i v   = gf16_lin_avx2(a15, LIN_SQ);                          /* x^65534 */

    __m256i aff = v;
    aff = _mm256_xor_si256(aff, rotl16_avx2(v, 1));
    aff = _mm256_xor_si256(aff, rotl16_avx2(v, 2));
    aff = _mm256_xor_si256(aff, rotl16_avx2(v, 3));
    aff = _mm256_xor_si256(aff, rotl16_avx2(v, 4));
    aff = _mm256_xor_si256(aff, rotl16_avx2(v, 5));
    aff = _mm256_xor_si256(aff, rotl16_avx2(v, 7));
    aff = _mm256_xor_si256(aff, rotl16_avx2(v, 11));
    aff = _mm256_xor_si256(aff, rotl16_avx2(v, 13));
    return _mm256_xor_si256(aff, _mm256_set1_epi16((short)AFFINE_CONST_V5));
}
#endif

static inline uint16_t gf16_sq_ct(uint16_t a) {
    return gf16_mul_ct(a, a);
}

static inline uint16_t gf16_sqn_ct(uint16_t a, int n) {
    for (int i = 0; i < n; ++i) {
        a = gf16_sq_ct(a);
    }
    return a;
}

static inline uint16_t gf16_inv_ct(uint16_t x) {
    uint16_t a2  = gf16_mul_ct(gf16_sq_ct(x), x);
    uint16_t a3  = gf16_mul_ct(gf16_sq_ct(a2), x);
    uint16_t a6  = gf16_mul_ct(gf16_sqn_ct(a3, 3), a3);
    uint16_t a7  = gf16_mul_ct(gf16_sq_ct(a6), x);
    uint16_t a14 = gf16_mul_ct(gf16_sqn_ct(a7, 7), a7);
    uint16_t a15 = gf16_mul_ct(gf16_sq_ct(a14), x);
    return gf16_sq_ct(a15);
}

static inline uint16_t rotl16(uint16_t x, unsigned int k) {
    return (uint16_t)(((uint32_t)x << k) | ((uint32_t)x >> (16u - k)));
}

static inline uint16_t sbox_v5_ct(uint16_t u) {
    uint16_t v = gf16_inv_ct(u);
    uint16_t aff = v
        ^ rotl16(v, 1u)
        ^ rotl16(v, 2u)
        ^ rotl16(v, 3u)
        ^ rotl16(v, 4u)
        ^ rotl16(v, 5u)
        ^ rotl16(v, 7u)
        ^ rotl16(v, 11u)
        ^ rotl16(v, 13u);
    return (uint16_t)(aff ^ AFFINE_CONST_V5);
}

/*
 * Matriz pública Cauchy MDS 32x32 com permutação assimétrica de colunas
 * p(j) = (5*j + 1) mod 32 (quebra M^2 = 0x5E26*I descoberta no Lote B) e, na v5.3,
 * escala de linhas D = diag(alpha^i) com alpha = 2 (remove o autovetor (1,...,1):
 * na v5.2 todas as somas de linha valiam 0x1731, o polinômio característico era
 * x^32 + 0xB54C = (x + 0x1731)^32 e M^32 = 0xB54C*I. Escalar linhas preserva MDS,
 * porque todo menor k x k fica multiplicado pelo produto dos d_i das linhas) +
 * Tabela pública de base de bits CAUCHY_BIT_BASIS[j][bit][i] para multiplicação
 * MDS vetorial em 16 passos (em vez de 32*32*16 = 16.384 passos escalares).
 *
 * Nota de Segurança de Cache: CAUCHY_BIT_BASIS é indexada APENAS pelas variáveis
 * de loop públicas (j = 0..31, bit = 0..15), NUNCA por valores secretos!
 */
static uint16_t CAUCHY_MDS[RSD_W][RSD_W];
/* Potências de alpha = 2, gerador de GF(2^16)*, para a escala de linhas da MDS (v5.3). */
static uint16_t ALPHA_POW_V53[RSD_W];
/* Variante de pegada reduzida: so a coluna j de M (2 KiB no total), em vez
 * das 16 potencias por coluna (32 KiB). As potencias sao derivadas por
 * duplicacao em GF(2^16) dentro dos registradores. */
static uint16_t CAUCHY_COL[RSD_W][RSD_W] __attribute__((aligned(32)));
/* Estados: 0 = não inicializado, 1 = inicializando, 2 = pronto (RT-F2-02: thread-safe) */
static int CAUCHY_INIT = 0;

static void init_cauchy_mds(void) {
    if (__atomic_load_n(&CAUCHY_INIT, __ATOMIC_ACQUIRE) == 2) {
        return;
    }
    int expected = 0;
    if (__atomic_compare_exchange_n(
            &CAUCHY_INIT, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
#if defined(__AVX2__)
        init_lin_pow2();  /* tabelas de nibble: uma vez so, sob a mesma trava */
#endif
        uint16_t alpha_acc = 1u;
        for (int i = 0; i < RSD_W; ++i) {
            ALPHA_POW_V53[i] = alpha_acc;
            alpha_acc = gf16_mul_ct(alpha_acc, 2u);
        }
        for (int i = 0; i < RSD_W; ++i) {
            for (int j = 0; j < RSD_W; ++j) {
                int perm_j = (5 * j + 1) % RSD_W;
                uint16_t denom = (uint16_t)(i ^ (RSD_W + perm_j));
                CAUCHY_MDS[i][j] = gf16_mul_ct(ALPHA_POW_V53[i], gf16_inv_ct(denom));
            }
        }
        for (int j = 0; j < RSD_W; ++j) {
            for (int i = 0; i < RSD_W; ++i) {
                CAUCHY_COL[j][i] = CAUCHY_MDS[i][j];
            }
        }
        __atomic_store_n(&CAUCHY_INIT, 2, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&CAUCHY_INIT, __ATOMIC_ACQUIRE) != 2) {
            /* Aguarda publicação completa (acquire/release) pela thread inicializadora */
        }
    }
}

/* Multiplicação matriz-vetor MDS 32x32 100% constant-time acelerada por decomposição binária + AVX2. */
static void mds_mult_ct(const uint16_t in_vec[RSD_W], uint16_t out_vec[RSD_W]) {
#if defined(__AVX2__)
    const __m256i RED = _mm256_set1_epi16((short)(GF16_POLY & 0xFFFFu));
    __m256i acc_lo = _mm256_setzero_si256();
    __m256i acc_hi = _mm256_setzero_si256();
    for (int j = 0; j < RSD_W; ++j) {
        uint16_t vj = in_vec[j];
        __m256i c_lo = _mm256_load_si256((const __m256i *)&CAUCHY_COL[j][0]);
        __m256i c_hi = _mm256_load_si256((const __m256i *)&CAUCHY_COL[j][16]);
        for (int bit = 0; bit < 16; ++bit) {
            uint16_t m = (uint16_t)(-(int16_t)((vj >> bit) & 1u));
            __m256i vmask = _mm256_set1_epi16((short)m);
            acc_lo = _mm256_xor_si256(acc_lo, _mm256_and_si256(c_lo, vmask));
            acc_hi = _mm256_xor_si256(acc_hi, _mm256_and_si256(c_hi, vmask));
            /* c <<= 1 em GF(2^16): duplicacao, sem desvio e sem leitura de memoria. */
            __m256i t_lo = _mm256_and_si256(_mm256_srai_epi16(c_lo, 15), RED);
            __m256i t_hi = _mm256_and_si256(_mm256_srai_epi16(c_hi, 15), RED);
            c_lo = _mm256_xor_si256(_mm256_slli_epi16(c_lo, 1), t_lo);
            c_hi = _mm256_xor_si256(_mm256_slli_epi16(c_hi, 1), t_hi);
        }
    }
    _mm256_storeu_si256((__m256i *)&out_vec[0], acc_lo);
    _mm256_storeu_si256((__m256i *)&out_vec[16], acc_hi);
#else
    for (int i = 0; i < RSD_W; ++i) {
        out_vec[i] = 0u;
    }
    for (int j = 0; j < RSD_W; ++j) {
        uint16_t vj = in_vec[j];
        uint16_t col[RSD_W];
        for (int i = 0; i < RSD_W; ++i) col[i] = CAUCHY_COL[j][i];
        for (int bit = 0; bit < 16; ++bit) {
            uint16_t m = (uint16_t)(-(int16_t)((vj >> bit) & 1u));
            for (int i = 0; i < RSD_W; ++i) {
                out_vec[i] ^= (uint16_t)(col[i] & m);
                uint16_t red = (uint16_t)(-(int16_t)(col[i] >> 15)) & (uint16_t)(GF16_POLY & 0xFFFFu);
                col[i] = (uint16_t)((uint16_t)(col[i] << 1) ^ red);
            }
        }
    }
#endif
}

static void single_round_ct(
    const uint16_t state_in[RSD_W],
    uint16_t rc,
    const uint16_t rk[RSD_W],
    uint16_t state_out[RSD_W]
) {
    uint16_t sub[RSD_W] __attribute__((aligned(32)));
    uint16_t mds[RSD_W] __attribute__((aligned(32)));
#if defined(__AVX2__)
    __m256i vrc = _mm256_set1_epi16((short)rc);
    __m256i in_lo = _mm256_loadu_si256((const __m256i *)&state_in[0]);
    __m256i in_hi = _mm256_loadu_si256((const __m256i *)&state_in[16]);
    __m256i sub_lo = _mm256_xor_si256(sbox_v5_avx2(in_lo), vrc);
    __m256i sub_hi = _mm256_xor_si256(sbox_v5_avx2(in_hi), vrc);
    _mm256_store_si256((__m256i *)&sub[0], sub_lo);
    _mm256_store_si256((__m256i *)&sub[16], sub_hi);
#else
    for (int i = 0; i < RSD_W; ++i) {
        sub[i] = (uint16_t)(sbox_v5_ct(state_in[i]) ^ rc);
    }
#endif
    mds_mult_ct(sub, mds);
    for (int i = 0; i < RSD_W; ++i) {
        state_out[i] = (uint16_t)(mds[i] ^ rk[i]);
    }
    secure_wipe(sub, sizeof(sub));
    secure_wipe(mds, sizeof(mds));
}

/*
 * Núcleo SPN com redundância temporal completa ponta-a-ponta (R1..rounds) [RT-F2-01]:
 *   - Executa dois fluxos independentes A e B desde in_state ^ rk[0] até a rodada final.
 *   - Se 1 <= fault_round <= rounds e 0 <= fault_word < RSD_W, injeta fault_mask na
 *     entrada da rodada fault_round apenas no fluxo A (teste determinístico de DFA/SIFA).
 *   - Comparação final constant-time; divergência em qualquer rodada limpa buffers e retorna -2.
 */
static inline int rsd_s_v5_core_ct_impl(
    const uint16_t *in_state,
    const uint16_t *rk_flat,
    const uint16_t *rc,
    int rounds,
    int fault_round,
    int fault_word,
    uint16_t fault_mask,
    uint16_t *out_state
) {
    if (!in_state || !rk_flat || !rc || !out_state || rounds < 1 || rounds > 255) {
        return -1;
    }
    init_cauchy_mds();

    uint16_t state_a[RSD_W];
    uint16_t next_a[RSD_W];
    uint16_t state_b[RSD_W];
    uint16_t next_b[RSD_W];

    for (int i = 0; i < RSD_W; ++i) {
        uint16_t init_word = (uint16_t)(in_state[i] ^ rk_flat[i]);
        state_a[i] = init_word;
        state_b[i] = init_word;
    }

    for (int r = 1; r <= rounds; ++r) {
        if (fault_round == r && fault_word >= 0 && fault_word < RSD_W) {
            state_a[fault_word] ^= fault_mask;
        }
        single_round_ct(state_a, rc[r - 1], &rk_flat[r * RSD_W], next_a);
        single_round_ct(state_b, rc[r - 1], &rk_flat[r * RSD_W], next_b);
        for (int i = 0; i < RSD_W; ++i) {
            state_a[i] = next_a[i];
            state_b[i] = next_b[i];
        }
    }

    uint16_t diff = 0u;
    for (int i = 0; i < RSD_W; ++i) {
        diff |= (uint16_t)(state_a[i] ^ state_b[i]);
    }

    int status = 0;
    uint16_t keep_mask = (uint16_t)(-(int16_t)(diff == 0u));
    for (int i = 0; i < RSD_W; ++i) {
        out_state[i] = (uint16_t)(state_a[i] & keep_mask);
    }
    if (diff != 0u) {
        status = -2;
    }

    secure_wipe(state_a, sizeof(state_a));
    secure_wipe(next_a, sizeof(next_a));
    secure_wipe(state_b, sizeof(state_b));
    secure_wipe(next_b, sizeof(next_b));

    /* RT-F2-06: limpar os registradores vetoriais antes de retornar.
     *
     * Sem isto, xmm0..15 retêm fragmentos do estado final pré-hash depois do
     * retorno: medido, 16 das 32 palavras (256 bits) e 160 de 256 bytes não
     * nulos. Esse estado não é público — é a entrada do hash final. O
     * compilador emite vzeroupper, que zera apenas a metade alta de ymm e
     * deixa xmm0..15 intactos; vzeroall zera os 16 registradores inteiros.
     *
     * A barreira de memória garante que a escrita de out_state já aconteceu:
     * vzeroall não é barreira e o compilador poderia, sem ela, adiar o armazenamento.
     *
     * Limite declarado: isto cobre os registradores vetoriais. Os registradores
     * de uso geral do caminho escalar não são zerados — não há maneira portátil
     * de fazê-lo em C sem presumir a ABI, e tentar quebraria o compilador. */
#if defined(__AVX2__)
    __asm__ __volatile__("" ::: "memory");
    _mm256_zeroall();
#endif

    return status;
}

int rsd_s_v5_core_ct_ex(
    const uint16_t *in_state,
    const uint16_t *rk_flat,
    const uint16_t *rc,
    int rounds,
    int fault_round,
    int fault_word,
    uint16_t fault_mask,
    uint16_t *out_state
) {
    return rsd_s_v5_core_ct_impl(
        in_state, rk_flat, rc, rounds, fault_round, fault_word, fault_mask, out_state
    );
}

int rsd_s_v5_core_ct(
    const uint16_t *in_state,
    const uint16_t *rk_flat,
    const uint16_t *rc,
    int rounds,
    int fault_word,
    uint16_t fault_mask,
    uint16_t *out_state
) {
    return rsd_s_v5_core_ct_impl(
        in_state, rk_flat, rc, rounds, rounds, fault_word, fault_mask, out_state
    );
}

int rsd_s_v5_verify_wipe_ct(uint8_t *buf, size_t len) {
    if (!buf || len == 0) {
        return -1;
    }
    secure_wipe(buf, len);
    uint8_t acc = 0u;
    for (size_t i = 0; i < len; ++i) {
        acc |= buf[i];
    }
    return (acc == 0u) ? 0 : 1;
}
