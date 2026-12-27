/*
 * delta_i da S-box da RSD-S e da sua inversa.
 *
 * delta_i = grau maximo do produto de quaisquer i coordenadas da S-box.
 * E o parametro de que depende o limite de Boura-Canteaut-De Canniere:
 *     deg(G o F) <= n - (n - deg(G)) / gamma,    gamma = max_i (n0-i)/(n0-delta_i)
 * para F = concatenacao de S-boxes balanceadas de n0 bits.
 *
 * Exaustivo: percorre TODOS os 65535 subconjuntos nao vazios das 16
 * coordenadas, calcula a ANF do produto por transformada de Mobius sobre a
 * tabela-verdade de 65536 bits empacotada, e toma o grau exato.
 *
 * Compilar: gcc -O3 -o delta_sbox delta_sbox.c
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#define N      16          /* bits de entrada da S-box            */
#define TT     65536u      /* entradas da tabela-verdade          */
#define PAL    (TT / 64u)  /* 1024 palavras de 64 bits            */
#define POLY   0x1100Bu
#define AFIM   0x63A9u

/* ---- corpo GF(2^16) ---- */
static uint16_t gf_mul(uint16_t a, uint16_t b) {
    uint32_t r = 0, x = a;
    for (int i = 0; i < 16; ++i) {
        r ^= (uint32_t)(-(int32_t)((b >> i) & 1u)) & (x << i);
    }
    for (int i = 31; i >= 16; --i) {
        if (r >> i & 1u) r ^= (uint32_t)POLY << (i - 16);
    }
    return (uint16_t)r;
}
static uint16_t gf_pow(uint16_t a, unsigned e) {
    uint16_t r = 1;
    while (e) { if (e & 1u) r = gf_mul(r, a); a = gf_mul(a, a); e >>= 1; }
    return r;
}
static uint16_t rotl(uint16_t x, unsigned k) {
    return (uint16_t)(((uint32_t)x << k) | ((uint32_t)x >> (16u - k)));
}
static uint16_t sbox(uint16_t u) {
    uint16_t v = (u == 0) ? 0 : gf_pow(u, 65534u);   /* v = u^-1, com 0 -> 0 */
    uint16_t a = v ^ rotl(v,1) ^ rotl(v,2) ^ rotl(v,3) ^ rotl(v,4)
                   ^ rotl(v,5) ^ rotl(v,7) ^ rotl(v,11) ^ rotl(v,13);
    return (uint16_t)(a ^ AFIM);
}

/* ---- Mobius sobre a tabela empacotada (16 variaveis) ---- */
static const uint64_t MV[6] = {
    0x5555555555555555ull, 0x3333333333333333ull, 0x0F0F0F0F0F0F0F0Full,
    0x00FF00FF00FF00FFull, 0x0000FFFF0000FFFFull, 0x00000000FFFFFFFFull
};
static void mobius(uint64_t *f) {
    for (int v = 0; v < 6; ++v) {
        unsigned s = 1u << v;
        for (unsigned w = 0; w < PAL; ++w) f[w] ^= (f[w] & MV[v]) << s;
    }
    for (int v = 6; v < N; ++v) {
        unsigned s = 1u << (v - 6);
        for (unsigned w = 0; w < PAL; ++w) if (w & s) f[w] ^= f[w ^ s];
    }
}

static uint64_t WM[N + 1][PAL];   /* mascaras por classe de peso */

static int grau(const uint64_t *anf) {
    for (int w = N; w >= 0; --w) {
        for (unsigned i = 0; i < PAL; ++i) {
            if (anf[i] & WM[w][i]) return w;
        }
    }
    return -1;   /* funcao nula */
}

static uint64_t PLANO[N][PAL];    /* plano de bits j da S-box em questao */
static int DELTA[N + 1];
static uint64_t tmp_pilha[N + 1][PAL];
static uint64_t anf_buf[PAL];

static void dfs(int j, int tam, const uint64_t *acc) {
    if (j == N) {
        if (tam == 0) return;
        memcpy(anf_buf, acc, sizeof anf_buf);
        mobius(anf_buf);
        int g = grau(anf_buf);
        if (g > DELTA[tam]) DELTA[tam] = g;
        return;
    }
    dfs(j + 1, tam, acc);                       /* sem a coordenada j */
    uint64_t *nv = tmp_pilha[j + 1];
    for (unsigned i = 0; i < PAL; ++i) nv[i] = acc[i] & PLANO[j][i];
    dfs(j + 1, tam + 1, nv);                    /* com a coordenada j */
}

static void medir(uint16_t *tab, const char *nome, int virgula) {
    for (int j = 0; j < N; ++j) {
        memset(PLANO[j], 0, sizeof PLANO[j]);
        for (unsigned x = 0; x < TT; ++x) {
            if ((tab[x] >> j) & 1u) PLANO[j][x >> 6] |= 1ull << (x & 63u);
        }
    }
    for (int i = 0; i <= N; ++i) DELTA[i] = -1;
    for (unsigned i = 0; i < PAL; ++i) tmp_pilha[0][i] = ~0ull;
    dfs(0, 0, tmp_pilha[0]);

    /* gamma = max_{1<=i<=N-1} (N-i)/(N-delta_i) */
    double gamma = 0.0; int arg = 0;
    for (int i = 1; i <= N - 1; ++i) {
        if (DELTA[i] >= N) continue;
        double g = (double)(N - i) / (double)(N - DELTA[i]);
        if (g > gamma) { gamma = g; arg = i; }
    }
    printf("  \"%s\": {\n", nome);
    printf("    \"delta_por_tamanho\": {");
    for (int i = 1; i <= N; ++i) printf("%s\"%d\": %d", i > 1 ? ", " : "", i, DELTA[i]);
    printf("},\n");
    printf("    \"grau_da_sbox_delta_1\": %d,\n", DELTA[1]);
    printf("    \"delta_i_maximo_sobre_i_ate_15\": %d,\n",
           ({ int m = -1; for (int i = 1; i <= N - 1; ++i) if (DELTA[i] > m) m = DELTA[i]; m; }));
    printf("    \"gamma\": %.6f,\n", gamma);
    printf("    \"gamma_atingido_em_i\": %d,\n", arg);
    printf("    \"gamma_e_o_generico_n0_menos_1\": %s\n",
           (gamma == (double)(N - 1)) ? "true" : "false");
    printf("  }%s\n", virgula ? "," : "");
    fflush(stdout);
}

int main(void) {
    static uint16_t S[TT], SINV[TT];
    for (unsigned x = 0; x < TT; ++x) S[x] = sbox((uint16_t)x);
    for (unsigned x = 0; x < TT; ++x) SINV[S[x]] = (uint16_t)x;
    /* confere que S e permutacao */
    for (unsigned x = 0; x < TT; ++x) {
        if (S[SINV[x]] != (uint16_t)x) { fprintf(stderr, "S nao e permutacao\n"); return 1; }
    }
    for (int w = 0; w <= N; ++w) memset(WM[w], 0, sizeof WM[w]);
    for (unsigned x = 0; x < TT; ++x) {
        int pc = __builtin_popcount(x);
        WM[pc][x >> 6] |= 1ull << (x & 63u);
    }
    printf("{\n");
    printf("  \"nota\": \"delta_i = grau maximo do produto de i coordenadas; exaustivo sobre os 65535 subconjuntos nao vazios\",\n");
    medir(S,    "sbox", 1);
    medir(SINV, "sbox_inversa", 0);
    printf("}\n");
    return 0;
}
