/*
 * Mede o lado do BENEFICIO de reduzir a tabela MDS: quanto a pegada do nucleo
 * atrasa o conjunto de trabalho de QUEM CHAMA.
 *
 * O chamador tem um conjunto de trabalho proprio, percorrido por perseguicao de
 * ponteiro (uma linha de cache por passo, ordem aleatoria, para derrotar o
 * prefetcher). Cronometra-se SO a travessia do chamador; a chamada ao nucleo
 * fica fora da regiao cronometrada, mas dentro do laco, entao o que ela faz e
 * poluir o cache.
 *
 * Tres cenarios: sem chamada, com o nucleo de tabela de 32 KiB, com o de 2 KiB.
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>

int ref_rsd_s_v5_core_ct(const uint16_t*, const uint16_t*, const uint16_t*, int, int, uint16_t, uint16_t*);
int var_rsd_s_v5_core_ct(const uint16_t*, const uint16_t*, const uint16_t*, int, int, uint16_t, uint16_t*);

#define LINHA 64

static size_t *montar(size_t bytes, uint64_t *semente) {
    size_t n = bytes / LINHA;
    size_t *prox = malloc(n * sizeof(size_t));
    size_t *ordem = malloc(n * sizeof(size_t));
    for (size_t i = 0; i < n; ++i) ordem[i] = i;
    for (size_t i = n - 1; i > 0; --i) {       /* Fisher-Yates */
        *semente ^= *semente << 13; *semente ^= *semente >> 7; *semente ^= *semente << 17;
        size_t j = (size_t)(*semente % (i + 1));
        size_t t = ordem[i]; ordem[i] = ordem[j]; ordem[j] = t;
    }
    for (size_t i = 0; i < n; ++i) prox[ordem[i]] = ordem[(i + 1) % n];
    free(ordem);
    return prox;
}

static int cmp(const void *a, const void *b) {
    double x = *(const double*)a, y = *(const double*)b; return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    size_t kib = (argc > 1) ? (size_t)atoi(argv[1]) : 16;
    int reps = (argc > 2) ? atoi(argv[2]) : 2001;
    size_t bytes = kib * 1024;
    size_t n = bytes / LINHA;

    uint64_t sem = 0x9E3779B97F4A7C15ull;
    size_t *prox = montar(bytes, &sem);
    volatile char *arena = aligned_alloc(4096, bytes);
    memset((void*)arena, 1, bytes);

    uint16_t in[32], rk[9*32], rc[8], out[32];
    for (int i = 0; i < 32; ++i) in[i] = (uint16_t)(i * 7 + 1);
    for (int i = 0; i < 9*32; ++i) rk[i] = (uint16_t)(i * 13 + 5);
    for (int i = 0; i < 8; ++i) rc[i] = (uint16_t)(i + 1);
    ref_rsd_s_v5_core_ct(in, rk, rc, 8, -1, 0, out);
    var_rsd_s_v5_core_ct(in, rk, rc, 8, -1, 0, out);

    double *am = malloc((size_t)reps * sizeof(double));
    const char *nomes[3] = {"sem_chamada", "nucleo_32kib", "nucleo_2kib"};
    double med[3];

    for (int cen = 0; cen < 3; ++cen) {
        for (int r = 0; r < reps; ++r) {
            if (cen == 1) ref_rsd_s_v5_core_ct(in, rk, rc, 8, -1, 0, out);
            if (cen == 2) var_rsd_s_v5_core_ct(in, rk, rc, 8, -1, 0, out);
            size_t p = 0;
            uint64_t c0 = __rdtsc();
            for (size_t k = 0; k < n; ++k) { p = prox[p]; arena[p * LINHA] ^= (char)k; }
            uint64_t c1 = __rdtsc();
            am[r] = (double)(c1 - c0) / (double)n;   /* ciclos por linha */
        }
        qsort(am, (size_t)reps, sizeof(double), cmp);
        med[cen] = am[reps / 2];
    }

    printf("{\"conjunto_do_chamador_kib\":%zu,\"linhas\":%zu,\"repeticoes\":%d,", kib, n, reps);
    for (int c = 0; c < 3; ++c)
        printf("\"%s_ciclos_por_linha\":%.3f,", nomes[c], med[c]);
    printf("\"atraso_32kib_pct\":%.2f,\"atraso_2kib_pct\":%.2f}\n",
           100.0 * (med[1] - med[0]) / med[0], 100.0 * (med[2] - med[0]) / med[0]);
    return 0;
}
