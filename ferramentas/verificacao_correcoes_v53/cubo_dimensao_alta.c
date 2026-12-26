/* Soma zero de ordem superior em cubos de dimensao alta.
 * Enumera um cubo de dimensao d por codigo de Gray (1 bit muda por passo) e acumula
 * a soma XOR das saidas de CADA contagem de rodadas numa passagem so.
 * Usa single_round_ct do nucleo direto: um fluxo, sem limpeza, sem checagem de falha.
 * Uso: cubo <d> <rmax> <threads> <pos.bin> <chaves.bin>
 *   pos.bin:     d pares (uint8 palavra, uint8 bit)
 *   chaves.bin:  32 uint16 de estado base, 9*32 uint16 de rk, 8 uint16 de rc
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rsd_s_v5_ct.c"

#define RMAX 8
static int D, RMX, NT;
static unsigned char POSW[64], POSB[64];
static uint16_t BASE[RSD_W], RK[(RMAX + 1) * RSD_W], RC[RMAX];

typedef struct { unsigned long long ini, fim; uint16_t soma[RMAX][RSD_W]; } Faixa;

static void *trabalha(void *arg) {
    Faixa *f = (Faixa *)arg;
    uint16_t est[RSD_W], cur[RSD_W], prox[RSD_W];
    memset(f->soma, 0, sizeof(f->soma));
    /* estado no inicio da faixa: aplica o codigo de Gray do indice inicial */
    memcpy(est, BASE, sizeof(est));
    unsigned long long g = f->ini ^ (f->ini >> 1);
    for (int t = 0; t < D; ++t)
        if ((g >> t) & 1ULL) est[POSW[t]] ^= (uint16_t)(1u << POSB[t]);

    for (unsigned long long i = f->ini; i < f->fim; ++i) {
        memcpy(cur, est, sizeof(cur));
        for (int w = 0; w < RSD_W; ++w) cur[w] ^= RK[w];
        for (int r = 0; r < RMX; ++r) {
            single_round_ct(cur, RC[r], &RK[(r + 1) * RSD_W], prox);
            memcpy(cur, prox, sizeof(cur));
            for (int w = 0; w < RSD_W; ++w) f->soma[r][w] ^= cur[w];
        }
        /* proximo passo de Gray: muda o bit da posicao do bit baixo de (i+1) */
        unsigned long long j = i + 1;
        if (j < f->fim || 1) {
            int t = __builtin_ctzll(j);
            if (t < D) est[POSW[t]] ^= (uint16_t)(1u << POSB[t]);
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 6) { fprintf(stderr, "uso: cubo d rmax threads pos.bin chaves.bin\n"); return 2; }
    D = atoi(argv[1]); RMX = atoi(argv[2]); NT = atoi(argv[3]);
    if (D < 1 || D > 40 || RMX < 1 || RMX > RMAX || NT < 1 || NT > 64) return 2;
    FILE *fp = fopen(argv[4], "rb");
    if (!fp) return 3;
    for (int t = 0; t < D; ++t) { if (fread(&POSW[t], 1, 1, fp) != 1) return 3;
                                  if (fread(&POSB[t], 1, 1, fp) != 1) return 3; }
    fclose(fp);
    fp = fopen(argv[5], "rb");
    if (!fp) return 3;
    if (fread(BASE, 2, RSD_W, fp) != RSD_W) return 3;
    if (fread(RK, 2, (RMAX + 1) * RSD_W, fp) != (RMAX + 1) * RSD_W) return 3;
    if (fread(RC, 2, RMAX, fp) != RMAX) return 3;
    fclose(fp);
    /* single_round_ct NAO inicializa as tabelas: quem faz isso e o nucleo. Chamar aqui,
     * antes das threads, e obrigatorio -- sem isso a MDS devolve zero e toda soma da zero. */
    init_cauchy_mds();
    { uint16_t t0[RSD_W], t1[RSD_W], acc = 0; memset(t0, 0, sizeof(t0));
      single_round_ct(t0, 0, RK, t1);
      for (int w = 0; w < RSD_W; ++w) acc |= t1[w];
      if (acc == 0) { fprintf(stderr, "tabelas nao inicializadas\n"); return 4; } }

    unsigned long long total = 1ULL << D, passo = total / (unsigned long long)NT;
    Faixa *fx = calloc((size_t)NT, sizeof(Faixa));
    pthread_t *th = calloc((size_t)NT, sizeof(pthread_t));
    for (int i = 0; i < NT; ++i) {
        fx[i].ini = (unsigned long long)i * passo;
        fx[i].fim = (i == NT - 1) ? total : fx[i].ini + passo;
        pthread_create(&th[i], NULL, trabalha, &fx[i]);
    }
    uint16_t soma[RMAX][RSD_W]; memset(soma, 0, sizeof(soma));
    for (int i = 0; i < NT; ++i) {
        pthread_join(th[i], NULL);
        for (int r = 0; r < RMX; ++r) for (int w = 0; w < RSD_W; ++w) soma[r][w] ^= fx[i].soma[r][w];
    }
    printf("{\"d\":%d,\"estados\":%llu,\"threads\":%d,\"soma_zero_por_rodada\":{", D, total, NT);
    for (int r = 0; r < RMX; ++r) {
        int nz = 0; for (int w = 0; w < RSD_W; ++w) if (soma[r][w]) ++nz;
        printf("%s\"%dR\":{\"palavras_nao_nulas\":%d,\"soma_zero\":%s}",
               r ? "," : "", r + 1, nz, nz ? "false" : "true");
    }
    printf("}}\n");
    free(fx); free(th);
    return 0;
}
