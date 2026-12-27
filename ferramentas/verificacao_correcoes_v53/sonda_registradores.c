/*
 * Sonda do RT-F2-06 (evidencia empirica, nao sintatica).
 *
 * Compilar e rodar:
 *   gcc -O3 -mavx2 -o sonda sonda_registradores.c ../../implementacao/c_core/rsd_s_v5_ct.c
 *   ./sonda
 *
 * Antes da correcao: 160 de 256 bytes nao nulos, 16 das 32 palavras do estado
 * final pre-hash presentes. Depois: 0 e 0, com a saida inalterada.
 *
 * Sonda do RT-F2-06: mede o que sobra nos registradores xmm0..15 depois que
 * o nucleo retorna. Despeja os 16 registradores imediatamente apos a chamada,
 * antes que qualquer outra coisa os toque, e procura material secreto.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

int rsd_s_v5_core_ct(const uint16_t *in_state, const uint16_t *rk_flat,
                     const uint16_t *rc, int rounds, int fault_word,
                     uint16_t fault_mask, uint16_t *out_state);

#define RSD_W 32
#define ROUNDS 8

/* Despejo inline: sem chamada de funcao entre o retorno do nucleo e o despejo. */
#define DESPEJAR_XMM(buf)                                                   \
    __asm__ __volatile__(                                                   \
        "vmovdqu %%xmm0,   0(%0)\n\t"  "vmovdqu %%xmm1,  16(%0)\n\t"        \
        "vmovdqu %%xmm2,  32(%0)\n\t"  "vmovdqu %%xmm3,  48(%0)\n\t"        \
        "vmovdqu %%xmm4,  64(%0)\n\t"  "vmovdqu %%xmm5,  80(%0)\n\t"        \
        "vmovdqu %%xmm6,  96(%0)\n\t"  "vmovdqu %%xmm7, 112(%0)\n\t"        \
        "vmovdqu %%xmm8, 128(%0)\n\t"  "vmovdqu %%xmm9, 144(%0)\n\t"        \
        "vmovdqu %%xmm10,160(%0)\n\t"  "vmovdqu %%xmm11,176(%0)\n\t"        \
        "vmovdqu %%xmm12,192(%0)\n\t"  "vmovdqu %%xmm13,208(%0)\n\t"        \
        "vmovdqu %%xmm14,224(%0)\n\t"  "vmovdqu %%xmm15,240(%0)\n\t"        \
        :: "r"(buf) : "memory")

/* Conta quantas das 16 palavras de 16 bits de `alvo` aparecem no despejo. */
static int procurar(const uint8_t *despejo, const uint16_t *alvo, int n_alvo,
                    int *quais) {
    uint16_t pal[128];
    memcpy(pal, despejo, 256);
    int achados = 0;
    for (int a = 0; a < n_alvo; ++a) {
        for (int p = 0; p < 128; ++p) {
            if (pal[p] == alvo[a]) {
                if (quais) quais[achados] = a;
                ++achados;
                break;
            }
        }
    }
    return achados;
}

int main(void) {
    static uint8_t despejo[256] __attribute__((aligned(32)));
    uint16_t in_state[RSD_W], rk[(ROUNDS + 1) * RSD_W], rc[ROUNDS];
    uint16_t out[RSD_W];

    /* Material distinguivel: palavras raras, para que uma coincidencia ao acaso
     * seja improvavel (16 valores distintos num despejo de 128 palavras). */
    for (int i = 0; i < RSD_W; ++i) in_state[i] = (uint16_t)(0xA000u + i);
    for (int i = 0; i < (ROUNDS + 1) * RSD_W; ++i) rk[i] = (uint16_t)(0xB000u + i);
    for (int r = 0; r < ROUNDS; ++r) rc[r] = (uint16_t)(0xC000u + r);

    /* Aquece: a primeira chamada inicializa as tabelas e nao e representativa. */
    rsd_s_v5_core_ct(in_state, rk, rc, ROUNDS, -1, 0, out);

    memset(despejo, 0, sizeof despejo);
    rsd_s_v5_core_ct(in_state, rk, rc, ROUNDS, -1, 0, out);
    DESPEJAR_XMM(despejo);

    int nao_nulos = 0;
    for (int i = 0; i < 256; ++i) if (despejo[i]) ++nao_nulos;

    /* Estado interno secreto: a saida de cada rodada intermediaria. O nucleo e
     * determinista, entao core(rounds=r) devolve o estado apos r rodadas. */
    uint16_t interno[ROUNDS][RSD_W];
    for (int r = 1; r <= ROUNDS; ++r) {
        rsd_s_v5_core_ct(in_state, rk, rc, r, -1, 0, interno[r - 1]);
    }
    /* Refaz a chamada medida, porque as linhas acima sujaram os registradores. */
    memset(despejo, 0, sizeof despejo);
    rsd_s_v5_core_ct(in_state, rk, rc, ROUNDS, -1, 0, out);
    DESPEJAR_XMM(despejo);

    int quais[RSD_W];
    int da_saida   = procurar(despejo, out, RSD_W, quais);
    int da_subchave = procurar(despejo, &rk[ROUNDS * RSD_W], RSD_W, NULL);
    int por_rodada[ROUNDS];
    for (int r = 0; r < ROUNDS; ++r) {
        por_rodada[r] = procurar(despejo, interno[r], RSD_W, NULL);
    }

    printf("{\n");
    printf("  \"bytes_nao_nulos_em_xmm0_15\": %d,\n", nao_nulos);
    printf("  \"de_256\": 256,\n");
    printf("  \"palavras_do_estado_de_saida_presentes\": %d,\n", da_saida);
    printf("  \"de_32\": 32,\n");
    printf("  \"palavras_da_ultima_subchave_presentes\": %d,\n", da_subchave);
    printf("  \"amostra_hex_xmm0\": \"");
    for (int i = 0; i < 16; ++i) printf("%02x", despejo[i]);
    printf("\",\n");
    printf("  \"primeiras_4_palavras_da_saida\": \"%04x %04x %04x %04x\",\n",
           out[0], out[1], out[2], out[3]);
    printf("  \"palavras_do_estado_interno_presentes_por_rodada\": {");
    for (int r = 0; r < ROUNDS; ++r) {
        printf("%s\"apos_%dR\": %d", r ? ", " : "", r + 1, por_rodada[r]);
    }
    printf("}\n");
    printf("}\n");
    return 0;
}
