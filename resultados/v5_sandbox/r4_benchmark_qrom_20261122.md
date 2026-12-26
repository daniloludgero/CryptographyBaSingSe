# R4 — Benchmark RSD-S v5.1 vs SHA/HMAC/BLAKE2 + testes análogos a QROM (2026-11-22)

> **Escopo:** proxy empírico. **Não** é prova em QROM, **não** certifica segurança pós-quântica.

## 1. Latência (loop Python, n=4000; RSD usa C core AVX2 via ctypes + fragmentação em Python; hashes via hashlib/OpenSSL)

| Primitiva | µs/chamada |
|---|---|
| RSD-S v5.1 (8R + SHA-256) | 32.74 |
| RSD-S v5.1 core cru (8R, sem SHA) | 32.06 |
| CONTROLE RSD-S 1R cru | 12.7 |
| CONTROLE RSD-S 2R cru | 15.16 |
| HMAC-SHA256 | 1.26 |
| HMAC-SHA3-256 | 2.3 |
| BLAKE2b (keyed) | 0.67 |
| SHAKE256(k||m) | 0.76 |
| SHA3-256(k||m) | 0.76 |
| CONTROLE linear GF(2) | 2.03 |

## 2. Avalanche (flip de 1 bit de entrada, fração de bits de saída alterados; ideal 0.5)

| Primitiva | média | σ |
|---|---|---|
| RSD-S v5.1 core cru (8R, sem SHA) | 0.49978 | 0.02179 |
| CONTROLE RSD-S 1R cru | 0.4997 | 0.02233 |
| CONTROLE RSD-S 2R cru | 0.49958 | 0.02214 |
| HMAC-SHA256 | 0.50065 | 0.03107 |

## 3. Uniformidade do 1º byte (χ², 255 g.l., 2^16 amostras)

| Primitiva | χ² | p |
|---|---|---|
| RSD-S v5.1 core cru (8R, sem SHA) | 215.97 | 0.9637 |
| RSD-S v5.1 (8R + SHA-256) | 269.59 | 0.2534 |
| CONTROLE RSD-S 1R cru | 0.0 | 1.0 |
| HMAC-SHA256 | 218.22 | 0.954 |
| CONTROLE linear GF(2) | 0.0 | 1.0 |

## 4. Tabelas H_k de n bits vs ensemble de Oráculo Aleatório (z-scores; |z|>4 = distinguível)

### n=10
RO: collisions_N_minus_image=377.050, preimage_multiplicity=2.275, simon_max_xor_period_matches=8.100

| Primitiva | collisions_N_minus_image | preimage_multiplicity | simon_max_xor_period_matches | flags |
|---|---|---|---|---|
| RSD-S v5.1 (8R + SHA-256) | 0.24 | 0.26 | -1.1 | — |
| RSD-S v5.1 core cru (8R, sem SHA) | 1.18 | -2.02 | -1.1 | — |
| CONTROLE RSD-S 1R cru | 0.5 | -2.34 | -1.1 | — |
| CONTROLE RSD-S 2R cru | -0.36 | -1.04 | 0.47 | — |
| HMAC-SHA256 | 0.15 | -1.37 | -0.31 | — |
| HMAC-SHA3-256 | -0.62 | 0.26 | -1.1 | — |
| BLAKE2b (keyed) | 0.5 | -0.39 | -1.1 | — |
| SHAKE256(k||m) | -0.66 | -1.04 | 1.26 | — |
| SHA3-256(k||m) | 0.15 | -2.02 | -0.31 | — |
| CONTROLE linear GF(2) | -19.55 | -1.69 | 1985.56 | collisions_N_minus_image, simon_max_xor_period_matches |

### n=12
RO: collisions_N_minus_image=1505.175, preimage_multiplicity=1.750, simon_max_xor_period_matches=9.300

| Primitiva | collisions_N_minus_image | preimage_multiplicity | simon_max_xor_period_matches | flags |
|---|---|---|---|---|
| RSD-S v5.1 (8R + SHA-256) | 1.64 | 0.48 | 0.96 | — |
| RSD-S v5.1 core cru (8R, sem SHA) | -1.49 | 0.0 | 0.96 | — |
| CONTROLE RSD-S 1R cru | -7.76 | -0.48 | -1.71 | collisions_N_minus_image |
| CONTROLE RSD-S 2R cru | -0.68 | 1.9 | 0.43 | — |
| HMAC-SHA256 | -2.27 | 2.38 | -0.11 | — |
| HMAC-SHA3-256 | 1.03 | 1.43 | -0.64 | — |
| BLAKE2b (keyed) | 0.82 | 0.48 | 0.43 | — |
| SHAKE256(k||m) | 1.01 | 0.48 | -0.11 | — |
| SHA3-256(k||m) | 1.74 | 1.43 | -1.71 | — |
| CONTROLE linear GF(2) | -81.29 | -0.95 | 4354.14 | collisions_N_minus_image, simon_max_xor_period_matches |

### n=14
RO: collisions_N_minus_image=6035.175, preimage_multiplicity=1.700

| Primitiva | collisions_N_minus_image | preimage_multiplicity | flags |
|---|---|---|---|
| RSD-S v5.1 (8R + SHA-256) | -0.38 | 2.56 | — |
| RSD-S v5.1 core cru (8R, sem SHA) | 1.46 | 1.36 | — |
| CONTROLE RSD-S 1R cru | -60.91 | 0.16 | collisions_N_minus_image |
| CONTROLE RSD-S 2R cru | -0.58 | 0.56 | — |
| HMAC-SHA256 | -3.12 | 3.36 | — |
| HMAC-SHA3-256 | 0.82 | 1.36 | — |
| BLAKE2b (keyed) | -0.63 | 1.36 | — |
| SHAKE256(k||m) | -0.71 | 0.96 | — |
| SHA3-256(k||m) | -2.04 | 2.16 | — |
| CONTROLE linear GF(2) | 81.56 | 1.76 | collisions_N_minus_image |

## 5. Grover exato (statevector, n=12) sobre a tabela da primitiva

Nota: Grover simulado reproduz sin²((2k+1)θ) por construção; o que distingue primitivas é a multiplicidade M das pré-imagens (seção 4).

| Primitiva | M médio | k_opt médio | p_max médio | desvio máx vs teoria |
|---|---|---|---|---|
| RSD-S v5.1 (8R + SHA-256) | 2.33 | 36.7 | 0.9998 | 8.2e-15 |
| RSD-S v5.1 core cru (8R, sem SHA) | 1.33 | 45.0 | 1.0000 | 9.0e-15 |
| CONTROLE RSD-S 1R cru | 2.33 | 33.0 | 0.9998 | 6.2e-15 |
| CONTROLE RSD-S 2R cru | 1.67 | 43.0 | 0.9997 | 9.0e-15 |
| HMAC-SHA256 | 2.33 | 36.7 | 0.9998 | 8.2e-15 |
| HMAC-SHA3-256 | 2.67 | 31.7 | 0.9998 | 6.2e-15 |
| BLAKE2b (keyed) | 1.67 | 40.0 | 1.0000 | 8.9e-15 |
| SHAKE256(k||m) | 2.67 | 34.7 | 0.9996 | 9.0e-15 |
| SHA3-256(k||m) | 1.67 | 43.0 | 0.9997 | 9.0e-15 |
| CONTROLE linear GF(2) | 1.67 | 40.0 | 1.0000 | 9.0e-15 |

## 6. Veredito

| Primitiva | Distinguível do RO? | Testes sinalizados |
|---|---|---|
| RSD-S v5.1 (8R + SHA-256) | não | — |
| RSD-S v5.1 core cru (8R, sem SHA) | não | — |
| CONTROLE RSD-S 1R cru | SIM | collisions_N_minus_image |
| CONTROLE RSD-S 2R cru | não | — |
| HMAC-SHA256 | não | — |
| HMAC-SHA3-256 | não | — |
| BLAKE2b (keyed) | não | — |
| SHAKE256(k||m) | não | — |
| SHA3-256(k||m) | não | — |
| CONTROLE linear GF(2) | SIM | collisions_N_minus_image, simon_max_xor_period_matches |

## 7. Custos quânticos de referência (algébricos, não medidos)

| Alvo | Algoritmo | Consultas |
|---|---|---|
| Pré-imagem, saída 256 b | Grover | ~2^128 (profundidade serial, ver NIST) |
| Pré-imagem, saída 512 b (XOF512) | Grover | ~2^256 |
| Colisão, 256 b | BHT/CNS | ~2^85 consultas (2^{n/3}); trade-off com memória |
| Colisão, 512 b | BHT/CNS | ~2^170 |
| Chave 256 b | Grover | ~2^128 |

## 8. Limites honestos

- Domínio toy (n≤14 bits) não prova nada sobre 256/512 bits; mostra apenas ausência de estrutura grosseira testada.
- A saída pública usa SHA-256/SHAKE256: a segurança de pré-imagem/colisão final é herdada de SHA, não do núcleo SPN.
- Prova formal em QROM (Zhandry/Unruh) e revisão externa continuam pendentes; nada aqui altera `RESTRICOES_DE_PROJETO.md`.
