/*
 * Copyright (C) 2025 wolfSSL Inc.
 *
 * This file is part of wolfHSM.
 *
 * wolfHSM is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfHSM is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with wolfHSM.  If not, see <http://www.gnu.org/licenses/>.
 */
#ifndef WH_BENCH_MOD_ALL_H_
#define WH_BENCH_MOD_ALL_H_

#include "wh_bench_mod.h"

/* Echo benchmark module prototypes (wh_bench_mod_echo.c) */
int wh_Bench_Mod_Echo(whClientContext* client, whBenchOpContext* benchCtx,
                      int id, void* params);

/*
 * AES benchmark module prototypes (wh_bench_mod_aes.c)
 */
int wh_Bench_Mod_Aes128CTREncrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes128CTREncryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes128ECBEncrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes128ECBDecrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes128ECBEncryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes128ECBDecryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes128CBCEncrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes128CBCDecrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes128CBCEncryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes128CBCDecryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes128GCMEncrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes128GCMDecrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes128GCMEncryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes128GCMDecryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes256CTREncrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes256CTREncryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes256ECBEncrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes256ECBDecrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes256ECBEncryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes256ECBDecryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes256CBCEncrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes256CBCDecrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes256CBCEncryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes256CBCDecryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes256GCMEncrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes256GCMDecrypt(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Aes256GCMEncryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

int wh_Bench_Mod_Aes256GCMDecryptDma(whClientContext*  client,
                                     whBenchOpContext* ctx, int id,
                                     void* params);

/*
 * CMAC benchmark module prototypes (wh_bench_mod_cmac.c)
 */
int wh_Bench_Mod_CmacAes128(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);

int wh_Bench_Mod_CmacAes128Dma(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_CmacAes256(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);

int wh_Bench_Mod_CmacAes256Dma(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

/*
 * RNG benchmark module prototypes (wh_bench_mod_rng.c)
 */
int wh_Bench_Mod_Rng(whClientContext* client, whBenchOpContext* ctx, int id,
                     void* params);

/*
 * SHA2 benchmark module prototypes (wh_bench_mod_sha2.c)
 */
int wh_Bench_Mod_Sha256(whClientContext* client, whBenchOpContext* ctx, int id,
                        void* params);

int wh_Bench_Mod_Sha256Dma(whClientContext* client, whBenchOpContext* ctx,
                           int id, void* params);
int wh_Bench_Mod_Sha224(whClientContext* client, whBenchOpContext* ctx, int id,
                        void* params);

int wh_Bench_Mod_Sha224Dma(whClientContext* client, whBenchOpContext* ctx,
                           int id, void* params);
int wh_Bench_Mod_Sha384(whClientContext* client, whBenchOpContext* ctx, int id,
                        void* params);

int wh_Bench_Mod_Sha384Dma(whClientContext* client, whBenchOpContext* ctx,
                           int id, void* params);
int wh_Bench_Mod_Sha512(whClientContext* client, whBenchOpContext* ctx, int id,
                        void* params);

int wh_Bench_Mod_Sha512Dma(whClientContext* client, whBenchOpContext* ctx,
                           int id, void* params);
/*
 * SHA3 benchmark module prototypes (wh_bench_mod_sha3.c)
 */
int wh_Bench_Mod_Sha3224(whClientContext* client, whBenchOpContext* ctx, int id,
                         void* params);

int wh_Bench_Mod_Sha3224Dma(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);

int wh_Bench_Mod_Sha3256(whClientContext* client, whBenchOpContext* ctx, int id,
                         void* params);

int wh_Bench_Mod_Sha3256Dma(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);

int wh_Bench_Mod_Sha3384(whClientContext* client, whBenchOpContext* ctx, int id,
                         void* params);

int wh_Bench_Mod_Sha3384Dma(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);

int wh_Bench_Mod_Sha3512(whClientContext* client, whBenchOpContext* ctx, int id,
                         void* params);

int wh_Bench_Mod_Sha3512Dma(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);

/*
 * HMAC benchmark module prototypes (wh_bench_mod_hmac.c)
 */
int wh_Bench_Mod_HmacSha256(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);

int wh_Bench_Mod_HmacSha256Dma(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_HmacSha3224(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_HmacSha3224Dma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

int wh_Bench_Mod_HmacSha3256(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_HmacSha3256Dma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

int wh_Bench_Mod_HmacSha3384(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_HmacSha3384Dma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

int wh_Bench_Mod_HmacSha3512(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_HmacSha3512Dma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

/*
 * HKDF benchmark module prototypes (wh_bench_mod_hkdf.c)
 */
int wh_Bench_Mod_HkdfSha256(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);

/*
 * CMAC KDF benchmark module prototypes (wh_bench_mod_cmac_kdf.c)
 */
int wh_Bench_Mod_CmacKdf(whClientContext* client, whBenchOpContext* ctx, int id,
                         void* params);

/*
 * ECC benchmark module prototypes (wh_bench_mod_ecc.c)
 */
int wh_Bench_Mod_EccP256Sign(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_EccP256SignDma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

int wh_Bench_Mod_EccP256Verify(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_EccP256VerifyDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_EccP256KeyGen(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_EccP256Ecdh(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

/*
 * RSA benchmark module prototypes (wh_bench_mod_rsa.c)
 */
int wh_Bench_Mod_Rsa2048PubEncrypt(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Rsa2048PubEncryptDma(whClientContext*  client,
                                      whBenchOpContext* ctx, int id,
                                      void* params);

int wh_Bench_Mod_Rsa2048PrvDecrypt(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Rsa2048PrvDecryptDma(whClientContext*  client,
                                      whBenchOpContext* ctx, int id,
                                      void* params);

int wh_Bench_Mod_Rsa2048Sign(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_Rsa2048SignDma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

int wh_Bench_Mod_Rsa2048Verify(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_Rsa2048VerifyDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Rsa2048KeyGen(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_Rsa2048KeyGenDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Rsa4096PubEncrypt(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Rsa4096PubEncryptDma(whClientContext*  client,
                                      whBenchOpContext* ctx, int id,
                                      void* params);

int wh_Bench_Mod_Rsa4096PrvDecrypt(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Rsa4096PrvDecryptDma(whClientContext*  client,
                                      whBenchOpContext* ctx, int id,
                                      void* params);

int wh_Bench_Mod_Rsa4096Sign(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_Rsa4096SignDma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

int wh_Bench_Mod_Rsa4096Verify(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_Rsa4096VerifyDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Rsa4096KeyGen(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_Rsa4096KeyGenDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);


/*
 * Curve25519 benchmark module prototypes (wh_bench_mod_curve25519.c)
 */
int wh_Bench_Mod_Curve25519KeyGen(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_Curve25519SharedSecret(whClientContext*  client,
                                        whBenchOpContext* ctx, int id,
                                        void* params);

/*
 * ML-DSA benchmark module prototypes (wh_bench_mod_mldsa.c)
 */
/* ML-DSA with security level 44 */
int wh_Bench_Mod_MlDsa44Sign(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_MlDsa44SignDma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

int wh_Bench_Mod_MlDsa44Verify(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_MlDsa44VerifyDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_MlDsa44KeyGen(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_MlDsa44KeyGenDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

/* ML-DSA with security level 65 */
int wh_Bench_Mod_MlDsa65Sign(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_MlDsa65SignDma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

int wh_Bench_Mod_MlDsa65Verify(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_MlDsa65VerifyDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_MlDsa65KeyGen(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_MlDsa65KeyGenDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

/* ML-DSA with security level 87 */
int wh_Bench_Mod_MlDsa87Sign(whClientContext* client, whBenchOpContext* ctx,
                             int id, void* params);

int wh_Bench_Mod_MlDsa87SignDma(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);

int wh_Bench_Mod_MlDsa87Verify(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_MlDsa87VerifyDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_MlDsa87KeyGen(whClientContext* client, whBenchOpContext* ctx,
                               int id, void* params);

int wh_Bench_Mod_MlDsa87KeyGenDma(whClientContext*  client,
                                  whBenchOpContext* ctx, int id, void* params);

/*
 * SLH-DSA benchmark module prototypes (wh_bench_mod_slhdsa.c)
 */
#define WH_BENCH_SLHDSA_FN(fn)                            \
    int wh_Bench_Mod_SlhDsa##fn(whClientContext*  client, \
                                whBenchOpContext* ctx, int id, void* params)
#define WH_BENCH_SLHDSA_DECLARE(set)    \
    WH_BENCH_SLHDSA_FN(set##Sign);      \
    WH_BENCH_SLHDSA_FN(set##SignDma);   \
    WH_BENCH_SLHDSA_FN(set##Verify);    \
    WH_BENCH_SLHDSA_FN(set##VerifyDma); \
    WH_BENCH_SLHDSA_FN(set##KeyGen);    \
    WH_BENCH_SLHDSA_FN(set##KeyGenDma);

WH_BENCH_SLHDSA_DECLARE(Shake128s)
WH_BENCH_SLHDSA_DECLARE(Shake128f)
WH_BENCH_SLHDSA_DECLARE(Shake192s)
WH_BENCH_SLHDSA_DECLARE(Shake192f)
WH_BENCH_SLHDSA_DECLARE(Shake256s)
WH_BENCH_SLHDSA_DECLARE(Shake256f)
WH_BENCH_SLHDSA_DECLARE(Sha2128s)
WH_BENCH_SLHDSA_DECLARE(Sha2128f)
WH_BENCH_SLHDSA_DECLARE(Sha2192s)
WH_BENCH_SLHDSA_DECLARE(Sha2192f)
WH_BENCH_SLHDSA_DECLARE(Sha2256s)
WH_BENCH_SLHDSA_DECLARE(Sha2256f)
#undef WH_BENCH_SLHDSA_DECLARE

/*
 * ML-KEM benchmark module prototypes (wh_bench_mod_mlkem.c)
 */
int wh_Bench_Mod_MlKem512KeyGen(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);
int wh_Bench_Mod_MlKem512KeyGenDma(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);
int wh_Bench_Mod_MlKem512Encaps(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);
int wh_Bench_Mod_MlKem512EncapsDma(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);
int wh_Bench_Mod_MlKem512Decaps(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);
int wh_Bench_Mod_MlKem512DecapsDma(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_MlKem768KeyGen(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);
int wh_Bench_Mod_MlKem768KeyGenDma(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);
int wh_Bench_Mod_MlKem768Encaps(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);
int wh_Bench_Mod_MlKem768EncapsDma(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);
int wh_Bench_Mod_MlKem768Decaps(whClientContext* client, whBenchOpContext* ctx,
                                int id, void* params);
int wh_Bench_Mod_MlKem768DecapsDma(whClientContext*  client,
                                   whBenchOpContext* ctx, int id, void* params);

int wh_Bench_Mod_MlKem1024KeyGen(whClientContext* client,
                                 whBenchOpContext* ctx, int id, void* params);
int wh_Bench_Mod_MlKem1024KeyGenDma(whClientContext*  client,
                                    whBenchOpContext* ctx, int id,
                                    void* params);
int wh_Bench_Mod_MlKem1024Encaps(whClientContext* client,
                                 whBenchOpContext* ctx, int id, void* params);
int wh_Bench_Mod_MlKem1024EncapsDma(whClientContext*  client,
                                    whBenchOpContext* ctx, int id,
                                    void* params);
int wh_Bench_Mod_MlKem1024Decaps(whClientContext* client,
                                 whBenchOpContext* ctx, int id, void* params);
int wh_Bench_Mod_MlKem1024DecapsDma(whClientContext*  client,
                                    whBenchOpContext* ctx, int id,
                                    void* params);

/*
 * LMS benchmark module prototypes (wh_bench_mod_lms.c)
 *
 * LMS is stateful (hash-based) and DMA-only in wolfHSM, so there is a single
 * variant per operation (no non-DMA counterpart).
 */
int wh_Bench_Mod_LmsKeyGen(whClientContext* client, whBenchOpContext* ctx,
                           int id, void* params);
int wh_Bench_Mod_LmsSign(whClientContext* client, whBenchOpContext* ctx, int id,
                         void* params);
int wh_Bench_Mod_LmsVerify(whClientContext* client, whBenchOpContext* ctx,
                           int id, void* params);

/*
 * XMSS benchmark module prototypes (wh_bench_mod_xmss.c)
 *
 * XMSS is stateful (hash-based) and DMA-only in wolfHSM, so there is a single
 * variant per operation (no non-DMA counterpart).
 */
int wh_Bench_Mod_XmssKeyGen(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);
int wh_Bench_Mod_XmssSign(whClientContext* client, whBenchOpContext* ctx,
                          int id, void* params);
int wh_Bench_Mod_XmssVerify(whClientContext* client, whBenchOpContext* ctx,
                            int id, void* params);

#endif /* WH_BENCH_MOD_ALL_H_ */
