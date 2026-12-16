/*
 * Copyright (C) 2026 wolfSSL Inc.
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
/*
 * test-refactor/misc/wh_test_key_export_public_dma.c
 *
 * Tests for a DMA public key export into a client buffer larger than the
 * server's staging area.
 */

#include "wolfhsm/wh_settings.h"

#include <stdint.h>
#include <string.h>

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_keyid.h"
#include "wolfhsm/wh_message.h"
#include "wolfhsm/wh_server.h"
#include "wolfhsm/wh_transport_mem.h"

#if !defined(WOLFHSM_CFG_NO_CRYPTO)
#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/ecc.h"
#include "wolfssl/wolfcrypt/random.h"
#ifdef WOLFSSL_HAVE_MLDSA
#include "wolfssl/wolfcrypt/dilithium.h"
#endif
#ifdef WOLFSSL_HAVE_MLKEM
#include "wolfssl/wolfcrypt/wc_mlkem.h"
#endif
#include "wolfssl/wolfcrypt/asn_public.h"
#include "wolfssl/certs_test.h"
#include "wolfhsm/wh_message_keystore.h"
#include "wolfhsm/wh_server_crypto.h"
#include "wolfhsm/wh_server_keystore.h"
#endif

#include "wh_test_common.h"
#include "wh_test_list.h"

#if defined(WOLFHSM_CFG_ENABLE_SERVER) && !defined(WOLFHSM_CFG_NO_CRYPTO) && \
    defined(WOLFHSM_CFG_DMA) && defined(HAVE_ECC) &&                         \
    defined(HAVE_ECC_KEY_EXPORT) && defined(USE_CERT_BUFFERS_256)

#define BUFFER_SIZE 4096

#define WH_TEST_EXPORT_KEY_ID ((whKeyId)0x7E)
/* Largest DER the server stages in the comm buffer */
#define WH_TEST_EXPORT_STAGE_MAX \
    (WOLFHSM_CFG_COMM_DATA_LEN - \
     sizeof(whMessageKeystore_ExportPublicDmaResponse))
#define WH_TEST_PUB_DER_MAX 128

#if defined(WOLFSSL_HAVE_MLDSA) && defined(WOLFSSL_MLDSA_PUBLIC_KEY) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) && !defined(WOLFSSL_NO_ML_DSA_87)
#define WH_TEST_EXPORT_MLDSA
#endif
#if defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
    !defined(WOLFSSL_NO_ML_KEM_1024)
#define WH_TEST_EXPORT_MLKEM
#endif

#if defined(WH_TEST_EXPORT_MLDSA)
#define WH_TEST_EXPORT_KEY_MAX MLDSA_MAX_PUB_KEY_DER_SIZE
#elif defined(WH_TEST_EXPORT_MLKEM)
#define WH_TEST_EXPORT_KEY_MAX WC_ML_KEM_MAX_PUBLIC_KEY_SIZE
#else
#define WH_TEST_EXPORT_KEY_MAX WH_TEST_PUB_DER_MAX
#endif

typedef struct {
    whServerContext       server[1];
    whServerCryptoContext crypto[1];

    uint8_t                     reqBuf[BUFFER_SIZE];
    uint8_t                     respBuf[BUFFER_SIZE];
    whTransportMemConfig        tmcf[1];
    whTransportServerCb         tscb[1];
    whTransportMemServerContext tmsc[1];
    whCommServerConfig          cs_conf[1];
    whServerConfig              s_conf[1];
} TestCtx;

static TestCtx _ctx;
static uint8_t _respPacket[WOLFHSM_CFG_COMM_DATA_LEN];
/* Exceeds the staging area and holds the largest test key */
static uint8_t _mappedBuf[WOLFHSM_CFG_COMM_DATA_LEN + WH_TEST_EXPORT_KEY_MAX];
/* Client address that WRITE_PRE maps to _mappedBuf */
static uint8_t _clientTag;

static size_t _lastWritePreLen;
static size_t _lastWritePostLen;
static int    _failWriteOper = -1;

static int _SetupServer(TestCtx* ctx)
{
    memset(ctx, 0, sizeof(*ctx));

    ctx->tmcf[0] = (whTransportMemConfig){
        .req       = (whTransportMemCsr*)ctx->reqBuf,
        .req_size  = sizeof(ctx->reqBuf),
        .resp      = (whTransportMemCsr*)ctx->respBuf,
        .resp_size = sizeof(ctx->respBuf),
    };
    ctx->tscb[0]    = (whTransportServerCb)WH_TRANSPORT_MEM_SERVER_CB;
    ctx->cs_conf[0] = (whCommServerConfig){
        .transport_cb      = ctx->tscb,
        .transport_context = (void*)ctx->tmsc,
        .transport_config  = (void*)ctx->tmcf,
        .server_id         = 125,
    };

    ctx->s_conf[0] = (whServerConfig){
        .comm_config = ctx->cs_conf,
        .crypto      = ctx->crypto,
    };

    WH_TEST_RETURN_ON_FAIL(wolfCrypt_Init());
    WH_TEST_RETURN_ON_FAIL(
        wc_InitRng_ex(ctx->crypto->rng, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wh_Server_Init(ctx->server, ctx->s_conf));
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_SetConnected(ctx->server, WH_COMM_CONNECTED));
    return 0;
}

static void _CleanupServer(TestCtx* ctx)
{
    (void)wh_Server_Cleanup(ctx->server);
    (void)wc_FreeRng(ctx->crypto->rng);
    (void)wolfCrypt_Cleanup();
}

static int _TestDmaCb(whServerContext* server, uintptr_t clientAddr,
                      void** serverPtr, size_t len, whServerDmaOper oper,
                      whServerDmaFlags flags)
{
    (void)server;
    (void)flags;

    if (oper == WH_DMA_OPER_CLIENT_WRITE_PRE) {
        _lastWritePreLen = len;
        if (clientAddr == (uintptr_t)&_clientTag) {
            *serverPtr = _mappedBuf;
        }
    }
    else if (oper == WH_DMA_OPER_CLIENT_WRITE_POST) {
        _lastWritePostLen = len;
    }
    return ((int)oper == _failWriteOper) ? WH_ERROR_ACCESS : WH_ERROR_OK;
}

static whKeyId _ServerKeyId(whServerContext* server)
{
    return wh_KeyId_TranslateFromClient(
        WH_KEYTYPE_CRYPTO, server->comm->client_id, WH_TEST_EXPORT_KEY_ID);
}

/* Cache the P-256 test key and return its public DER for comparison. */
static int _CacheEccKey(whServerContext* server, uint8_t* pubDer,
                        word32* pubDerSz)
{
    ecc_key key[1];
    word32  idx = 0;
    int     ret;

    ret = wc_ecc_init_ex(key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_EccPrivateKeyDecode(ecc_key_der_256, &idx, key,
                                     sizeof_ecc_key_der_256);
        if (ret == 0) {
            ret = wc_EccPublicKeyToDer(key, pubDer, *pubDerSz, 1);
            if (ret > 0) {
                *pubDerSz = (word32)ret;
                ret       = 0;
            }
        }
        if (ret == 0) {
            ret = wh_Server_EccKeyCacheImport(server, key, _ServerKeyId(server),
                                              WH_NVM_FLAGS_NONE, 0, NULL);
        }
        wc_ecc_free(key);
    }
    return ret;
}

static int _ExportPublicDma(whServerContext* server, uint16_t algo,
                            uint64_t addr, uint64_t sz,
                            whMessageKeystore_ExportPublicDmaResponse* resp)
{
    whMessageKeystore_ExportPublicDmaRequest req;
    uint16_t                                 respSz = 0;
    int                                      ret;

    memset(&req, 0, sizeof(req));
    req.key.addr = addr;
    req.key.sz   = sz;
    req.id       = WH_TEST_EXPORT_KEY_ID;
    req.algo     = algo;

    _lastWritePreLen  = 0;
    _lastWritePostLen = 0;
    memset(_respPacket, 0, sizeof(_respPacket));
    ret = wh_Server_HandleKeyRequest(server, WH_COMM_MAGIC_NATIVE,
                                     WH_KEY_EXPORT_PUBLIC_DMA, sizeof(req),
                                     &req, &respSz, _respPacket);
    memcpy(resp, _respPacket, sizeof(*resp));
    if (ret == WH_ERROR_OK) {
        ret = (int)resp->rc;
    }
    return ret;
}

static int _whTest_ExportPublicDmaDirect(whServerContext* server, uint16_t algo,
                                         const uint8_t* pubDer, word32 pubDerSz)
{
    whMessageKeystore_ExportPublicDmaResponse resp;
    word32                                    i;

    memset(_mappedBuf, 0xA5, sizeof(_mappedBuf));
    WH_TEST_RETURN_ON_FAIL(_ExportPublicDma(
        server, algo, (uintptr_t)&_clientTag, sizeof(_mappedBuf), &resp));
    WH_TEST_ASSERT_RETURN(_lastWritePreLen == sizeof(_mappedBuf));
    WH_TEST_ASSERT_RETURN(_lastWritePostLen == sizeof(_mappedBuf));
    WH_TEST_ASSERT_RETURN(resp.len == pubDerSz);
    WH_TEST_ASSERT_RETURN(memcmp(_mappedBuf, pubDer, pubDerSz) == 0);
    /* The bytes after the DER that WRITE_POST copies back are cleared */
    for (i = pubDerSz; i < sizeof(_mappedBuf); i++) {
        WH_TEST_ASSERT_RETURN(_mappedBuf[i] == 0);
    }

    /* One byte short gets NOSPACE on the staged or the direct path */
    _mappedBuf[pubDerSz - 1] = (uint8_t)~pubDer[pubDerSz - 1];
    WH_TEST_ASSERT_RETURN(_ExportPublicDma(server, algo, (uintptr_t)&_clientTag,
                                           pubDerSz - 1,
                                           &resp) == WH_ERROR_NOSPACE);
    WH_TEST_ASSERT_RETURN(_mappedBuf[pubDerSz - 1] ==
                          (uint8_t)~pubDer[pubDerSz - 1]);
    WH_TEST_ASSERT_RETURN(
        _lastWritePreLen ==
        ((pubDerSz - 1 > WH_TEST_EXPORT_STAGE_MAX) ? pubDerSz - 1 : 0));
    WH_TEST_ASSERT_RETURN(_lastWritePostLen == _lastWritePreLen);
    return 0;
}

static int _whTest_ExportPublicDmaNullAddr(whServerContext* server)
{
    whMessageKeystore_ExportPublicDmaResponse resp;

    WH_TEST_ASSERT_RETURN(_ExportPublicDma(server, WH_KEY_ALGO_ECC, 0,
                                           sizeof(_mappedBuf),
                                           &resp) == WH_ERROR_BADARGS);
    WH_TEST_ASSERT_RETURN(_lastWritePostLen == sizeof(_mappedBuf));
    return 0;
}

/* A failed WRITE_PRE or WRITE_POST reports the client buffer as bad */
static int _whTest_ExportPublicDmaCbFails(whServerContext* server,
                                          whServerDmaOper  oper)
{
    whMessageKeystore_ExportPublicDmaResponse resp;
    int                                       ret;

    _failWriteOper = (int)oper;
    ret = _ExportPublicDma(server, WH_KEY_ALGO_ECC, (uintptr_t)&_clientTag,
                           sizeof(_mappedBuf), &resp);
    _failWriteOper = -1;

    WH_TEST_ASSERT_RETURN(ret == WH_ERROR_ACCESS);
    WH_TEST_ASSERT_RETURN(resp.dmaAddrStatus.badAddr.addr ==
                          (uintptr_t)&_clientTag);
    WH_TEST_ASSERT_RETURN(resp.dmaAddrStatus.badAddr.sz == sizeof(_mappedBuf));
    return 0;
}

#ifdef WH_TEST_EXPORT_MLDSA
static int _whTest_ExportPublicDmaMlDsa(whServerContext* server, WC_RNG* rng)
{
    static uint8_t pubDer[MLDSA_MAX_PUB_KEY_DER_SIZE];
    wc_MlDsaKey    key[1];
    word32         pubDerSz = 0;
    int            ret;

    ret = wc_MlDsaKey_Init(key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(key, WC_ML_DSA_87);
        if (ret == 0) {
            ret = wc_MlDsaKey_MakeKey(key, rng);
        }
        if (ret == 0) {
            ret = wc_MlDsaKey_PublicKeyToDer(key, pubDer, sizeof(pubDer), 1);
            if (ret > 0) {
                pubDerSz = (word32)ret;
                ret      = 0;
            }
        }
        if (ret == 0) {
            ret = wh_Server_MlDsaKeyCacheImport(
                server, key, _ServerKeyId(server), WH_NVM_FLAGS_NONE, 0, NULL);
        }
        if (ret == 0) {
            ret = _whTest_ExportPublicDmaDirect(server, WH_KEY_ALGO_MLDSA,
                                                pubDer, pubDerSz);
        }
        wc_MlDsaKey_Free(key);
    }
    (void)wh_Server_KeystoreEvictKey(server, _ServerKeyId(server));
    return ret;
}
#endif /* WH_TEST_EXPORT_MLDSA */

#ifdef WH_TEST_EXPORT_MLKEM
static int _whTest_ExportPublicDmaMlKem(whServerContext* server, WC_RNG* rng)
{
    static uint8_t pub[WC_ML_KEM_MAX_PUBLIC_KEY_SIZE];
    MlKemKey       key[1];
    word32         pubSz = 0;
    int            ret;

    ret = wc_MlKemKey_Init(key, WC_ML_KEM_1024, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKey(key, rng);
        if (ret == 0) {
            ret = wc_MlKemKey_PublicKeySize(key, &pubSz);
        }
        if (ret == 0) {
            ret = wc_MlKemKey_EncodePublicKey(key, pub, pubSz);
        }
        if (ret == 0) {
            ret = wh_Server_MlKemKeyCacheImport(
                server, key, _ServerKeyId(server), WH_NVM_FLAGS_NONE, 0, NULL);
        }
        if (ret == 0) {
            ret = _whTest_ExportPublicDmaDirect(server, WH_KEY_ALGO_MLKEM, pub,
                                                pubSz);
        }
        wc_MlKemKey_Free(key);
    }
    (void)wh_Server_KeystoreEvictKey(server, _ServerKeyId(server));
    return ret;
}
#endif /* WH_TEST_EXPORT_MLKEM */

int whTest_KeyExportPublicDma(void* ctx)
{
    whServerContext* server = _ctx.server;
    uint8_t          pubDer[WH_TEST_PUB_DER_MAX];
    word32           pubDerSz = sizeof(pubDer);
    int              ret;

    (void)ctx;
    WH_TEST_PRINT("Testing DMA public key export into client memory...\n");

    WH_TEST_RETURN_ON_FAIL(_SetupServer(&_ctx));

    ret = wh_Server_DmaRegisterCb(server, _TestDmaCb);
    if (ret == 0) {
        ret = _CacheEccKey(server, pubDer, &pubDerSz);
    }
    if (ret == 0) {
        ret = _whTest_ExportPublicDmaDirect(server, WH_KEY_ALGO_ECC, pubDer,
                                            pubDerSz);
    }
    if (ret == 0) {
        ret = _whTest_ExportPublicDmaNullAddr(server);
    }
    if (ret == 0) {
        ret = _whTest_ExportPublicDmaCbFails(server,
                                             WH_DMA_OPER_CLIENT_WRITE_PRE);
    }
    if (ret == 0) {
        ret = _whTest_ExportPublicDmaCbFails(server,
                                             WH_DMA_OPER_CLIENT_WRITE_POST);
    }
    (void)wh_Server_KeystoreEvictKey(server, _ServerKeyId(server));

#ifdef WH_TEST_EXPORT_MLDSA
    if (ret == 0) {
        ret = _whTest_ExportPublicDmaMlDsa(server, _ctx.crypto->rng);
    }
#endif
#ifdef WH_TEST_EXPORT_MLKEM
    if (ret == 0) {
        ret = _whTest_ExportPublicDmaMlKem(server, _ctx.crypto->rng);
    }
#endif

    _CleanupServer(&_ctx);
    return ret;
}

#endif /* SERVER && !NO_CRYPTO && DMA && HAVE_ECC && USE_CERT_BUFFERS_256 */
