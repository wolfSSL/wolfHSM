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
 * test-refactor/server/wh_test_key_export_public_dma.c
 *
 * Server-side tests for a DMA public key export into a client buffer larger
 * than the comm buffer.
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

#if !defined(WOLFHSM_CFG_NO_CRYPTO)
#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/ecc.h"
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

#define WH_TEST_EXPORT_KEY_ID ((whKeyId)0x7E)
#define WH_TEST_PUB_DER_MAX 128

static uint8_t _respPacket[WOLFHSM_CFG_COMM_DATA_LEN];
/* Larger than the comm buffer, so the server encodes straight into it */
static uint8_t _clientBuf[WOLFHSM_CFG_COMM_DATA_LEN + 64];

static size_t _lastWritePreLen;
static size_t _lastWritePostLen;
static int    _failWriteOper = -1;

static int _TestDmaCb(whServerContext* server, uintptr_t clientAddr,
                      void** serverPtr, size_t len, whServerDmaOper oper,
                      whServerDmaFlags flags)
{
    (void)server;
    (void)clientAddr;
    (void)serverPtr;
    (void)flags;

    if (oper == WH_DMA_OPER_CLIENT_WRITE_PRE) {
        _lastWritePreLen = len;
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

static int _ExportPublicDma(whServerContext* server, uint64_t addr, uint64_t sz,
                            whMessageKeystore_ExportPublicDmaResponse* resp)
{
    whMessageKeystore_ExportPublicDmaRequest req;
    uint16_t                                 respSz = 0;
    int                                      ret;

    memset(&req, 0, sizeof(req));
    req.key.addr = addr;
    req.key.sz   = sz;
    req.id       = WH_TEST_EXPORT_KEY_ID;
    req.algo     = WH_KEY_ALGO_ECC;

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

static int _whTest_ExportPublicDmaDirect(whServerContext* server,
                                         const uint8_t* pubDer, word32 pubDerSz)
{
    whMessageKeystore_ExportPublicDmaResponse resp;

    memset(_clientBuf, 0, sizeof(_clientBuf));
    WH_TEST_RETURN_ON_FAIL(_ExportPublicDma(server, (uintptr_t)_clientBuf,
                                            sizeof(_clientBuf), &resp));
    WH_TEST_ASSERT_RETURN(_lastWritePreLen == sizeof(_clientBuf));
    WH_TEST_ASSERT_RETURN(_lastWritePostLen == sizeof(_clientBuf));
    WH_TEST_ASSERT_RETURN(resp.len == pubDerSz);
    WH_TEST_ASSERT_RETURN(memcmp(_clientBuf, pubDer, pubDerSz) == 0);
    return 0;
}

static int _whTest_ExportPublicDmaNullAddr(whServerContext* server)
{
    whMessageKeystore_ExportPublicDmaResponse resp;

    WH_TEST_ASSERT_RETURN(_ExportPublicDma(server, 0, sizeof(_clientBuf),
                                           &resp) == WH_ERROR_BADARGS);
    WH_TEST_ASSERT_RETURN(_lastWritePostLen == sizeof(_clientBuf));
    return 0;
}

/* A failed WRITE_PRE or WRITE_POST reports the client buffer as bad */
static int _whTest_ExportPublicDmaCbFails(whServerContext* server,
                                          whServerDmaOper  oper)
{
    whMessageKeystore_ExportPublicDmaResponse resp;
    int                                       ret;

    _failWriteOper = (int)oper;
    ret = _ExportPublicDma(server, (uintptr_t)_clientBuf, sizeof(_clientBuf),
                           &resp);
    _failWriteOper = -1;

    WH_TEST_ASSERT_RETURN(ret == WH_ERROR_ACCESS);
    WH_TEST_ASSERT_RETURN(resp.dmaAddrStatus.badAddr.addr ==
                          (uintptr_t)_clientBuf);
    WH_TEST_ASSERT_RETURN(resp.dmaAddrStatus.badAddr.sz == sizeof(_clientBuf));
    return 0;
}

#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
static int _clientWriteCount;

static int _CountingCopyCb(whServerContext* server, uintptr_t clientAddr,
                           uintptr_t serverPtr, size_t len,
                           whServerDmaCopyOper oper, whServerDmaFlags flags)
{
    (void)server;
    (void)flags;

    if (oper == WH_DMA_COPY_OPER_CLIENT_WRITE) {
        _clientWriteCount++;
        memcpy((void*)clientAddr, (void*)serverPtr, len);
    }
    else {
        memcpy((void*)serverPtr, (void*)clientAddr, len);
    }
    return WH_ERROR_OK;
}

/* A copy callback keeps the export in the comm buffer even for a large
 * client buffer, and the DER reaches the client through the callback. */
static int _whTest_ExportPublicDmaCustomCopy(whServerContext* server,
                                             const uint8_t*   pubDer,
                                             word32           pubDerSz)
{
    whMessageKeystore_ExportPublicDmaResponse resp;
    int                                       ret;

    memset(_clientBuf, 0, sizeof(_clientBuf));
    _clientWriteCount = 0;
    ret               = wh_Server_DmaRegisterMemCopyCb(server, _CountingCopyCb);
    if (ret == 0) {
        ret = _ExportPublicDma(server, (uintptr_t)_clientBuf,
                               sizeof(_clientBuf), &resp);
    }
    (void)wh_Server_DmaRegisterMemCopyCb(server, NULL);

    WH_TEST_RETURN_ON_FAIL(ret);
    WH_TEST_ASSERT_RETURN(_clientWriteCount == 1);
    WH_TEST_ASSERT_RETURN(resp.len == pubDerSz);
    WH_TEST_ASSERT_RETURN(memcmp(_clientBuf, pubDer, pubDerSz) == 0);
    return 0;
}
#endif /* WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY */

int whTest_KeyExportPublicDma(whServerContext* server)
{
    uint8_t                         pubDer[WH_TEST_PUB_DER_MAX];
    word32                          pubDerSz  = sizeof(pubDer);
    whServerDmaClientMemCb          savedCb   = server->dma.cb;
    const whServerDmaAddrAllowList* savedList = server->dma.dmaAddrAllowList;
#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
    whServerDmaMemCopyCb savedCopyCb = server->dma.memCopyCb;
#endif
    int ret;

    WH_TEST_PRINT("Testing DMA public key export into client memory...\n");

    ret = wh_Server_DmaRegisterCb(server, _TestDmaCb);
    if (ret == 0) {
        ret = wh_Server_DmaRegisterAllowList(server, NULL);
    }
#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
    if (ret == 0) {
        ret = wh_Server_DmaRegisterMemCopyCb(server, NULL);
    }
#endif
    if (ret == 0) {
        ret = _CacheEccKey(server, pubDer, &pubDerSz);
    }
    if (ret == 0) {
        ret = _whTest_ExportPublicDmaDirect(server, pubDer, pubDerSz);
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
#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
    if (ret == 0) {
        ret = _whTest_ExportPublicDmaCustomCopy(server, pubDer, pubDerSz);
    }
#endif

    (void)wh_Server_KeystoreEvictKey(server, _ServerKeyId(server));
    (void)wh_Server_DmaRegisterCb(server, savedCb);
    (void)wh_Server_DmaRegisterAllowList(server, savedList);
#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
    (void)wh_Server_DmaRegisterMemCopyCb(server, savedCopyCb);
#endif
    return ret;
}

#endif /* SERVER && !NO_CRYPTO && DMA && HAVE_ECC && USE_CERT_BUFFERS_256 */
