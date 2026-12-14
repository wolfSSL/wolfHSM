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
 * test-refactor/server/wh_test_nvm_policy.c
 *
 * Server-side test that the policy-checked keystore APIs report denials
 * correctly when NVM is attached. Complements wh_test_nvm_optional.c, which
 * covers the same APIs with the NVM detached. Also checks that the evict option
 * on crypto requests obeys the same policy, and that a failed DMA keygen still
 * removes the key it made.
 */

#include "wolfhsm/wh_settings.h"

#include <stdint.h>
#include <string.h>

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_crypto.h"
#include "wolfhsm/wh_message_crypto.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_server.h"
#include "wolfhsm/wh_server_crypto.h"
#include "wolfhsm/wh_server_keystore.h"

#include "wh_test_common.h"
#include "wh_test_list.h"

#if defined(WOLFHSM_CFG_ENABLE_SERVER) && !defined(WOLFHSM_CFG_NO_CRYPTO)

#define WH_TEST_NVMPOL_KEYLEN (32)

/* Requests with an evict option that the tests below send. LMS and XMSS
 * signing only goes over DMA. */
#if defined(WOLFHSM_CFG_DMA) && defined(WOLFSSL_HAVE_LMS) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY)
#define WH_TEST_NVMPOL_LMS_SIGN
#endif
#if defined(WOLFHSM_CFG_DMA) && defined(WOLFSSL_HAVE_XMSS) && \
    !defined(WOLFSSL_XMSS_VERIFY_ONLY)
#define WH_TEST_NVMPOL_XMSS_SIGN
#endif
#if !defined(NO_RSA) || defined(HAVE_ECC) || \
    defined(WH_TEST_NVMPOL_LMS_SIGN) || defined(WH_TEST_NVMPOL_XMSS_SIGN)
#define WH_TEST_NVMPOL_EVICT_OPTION
#endif

/* DMA keygens that cache the new key before sending its public key back */
#if defined(WOLFHSM_CFG_DMA) && defined(WOLFSSL_HAVE_MLDSA) && \
    !defined(WOLFSSL_MLDSA_NO_MAKE_KEY) &&                     \
    defined(WOLFSSL_MLDSA_PUBLIC_KEY) && !defined(WOLFSSL_NO_ML_DSA_44)
#define WH_TEST_NVMPOL_MLDSA_KEYGEN
#endif
#if defined(WOLFHSM_CFG_DMA) && defined(WOLFSSL_HAVE_SLHDSA) && \
    !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && defined(WOLFSSL_SLHDSA_PARAM_128S)
#define WH_TEST_NVMPOL_SLHDSA_KEYGEN
#endif
#if defined(WOLFHSM_CFG_DMA) && defined(WOLFSSL_HAVE_MLKEM) && \
    !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && !defined(WOLFSSL_NO_ML_KEM_512)
#define WH_TEST_NVMPOL_MLKEM_KEYGEN
#endif
#if defined(WH_TEST_NVMPOL_MLDSA_KEYGEN) ||  \
    defined(WH_TEST_NVMPOL_SLHDSA_KEYGEN) || \
    defined(WH_TEST_NVMPOL_MLKEM_KEYGEN)
#define WH_TEST_NVMPOL_KEYGEN_CLEANUP
#endif

/* A destroy batch naming an absent id must still destroy the present ones */
static int _whTest_NvmPolicyDestroyBatchMissingId(whServerContext* server)
{
    whNvmMetadata meta[1];
    whNvmMetadata outMeta[1];
    uint8_t       data[]  = {0xA1, 0xB2, 0xC3, 0xD4};
    whNvmId       present = 0x0310;
    whNvmId       absent  = 0x0311;
    whNvmId       list[2];

    list[0] = absent;
    list[1] = present;

    memset(meta, 0, sizeof(meta));
    meta->id     = present;
    meta->len    = (whNvmSize)sizeof(data);
    meta->access = WH_NVM_ACCESS_ANY;
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Nvm_AddObjectChecked(server->nvm, meta, sizeof(data), data));

    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK == wh_Nvm_DestroyObjectsChecked(server->nvm, 2, list));

    WH_TEST_ASSERT_RETURN(
        WH_ERROR_NOTFOUND ==
        wh_Nvm_GetMetadata(server->nvm, present, outMeta));

    return WH_ERROR_OK;
}

/* Destroying a list whose ids are all absent must not replicate the partition.
 * Reclaimable space is the observable proof, since a replication compacts it
 * away. */
static int _whTest_NvmPolicyDestroyAllAbsentNoChurn(whServerContext* server)
{
    whNvmMetadata meta[1];
    uint8_t       data[] = {0x5A, 0x6B, 0x7C, 0x8D};
    whNvmId       id     = 0x0320;
    whNvmId       absent[2];
    uint32_t      availSize;
    uint32_t      reclaimBefore;
    uint32_t      reclaimAfter;
    whNvmId       availObjs;
    whNvmId       reclaimObjsBefore;
    whNvmId       reclaimObjsAfter;

    absent[0] = 0x0321;
    absent[1] = 0x0322;

    /* Overwrite the object so the old copy becomes reclaimable */
    memset(meta, 0, sizeof(meta));
    meta->id     = id;
    meta->len    = (whNvmSize)sizeof(data);
    meta->access = WH_NVM_ACCESS_ANY;
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Nvm_AddObjectChecked(server->nvm, meta, sizeof(data), data));
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Nvm_AddObjectChecked(server->nvm, meta, sizeof(data), data));

    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Nvm_GetAvailable(server->nvm, &availSize, &availObjs,
                            &reclaimBefore, &reclaimObjsBefore));
    if (reclaimObjsBefore == 0) {
        /* Backend exposes no reclaimable space, so no-churn is not observable
         * here; pass without claiming it was verified. */
        (void)wh_Nvm_DestroyObjectsChecked(server->nvm, 1, &id);
        WH_TEST_PRINT("  no-churn NOT verified on this backend "
                      "(no reclaimable space to observe)\n");
        return WH_ERROR_OK;
    }

    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK == wh_Nvm_DestroyObjectsChecked(server->nvm, 2, absent));

    /* Untouched reclaimable space proves the backend was never called */
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Nvm_GetAvailable(server->nvm, &availSize, &availObjs, &reclaimAfter,
                            &reclaimObjsAfter));
    WH_TEST_ASSERT_RETURN(reclaimObjsAfter == reclaimObjsBefore);
    WH_TEST_ASSERT_RETURN(reclaimAfter == reclaimBefore);

    /* Zero-count compaction, by contrast, does reach the backend and clears
     * reclaimable space, pinning the guard that lets it through */
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK == wh_Nvm_DestroyObjectsChecked(server->nvm, 0, NULL));
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Nvm_GetAvailable(server->nvm, &availSize, &availObjs, &reclaimAfter,
                            &reclaimObjsAfter));
    WH_TEST_ASSERT_RETURN(reclaimObjsAfter == 0);

    /* Clean up the surviving object */
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK == wh_Nvm_DestroyObjectsChecked(server->nvm, 1, &id));

    return WH_ERROR_OK;
}

/* Erasing a key that is absent from both cache and NVM is a successful erase,
 * matching the non-checked wh_Server_KeystoreEraseKey. */
static int _whTest_NvmPolicyMissingKeyEraseSucceeds(whServerContext* server)
{
    whKeyId missingId;

    missingId = WH_MAKE_KEYID(WH_KEYTYPE_CRYPTO, WH_TEST_DEFAULT_CLIENT_ID,
                              0x32);

    WH_TEST_ASSERT_RETURN(WH_ERROR_OK ==
                          wh_Server_KeystoreEraseKeyChecked(server, missingId));
    WH_TEST_ASSERT_RETURN(WH_ERROR_OK ==
                          wh_Server_KeystoreEraseKey(server, missingId));

    return WH_ERROR_OK;
}

/* A revoked key that was never committed lives only in the cache, so the NVM
 * destroy step finds nothing. The erase must still report the cache eviction's
 * policy denial rather than the NVM layer's "nothing to destroy" success. */
static int _whTest_NvmPolicyRevokedCacheOnlyEraseDenied(whServerContext* server)
{
    whNvmMetadata meta[1];
    whNvmMetadata outMeta[1];
    uint8_t       keyData[WH_TEST_NVMPOL_KEYLEN];
    uint8_t       outKey[WH_TEST_NVMPOL_KEYLEN];
    uint32_t      outSz;
    whKeyId       revokeId;
    int           i;

    for (i = 0; i < (int)sizeof(keyData); i++) {
        keyData[i] = (uint8_t)(i + 1);
    }

    revokeId = WH_MAKE_KEYID(WH_KEYTYPE_CRYPTO, WH_TEST_DEFAULT_CLIENT_ID,
                             0x31);

    /* Cache the key without committing it, so it never reaches NVM */
    memset(meta, 0, sizeof(meta));
    meta->id     = revokeId;
    meta->len    = (whNvmSize)sizeof(keyData);
    meta->flags  = WH_NVM_FLAGS_USAGE_ANY;
    meta->access = WH_NVM_ACCESS_ANY;
    WH_TEST_ASSERT_RETURN(WH_ERROR_OK ==
                          wh_Server_KeystoreCacheKey(server, meta, keyData));

    /* Revoking marks the cached copy NONMODIFIABLE; with the key absent from
     * NVM there is nothing to commit. */
    WH_TEST_ASSERT_RETURN(WH_ERROR_OK ==
                          wh_Server_KeystoreRevokeKey(server, revokeId));

    /* The denial must survive, even though the NVM destroy would succeed */
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          wh_Server_KeystoreEraseKeyChecked(server, revokeId));

    /* Nothing was erased: the key is still readable */
    outSz = sizeof(outKey);
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Server_KeystoreReadKey(server, revokeId, outMeta, outKey, &outSz));
    WH_TEST_ASSERT_RETURN(outSz == (uint32_t)sizeof(keyData));

    /* Force-remove the revoked key (EraseKeyChecked could not) */
    (void)wh_Server_KeystoreEvictKey(server, revokeId);

    return WH_ERROR_OK;
}

/* Id 0 (WH_NVM_ID_INVALID) never names a stored object: every add entry
 * point rejects it, and a destroy batch naming it treats it as absent. */
static int _whTest_NvmPolicyInvalidId(whServerContext* server)
{
    whNvmMetadata meta[1];
    whNvmMetadata outMeta[1];
    uint8_t       data[]  = {0xA1, 0xB2, 0xC3, 0xD4};
    whNvmId       present = 0x0312;
    whNvmId       later   = 0x0313;
    whNvmId       list[2];

    memset(meta, 0, sizeof(meta));
    meta->id     = WH_NVM_ID_INVALID;
    meta->len    = (whNvmSize)sizeof(data);
    meta->access = WH_NVM_ACCESS_ANY;
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_BADARGS ==
        wh_Nvm_AddObject(server->nvm, meta, sizeof(data), data));
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_BADARGS ==
        wh_Nvm_AddObjectWithReclaim(server->nvm, meta, sizeof(data), data));
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_BADARGS ==
        wh_Nvm_AddObjectChecked(server->nvm, meta, sizeof(data), data));
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_NOTFOUND ==
        wh_Nvm_GetMetadata(server->nvm, WH_NVM_ID_INVALID, outMeta));

    meta->id = present;
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Nvm_AddObjectChecked(server->nvm, meta, sizeof(data), data));

    list[0] = present;
    list[1] = WH_NVM_ID_INVALID;
    WH_TEST_ASSERT_RETURN(WH_ERROR_OK ==
                          wh_Nvm_DestroyObjectsChecked(server->nvm, 2, list));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                          wh_Nvm_GetMetadata(server->nvm, present, outMeta));

    /* The store still takes and finds new objects */
    meta->id = later;
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Nvm_AddObjectChecked(server->nvm, meta, sizeof(data), data));
    WH_TEST_ASSERT_RETURN(WH_ERROR_OK ==
                          wh_Nvm_GetMetadata(server->nvm, later, outMeta));
    WH_TEST_ASSERT_RETURN(WH_ERROR_OK ==
                          wh_Nvm_DestroyObjectsChecked(server->nvm, 1, &later));

    return WH_ERROR_OK;
}

#if defined(WH_TEST_NVMPOL_EVICT_OPTION) || \
    defined(WH_TEST_NVMPOL_KEYGEN_CLEANUP)
/* Send a PK request with the given body, as the connected client would, and
 * return the server's result */
static int _whTest_NvmPolicySendPk(whServerContext* server, int dma,
                                   uint32_t algoType, uint32_t algoSubType,
                                   const void* body, uint16_t bodySz)
{
    /* uint64_t storage keeps the message structs aligned */
    static uint64_t req[(WOLFHSM_CFG_COMM_DATA_LEN + 7) / 8];
    static uint64_t res[(WOLFHSM_CFG_COMM_DATA_LEN + 7) / 8];
    uint16_t        resSz = 0;
    uint16_t        reqSz =
        (uint16_t)(sizeof(whMessageCrypto_GenericRequestHeader) + bodySz);
    whMessageCrypto_GenericRequestHeader* hdr =
        (whMessageCrypto_GenericRequestHeader*)req;

    memset(hdr, 0, sizeof(*hdr));
    hdr->algoType    = algoType;
    hdr->algoSubType = algoSubType;
    hdr->affinity    = WH_CRYPTO_AFFINITY_SW;
    memcpy(hdr + 1, body, bodySz);
#ifdef WOLFHSM_CFG_DMA
    if (dma != 0) {
        return wh_Server_HandleCryptoDmaRequest(server, WH_COMM_MAGIC_NATIVE,
                                                WC_ALGO_TYPE_PK, 0, reqSz, req,
                                                &resSz, res);
    }
#else
    (void)dma;
#endif /* WOLFHSM_CFG_DMA */
    return wh_Server_HandleCryptoRequest(server, WH_COMM_MAGIC_NATIVE,
                                         WC_ALGO_TYPE_PK, 0, reqSz, req, &resSz,
                                         res);
}
#endif /* WH_TEST_NVMPOL_EVICT_OPTION || WH_TEST_NVMPOL_KEYGEN_CLEANUP */

#ifdef WH_TEST_NVMPOL_EVICT_OPTION
/* Send a crypto request with its evict option set for reqKeyId. The request
 * itself fails, since the key is not a valid key for any of these requests. */
static void _whTest_NvmPolicySendEvictRequest(whServerContext* server,
                                              uint32_t         algoType,
                                              uint32_t         algoSubType,
                                              whKeyId          reqKeyId)
{
#ifndef NO_RSA
    if (algoType == WC_PK_TYPE_RSA_GET_SIZE) {
        whMessageCrypto_RsaGetSizeRequest req;

        memset(&req, 0, sizeof(req));
        req.options = WH_MESSAGE_CRYPTO_RSA_GET_SIZE_OPTIONS_EVICT;
        req.keyId   = reqKeyId;
        (void)_whTest_NvmPolicySendPk(server, 0, algoType, algoSubType, &req,
                                      (uint16_t)sizeof(req));
    }
#endif /* !NO_RSA */
#ifdef HAVE_ECC
    if (algoType == WC_PK_TYPE_EC_MAKE_PUB) {
        whMessageCrypto_EccMakePubRequest req;

        memset(&req, 0, sizeof(req));
        req.options = WH_MESSAGE_CRYPTO_ECCMAKEPUB_OPTIONS_EVICT;
        req.keyId   = reqKeyId;
        (void)_whTest_NvmPolicySendPk(server, 0, algoType, algoSubType, &req,
                                      (uint16_t)sizeof(req));
    }
#ifdef HAVE_ECC_CHECK_KEY
    if (algoType == WC_PK_TYPE_EC_CHECK_PUB_KEY) {
        whMessageCrypto_EccCheckRequest req;

        memset(&req, 0, sizeof(req));
        req.options = WH_MESSAGE_CRYPTO_ECCCHECK_OPTIONS_EVICT;
        req.keyId   = reqKeyId;
        (void)_whTest_NvmPolicySendPk(server, 0, algoType, algoSubType, &req,
                                      (uint16_t)sizeof(req));
    }
#endif /* HAVE_ECC_CHECK_KEY */
#endif /* HAVE_ECC */
#if defined(WH_TEST_NVMPOL_LMS_SIGN) || defined(WH_TEST_NVMPOL_XMSS_SIGN)
    if (algoType == WC_PK_TYPE_PQC_STATEFUL_SIG_SIGN) {
        /* The key has no USAGE_SIGN, so the server stops before any DMA */
        whMessageCrypto_PqcStatefulSigSignDmaRequest req;

        memset(&req, 0, sizeof(req));
        req.options = WH_MESSAGE_CRYPTO_STATEFUL_SIG_OPTIONS_EVICT;
        req.keyId   = reqKeyId;
        (void)_whTest_NvmPolicySendPk(server, 1, algoType, algoSubType, &req,
                                      (uint16_t)sizeof(req));
    }
#endif /* WH_TEST_NVMPOL_LMS_SIGN || WH_TEST_NVMPOL_XMSS_SIGN */
}

/* The evict option must leave a protected key cached, and still remove a key
 * with no protective flags (like the client's temporary keys). */
static int _whTest_NvmPolicyEvictOption(whServerContext* server,
                                        uint32_t algoType, uint32_t algoSubType)
{
    static const whNvmFlags protFlags[] = {WH_NVM_FLAGS_NONMODIFIABLE,
                                           WH_NVM_FLAGS_NONDESTROYABLE,
                                           WH_NVM_FLAGS_TRUSTED};
    const whKeyId           reqKeyId    = 0x33;
    whNvmMetadata           meta[1];
    whNvmMetadata           outMeta[1];
    uint8_t                 keyData[WH_TEST_NVMPOL_KEYLEN];
    uint8_t                 outKey[WH_TEST_NVMPOL_KEYLEN];
    uint32_t                outSz;
    size_t                  i;

    memset(keyData, 0x5A, sizeof(keyData));
    memset(meta, 0, sizeof(meta));
    meta->id =
        WH_MAKE_KEYID(WH_KEYTYPE_CRYPTO, WH_TEST_DEFAULT_CLIENT_ID, reqKeyId);
    meta->len    = (whNvmSize)sizeof(keyData);
    meta->access = WH_NVM_ACCESS_ANY;

    /* Keys stay uncommitted, since the policy lets a committed key go */
    for (i = 0; i < sizeof(protFlags) / sizeof(protFlags[0]); i++) {
        meta->flags = protFlags[i];
        WH_TEST_ASSERT_RETURN(
            WH_ERROR_OK == wh_Server_KeystoreCacheKey(server, meta, keyData));
        _whTest_NvmPolicySendEvictRequest(server, algoType, algoSubType,
                                          reqKeyId);

        outSz = sizeof(outKey);
        WH_TEST_ASSERT_RETURN(
            WH_ERROR_OK == wh_Server_KeystoreReadKey(server, meta->id, outMeta,
                                                     outKey, &outSz));
        (void)wh_Server_KeystoreEvictKey(server, meta->id);
    }

    meta->flags = WH_NVM_FLAGS_NONE;
    WH_TEST_ASSERT_RETURN(WH_ERROR_OK ==
                          wh_Server_KeystoreCacheKey(server, meta, keyData));
    _whTest_NvmPolicySendEvictRequest(server, algoType, algoSubType, reqKeyId);

    outSz = sizeof(outKey);
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_NOTFOUND ==
        wh_Server_KeystoreReadKey(server, meta->id, outMeta, outKey, &outSz));

    return WH_ERROR_OK;
}

/* A crypto request's evict option must obey the key flags */
static int _whTest_NvmPolicyCryptoEvictOption(whServerContext* server)
{
    uint8_t priorId = server->comm->client_id;
    int     ret     = WH_ERROR_OK;

    /* Requests name keys in the connected client's namespace */
    server->comm->client_id = WH_TEST_DEFAULT_CLIENT_ID;
#ifndef NO_RSA
    ret = _whTest_NvmPolicyEvictOption(server, WC_PK_TYPE_RSA_GET_SIZE,
                                       WH_MESSAGE_CRYPTO_ALGO_SUBTYPE_NONE);
#endif /* !NO_RSA */
#ifdef HAVE_ECC
    if (ret == WH_ERROR_OK) {
        ret = _whTest_NvmPolicyEvictOption(server, WC_PK_TYPE_EC_MAKE_PUB,
                                           WH_MESSAGE_CRYPTO_ALGO_SUBTYPE_NONE);
    }
#ifdef HAVE_ECC_CHECK_KEY
    if (ret == WH_ERROR_OK) {
        ret = _whTest_NvmPolicyEvictOption(server, WC_PK_TYPE_EC_CHECK_PUB_KEY,
                                           WH_MESSAGE_CRYPTO_ALGO_SUBTYPE_NONE);
    }
#endif /* HAVE_ECC_CHECK_KEY */
#endif /* HAVE_ECC */
    /* LMS and XMSS sign call the keystore evict directly, not through the
     * shared helper the other requests use */
#ifdef WH_TEST_NVMPOL_LMS_SIGN
    if (ret == WH_ERROR_OK) {
        ret = _whTest_NvmPolicyEvictOption(server,
                                           WC_PK_TYPE_PQC_STATEFUL_SIG_SIGN,
                                           WC_PQC_STATEFUL_SIG_TYPE_LMS);
    }
#endif /* WH_TEST_NVMPOL_LMS_SIGN */
#ifdef WH_TEST_NVMPOL_XMSS_SIGN
    if (ret == WH_ERROR_OK) {
        ret = _whTest_NvmPolicyEvictOption(server,
                                           WC_PK_TYPE_PQC_STATEFUL_SIG_SIGN,
                                           WC_PQC_STATEFUL_SIG_TYPE_XMSS);
    }
#endif /* WH_TEST_NVMPOL_XMSS_SIGN */
    server->comm->client_id = priorId;

    return ret;
}
#endif /* WH_TEST_NVMPOL_EVICT_OPTION */

#ifdef WH_TEST_NVMPOL_KEYGEN_CLEANUP
/* Make a protected key with a public key buffer too small for the public key.
 * The keygen fails after caching the new key, and must remove it even though
 * the key's flags forbid evicting it. */
static int _whTest_NvmPolicyKeygenCleanup(whServerContext* server,
                                          uint32_t         algoType,
                                          uint32_t         algoSubType)
{
    const whKeyId  reqKeyId = 0x34;
    const uint32_t protFlags =
        WH_NVM_FLAGS_NONMODIFIABLE | WH_NVM_FLAGS_NONDESTROYABLE;
    /* Must be real memory: with NULL the keygen succeeds without writing */
    uint8_t       pubBuf[8];
    whNvmMetadata meta[1];
    whNvmMetadata outMeta[1];
    uint8_t       keyData[WH_TEST_NVMPOL_KEYLEN];
    uint8_t       outKey[WH_TEST_NVMPOL_KEYLEN];
    uint32_t      outSz;
    int           rc = WH_ERROR_OK;

    /* An unprotected key holds the id first. The keygen replaces it, so if
     * neither key is left, the new key was made and then removed. */
    memset(keyData, 0x5A, sizeof(keyData));
    memset(meta, 0, sizeof(meta));
    meta->id =
        WH_MAKE_KEYID(WH_KEYTYPE_CRYPTO, WH_TEST_DEFAULT_CLIENT_ID, reqKeyId);
    meta->len    = (whNvmSize)sizeof(keyData);
    meta->access = WH_NVM_ACCESS_ANY;
    WH_TEST_ASSERT_RETURN(WH_ERROR_OK ==
                          wh_Server_KeystoreCacheKey(server, meta, keyData));

#ifdef WH_TEST_NVMPOL_MLDSA_KEYGEN
    if ((algoType == WC_PK_TYPE_PQC_SIG_KEYGEN) &&
        (algoSubType == WC_PQC_SIG_TYPE_MLDSA)) {
        whMessageCrypto_MlDsaKeyGenDmaRequest req;

        memset(&req, 0, sizeof(req));
        req.key.addr = (uint64_t)(uintptr_t)pubBuf;
        req.key.sz   = sizeof(pubBuf);
        req.level    = WC_ML_DSA_44;
        req.flags    = protFlags;
        req.keyId    = reqKeyId;
        rc = _whTest_NvmPolicySendPk(server, 1, algoType, algoSubType, &req,
                                     (uint16_t)sizeof(req));
    }
#endif /* WH_TEST_NVMPOL_MLDSA_KEYGEN */
#ifdef WH_TEST_NVMPOL_SLHDSA_KEYGEN
    if ((algoType == WC_PK_TYPE_PQC_SIG_KEYGEN) &&
        (algoSubType == WC_PQC_SIG_TYPE_SLHDSA)) {
        whMessageCrypto_SlhDsaKeyGenDmaRequest req;

        memset(&req, 0, sizeof(req));
        req.key.addr = (uint64_t)(uintptr_t)pubBuf;
        req.key.sz   = sizeof(pubBuf);
        req.param    = SLHDSA_SHAKE128S;
        req.flags    = protFlags;
        req.keyId    = reqKeyId;
        rc = _whTest_NvmPolicySendPk(server, 1, algoType, algoSubType, &req,
                                     (uint16_t)sizeof(req));
    }
#endif /* WH_TEST_NVMPOL_SLHDSA_KEYGEN */
#ifdef WH_TEST_NVMPOL_MLKEM_KEYGEN
    if (algoType == WC_PK_TYPE_PQC_KEM_KEYGEN) {
        whMessageCrypto_MlKemKeyGenDmaRequest req;

        memset(&req, 0, sizeof(req));
        req.key.addr = (uint64_t)(uintptr_t)pubBuf;
        req.key.sz   = sizeof(pubBuf);
        req.level    = WC_ML_KEM_512;
        req.flags    = protFlags;
        req.keyId    = reqKeyId;
        rc = _whTest_NvmPolicySendPk(server, 1, algoType, algoSubType, &req,
                                     (uint16_t)sizeof(req));
    }
#endif /* WH_TEST_NVMPOL_MLKEM_KEYGEN */
    WH_TEST_ASSERT_RETURN(rc != WH_ERROR_OK);

    outSz = sizeof(outKey);
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_NOTFOUND ==
        wh_Server_KeystoreReadKey(server, meta->id, outMeta, outKey, &outSz));

    return WH_ERROR_OK;
}

/* A failed DMA keygen must remove the key it made, whatever the key's flags */
static int _whTest_NvmPolicyCryptoKeygenCleanup(whServerContext* server)
{
    uint8_t priorId = server->comm->client_id;
    int     ret     = WH_ERROR_OK;

    /* Requests name keys in the connected client's namespace */
    server->comm->client_id = WH_TEST_DEFAULT_CLIENT_ID;
#ifdef WH_TEST_NVMPOL_MLDSA_KEYGEN
    ret = _whTest_NvmPolicyKeygenCleanup(server, WC_PK_TYPE_PQC_SIG_KEYGEN,
                                         WC_PQC_SIG_TYPE_MLDSA);
#endif /* WH_TEST_NVMPOL_MLDSA_KEYGEN */
#ifdef WH_TEST_NVMPOL_SLHDSA_KEYGEN
    if (ret == WH_ERROR_OK) {
        ret = _whTest_NvmPolicyKeygenCleanup(server, WC_PK_TYPE_PQC_SIG_KEYGEN,
                                             WC_PQC_SIG_TYPE_SLHDSA);
    }
#endif /* WH_TEST_NVMPOL_SLHDSA_KEYGEN */
#ifdef WH_TEST_NVMPOL_MLKEM_KEYGEN
    if (ret == WH_ERROR_OK) {
        ret = _whTest_NvmPolicyKeygenCleanup(server, WC_PK_TYPE_PQC_KEM_KEYGEN,
                                             WC_PQC_KEM_TYPE_KYBER);
    }
#endif /* WH_TEST_NVMPOL_MLKEM_KEYGEN */
    server->comm->client_id = priorId;

    return ret;
}
#endif /* WH_TEST_NVMPOL_KEYGEN_CLEANUP */

int whTest_NvmPolicyChecked(whServerContext* ctx)
{
    if (ctx == NULL) {
        return WH_ERROR_BADARGS;
    }

    WH_TEST_RETURN_ON_FAIL(_whTest_NvmPolicyDestroyBatchMissingId(ctx));
    WH_TEST_RETURN_ON_FAIL(_whTest_NvmPolicyDestroyAllAbsentNoChurn(ctx));
    WH_TEST_RETURN_ON_FAIL(_whTest_NvmPolicyInvalidId(ctx));
    WH_TEST_RETURN_ON_FAIL(_whTest_NvmPolicyMissingKeyEraseSucceeds(ctx));
    WH_TEST_RETURN_ON_FAIL(_whTest_NvmPolicyRevokedCacheOnlyEraseDenied(ctx));
#ifdef WH_TEST_NVMPOL_EVICT_OPTION
    WH_TEST_RETURN_ON_FAIL(_whTest_NvmPolicyCryptoEvictOption(ctx));
#endif /* WH_TEST_NVMPOL_EVICT_OPTION */
#ifdef WH_TEST_NVMPOL_KEYGEN_CLEANUP
    WH_TEST_RETURN_ON_FAIL(_whTest_NvmPolicyCryptoKeygenCleanup(ctx));
#endif /* WH_TEST_NVMPOL_KEYGEN_CLEANUP */

    return WH_ERROR_OK;
}

#endif /* WOLFHSM_CFG_ENABLE_SERVER && !WOLFHSM_CFG_NO_CRYPTO */
