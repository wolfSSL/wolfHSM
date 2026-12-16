/*
 * Copyright (C) 2024 wolfSSL Inc.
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
 * wolfhsm/wh_message_keystore.h
 *
 * Message structures and translation functions for keystore operations.
 */

#ifndef WOLFHSM_WH_MESSAGE_KEYSTORE_H_
#define WOLFHSM_WH_MESSAGE_KEYSTORE_H_

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#include <stdint.h>

#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_utils.h"

/* Key Cache Request */
typedef struct {
    uint32_t flags;
    uint32_t sz;
    uint32_t labelSz;
    uint16_t id;
    uint8_t  WH_PAD[2];
    uint8_t  label[WH_NVM_LABEL_LEN];
    /* Data follows:
     * uint8_t in[sz]
     */
} whMessageKeystore_CacheRequest;

/* Key Cache Response */
typedef struct {
    uint32_t rc;
    uint16_t id;
    uint8_t  WH_PAD[6];
} whMessageKeystore_CacheResponse;

/* Key Cache translation functions */
int wh_MessageKeystore_TranslateCacheRequest(
    uint16_t magic, const whMessageKeystore_CacheRequest* src,
    whMessageKeystore_CacheRequest* dest);

int wh_MessageKeystore_TranslateCacheResponse(
    uint16_t magic, const whMessageKeystore_CacheResponse* src,
    whMessageKeystore_CacheResponse* dest);

/* Key Cache Random Request
 * Requests the server to generate a key from its RNG and cache it. No key
 * material is sent by the client. */
typedef struct {
    uint32_t flags;
    uint32_t labelSz;
    uint16_t sz;      /* number of random key bytes to generate */
    uint16_t id;      /* requested keyId, or WH_KEYID_ERASED to auto-assign */
    uint8_t  WH_PAD[4];
    uint8_t  label[WH_NVM_LABEL_LEN];
} whMessageKeystore_CacheRandomRequest;

/* Key Cache Random Response */
typedef struct {
    uint32_t rc;
    uint16_t id;
    uint8_t  WH_PAD[6];
} whMessageKeystore_CacheRandomResponse;

/* Key Cache Random translation functions */
int wh_MessageKeystore_TranslateCacheRandomRequest(
    uint16_t magic, const whMessageKeystore_CacheRandomRequest* src,
    whMessageKeystore_CacheRandomRequest* dest);

int wh_MessageKeystore_TranslateCacheRandomResponse(
    uint16_t magic, const whMessageKeystore_CacheRandomResponse* src,
    whMessageKeystore_CacheRandomResponse* dest);

/* Key Evict Request */
typedef struct {
    uint16_t id;
    uint8_t  WH_PAD[6];
} whMessageKeystore_EvictRequest;

/* Key Evict Response */
typedef struct {
    uint32_t rc;
    uint32_t ok;
    uint8_t  WH_PAD[4];
} whMessageKeystore_EvictResponse;

/* Key Evict translation functions */
int wh_MessageKeystore_TranslateEvictRequest(
    uint16_t magic, const whMessageKeystore_EvictRequest* src,
    whMessageKeystore_EvictRequest* dest);

int wh_MessageKeystore_TranslateEvictResponse(
    uint16_t magic, const whMessageKeystore_EvictResponse* src,
    whMessageKeystore_EvictResponse* dest);

/* Key Commit Request */
typedef struct {
    uint16_t id;
    uint8_t  WH_PAD[6];
} whMessageKeystore_CommitRequest;

/* Key Commit Response */
typedef struct {
    uint32_t rc;
    uint32_t ok;
    uint8_t  WH_PAD[4];
} whMessageKeystore_CommitResponse;

/* Key Commit translation functions */
int wh_MessageKeystore_TranslateCommitRequest(
    uint16_t magic, const whMessageKeystore_CommitRequest* src,
    whMessageKeystore_CommitRequest* dest);

int wh_MessageKeystore_TranslateCommitResponse(
    uint16_t magic, const whMessageKeystore_CommitResponse* src,
    whMessageKeystore_CommitResponse* dest);

/* Key Export Request */
typedef struct {
    uint16_t id;
    uint8_t  WH_PAD[6];
} whMessageKeystore_ExportRequest;

/* Key Export Response */
typedef struct {
    uint32_t rc;
    uint32_t len;
    uint8_t  label[WH_NVM_LABEL_LEN];
    uint8_t  WH_PAD[4];
    /* Data follows:
     * uint8_t out[len]
     */
} whMessageKeystore_ExportResponse;

/* Key Export translation functions */
int wh_MessageKeystore_TranslateExportRequest(
    uint16_t magic, const whMessageKeystore_ExportRequest* src,
    whMessageKeystore_ExportRequest* dest);

int wh_MessageKeystore_TranslateExportResponse(
    uint16_t magic, const whMessageKeystore_ExportResponse* src,
    whMessageKeystore_ExportResponse* dest);

/* Key Export Public Request
 *
 * Requests the server to re-emit only the public portion of a cached
 * public-key object as DER. The algo field selects how to interpret the
 * cached bytes (see WH_KEY_ALGO_ENUM in wh_common.h) since NVM metadata
 * does not record an algorithm type. */
typedef struct {
    uint16_t id;
    uint16_t algo;
    uint8_t  WH_PAD[4];
} whMessageKeystore_ExportPublicRequest;

/* Key Export Public Response */
typedef struct {
    uint32_t rc;
    uint32_t len;
    uint8_t  label[WH_NVM_LABEL_LEN];
    uint8_t  WH_PAD[4];
    /* Data follows:
     * uint8_t out[len]  (public-only DER)
     */
} whMessageKeystore_ExportPublicResponse;

/* Key Export Public translation functions */
int wh_MessageKeystore_TranslateExportPublicRequest(
    uint16_t magic, const whMessageKeystore_ExportPublicRequest* src,
    whMessageKeystore_ExportPublicRequest* dest);

int wh_MessageKeystore_TranslateExportPublicResponse(
    uint16_t magic, const whMessageKeystore_ExportPublicResponse* src,
    whMessageKeystore_ExportPublicResponse* dest);

/* Key Erase Request */
typedef struct {
    uint16_t id;
    uint8_t  WH_PAD[6];
} whMessageKeystore_EraseRequest;

/* Key Erase Response */
typedef struct {
    uint32_t rc;
    uint32_t ok;
    uint8_t  WH_PAD[4];
} whMessageKeystore_EraseResponse;

/* Key Erase translation functions */
int wh_MessageKeystore_TranslateEraseRequest(
    uint16_t magic, const whMessageKeystore_EraseRequest* src,
    whMessageKeystore_EraseRequest* dest);

int wh_MessageKeystore_TranslateEraseResponse(
    uint16_t magic, const whMessageKeystore_EraseResponse* src,
    whMessageKeystore_EraseResponse* dest);

/* Key Revoke Request */
typedef struct {
    uint16_t id;
    uint8_t  WH_PAD[6];
} whMessageKeystore_RevokeRequest;

/* Key Revoke Response */
typedef struct {
    uint32_t rc;
    uint8_t  WH_PAD[4];
} whMessageKeystore_RevokeResponse;

/* Key Revoke translation functions */
int wh_MessageKeystore_TranslateRevokeRequest(
    uint16_t magic, const whMessageKeystore_RevokeRequest* src,
    whMessageKeystore_RevokeRequest* dest);

int wh_MessageKeystore_TranslateRevokeResponse(
    uint16_t magic, const whMessageKeystore_RevokeResponse* src,
    whMessageKeystore_RevokeResponse* dest);

/* Port key load request: copy a keystore key into a port key */
typedef struct {
    uint16_t portKeyId; /* Client port keyId */
    uint16_t srcId;     /* Client keyId of the keystore key */
    uint8_t  WH_PAD[4];
} whMessageKeystore_PortLoadRequest;

/* Port key load response */
typedef struct {
    uint32_t rc;
    uint8_t  WH_PAD[4];
} whMessageKeystore_PortLoadResponse;

int wh_MessageKeystore_TranslatePortLoadRequest(
    uint16_t magic, const whMessageKeystore_PortLoadRequest* src,
    whMessageKeystore_PortLoadRequest* dest);

int wh_MessageKeystore_TranslatePortLoadResponse(
    uint16_t magic, const whMessageKeystore_PortLoadResponse* src,
    whMessageKeystore_PortLoadResponse* dest);

/* Port key clear request */
typedef struct {
    uint16_t portKeyId; /* Client port keyId. ID 0 clears the client's keys */
    uint8_t  WH_PAD[6];
} whMessageKeystore_PortClearRequest;

/* Port key clear response */
typedef struct {
    uint32_t rc;
    uint8_t  WH_PAD[4];
} whMessageKeystore_PortClearResponse;

int wh_MessageKeystore_TranslatePortClearRequest(
    uint16_t magic, const whMessageKeystore_PortClearRequest* src,
    whMessageKeystore_PortClearRequest* dest);

int wh_MessageKeystore_TranslatePortClearResponse(
    uint16_t magic, const whMessageKeystore_PortClearResponse* src,
    whMessageKeystore_PortClearResponse* dest);

/* Port key info request */
typedef struct {
    uint16_t portKeyId; /* Client port keyId */
    uint8_t  WH_PAD[6];
} whMessageKeystore_PortInfoRequest;

/* Port key info response */
typedef struct {
    uint32_t rc;
    uint32_t keyBits; /* Key size in bits, 0 if empty */
    uint16_t flags;   /* WH_NVM_FLAGS_USAGE_* the server allows */
    uint16_t owner;   /* Client that loaded it, 0 if shared */
} whMessageKeystore_PortInfoResponse;

int wh_MessageKeystore_TranslatePortInfoRequest(
    uint16_t magic, const whMessageKeystore_PortInfoRequest* src,
    whMessageKeystore_PortInfoRequest* dest);

int wh_MessageKeystore_TranslatePortInfoResponse(
    uint16_t magic, const whMessageKeystore_PortInfoResponse* src,
    whMessageKeystore_PortInfoResponse* dest);

/*
 * DMA-based keystore operations
 */

/* DMA buffer structure */
typedef struct {
    uint64_t addr;
    uint64_t sz;
} whMessageKeystore_DmaBuffer;

/* DMA address status structure */
typedef struct {
    /* When packet->rc is WH_ERROR_ACCESS, contains the offending address and
     * size pair. If the request failed before DMA access, this field is zero.
     * Invalid for other return codes. */
    whMessageKeystore_DmaBuffer badAddr;
} whMessageKeystore_DmaAddrStatus;

/* Key Cache DMA Request */
typedef struct {
    whMessageKeystore_DmaBuffer
             key; /* Client memory buffer containing key data */
    uint32_t flags;
    uint32_t labelSz;
    uint16_t id;
    uint8_t  label[WH_NVM_LABEL_LEN];
    uint8_t  WH_PAD[6]; /* Pad to 8-byte alignment */
} whMessageKeystore_CacheDmaRequest;

/* Key Cache DMA Response */
typedef struct {
    whMessageKeystore_DmaAddrStatus dmaAddrStatus;
    uint32_t                        rc;
    uint16_t                        id;
    uint8_t                         WH_PAD[2]; /* Pad to 8-byte alignment */
} whMessageKeystore_CacheDmaResponse;

/* Key Cache DMA translation functions */
int wh_MessageKeystore_TranslateCacheDmaRequest(
    uint16_t magic, const whMessageKeystore_CacheDmaRequest* src,
    whMessageKeystore_CacheDmaRequest* dest);

int wh_MessageKeystore_TranslateCacheDmaResponse(
    uint16_t magic, const whMessageKeystore_CacheDmaResponse* src,
    whMessageKeystore_CacheDmaResponse* dest);

/* Key Export DMA Request */
typedef struct {
    whMessageKeystore_DmaBuffer
             key; /* Client memory buffer to receive key data */
    uint16_t id;
    uint8_t  WH_PAD[6]; /* Pad to 8-byte alignment */
} whMessageKeystore_ExportDmaRequest;

/* Key Export DMA Response */
typedef struct {
    whMessageKeystore_DmaAddrStatus dmaAddrStatus;
    uint32_t                        rc;
    uint32_t                        len;
    uint8_t                         label[WH_NVM_LABEL_LEN];
} whMessageKeystore_ExportDmaResponse;

/* Key Export DMA translation functions */
int wh_MessageKeystore_TranslateExportDmaRequest(
    uint16_t magic, const whMessageKeystore_ExportDmaRequest* src,
    whMessageKeystore_ExportDmaRequest* dest);

int wh_MessageKeystore_TranslateExportDmaResponse(
    uint16_t magic, const whMessageKeystore_ExportDmaResponse* src,
    whMessageKeystore_ExportDmaResponse* dest);

/* Key Export Public DMA Request
 *
 * DMA counterpart to whMessageKeystore_ExportPublicRequest: re-emits only
 * the public portion of a cached public-key object and DMAs it into the
 * client-provided buffer. The algo selector identifies how to decode the
 * cached bytes (see WH_KEY_ALGO_ENUM in wh_common.h). */
typedef struct {
    whMessageKeystore_DmaBuffer key; /* Client DER output buffer */
    uint16_t id;
    uint16_t algo;
    uint8_t  WH_PAD[4]; /* Pad to 8-byte alignment */
} whMessageKeystore_ExportPublicDmaRequest;

/* Key Export Public DMA Response */
typedef struct {
    whMessageKeystore_DmaAddrStatus dmaAddrStatus;
    uint32_t                        rc;
    uint32_t                        len;
    uint8_t                         label[WH_NVM_LABEL_LEN];
} whMessageKeystore_ExportPublicDmaResponse;

/* Key Export Public DMA translation functions */
int wh_MessageKeystore_TranslateExportPublicDmaRequest(
    uint16_t magic, const whMessageKeystore_ExportPublicDmaRequest* src,
    whMessageKeystore_ExportPublicDmaRequest* dest);

int wh_MessageKeystore_TranslateExportPublicDmaResponse(
    uint16_t magic, const whMessageKeystore_ExportPublicDmaResponse* src,
    whMessageKeystore_ExportPublicDmaResponse* dest);

/* Wrap Key Request */
typedef struct {
    uint16_t keySz;
    uint16_t serverKeyId;
    uint16_t cipherType;
    /* Data follows:
     * whNvmMetadata metadata
     * uint8_t key[keySz]
     */
} whMessageKeystore_KeyWrapRequest;

/* Wrap Key Response */
typedef struct {
    uint32_t rc;
    uint16_t wrappedKeySz;
    uint16_t cipherType;
    /* Data follows:
     * uint8_t wrappedKey[wrappedKeySz]
     */
} whMessageKeystore_KeyWrapResponse;

/* Wrap key translation functions */
int wh_MessageKeystore_TranslateKeyWrapRequest(
    uint16_t magic, const whMessageKeystore_KeyWrapRequest* src,
    whMessageKeystore_KeyWrapRequest* dest);

int wh_MessageKeystore_TranslateKeyWrapResponse(
    uint16_t magic, const whMessageKeystore_KeyWrapResponse* src,
    whMessageKeystore_KeyWrapResponse* dest);

/* Wrap-and-export (by id) Request: wrap a key the server already holds,
 * identified by keyId, and return the wrapped blob. No data follows. */
typedef struct {
    uint16_t keyId;       /* client-facing id (+GLOBAL/WRAPPED flags) to wrap */
    uint16_t keyType;     /* WH_KEYTYPE_* of the target key (CRYPTO or SHE) */
    uint16_t serverKeyId; /* KEK (client-facing id) */
    uint16_t cipherType;  /* enum wc_CipherType */
} whMessageKeystore_KeyWrapExportRequest;

/* Wrap-and-export (by id) Response */
typedef struct {
    uint32_t rc;
    uint16_t wrappedKeySz;
    uint16_t cipherType;
    /* Data follows:
     * uint8_t wrappedKey[wrappedKeySz]
     */
} whMessageKeystore_KeyWrapExportResponse;

/* Wrap-and-export translation functions */
int wh_MessageKeystore_TranslateKeyWrapExportRequest(
    uint16_t magic, const whMessageKeystore_KeyWrapExportRequest* src,
    whMessageKeystore_KeyWrapExportRequest* dest);

int wh_MessageKeystore_TranslateKeyWrapExportResponse(
    uint16_t magic, const whMessageKeystore_KeyWrapExportResponse* src,
    whMessageKeystore_KeyWrapExportResponse* dest);

/* Unwrap Key export Request */
typedef struct {
    uint16_t wrappedKeySz;
    uint16_t serverKeyId;
    uint16_t cipherType;
    uint8_t  WH_PAD[2];
    /* Data follows:
     * uint8_t wrappedKey[wrappedKeySz]
     */
} whMessageKeystore_KeyUnwrapAndExportRequest;

/* Unwrap Key export Response*/
typedef struct {
    uint32_t rc;
    uint16_t keySz;
    uint16_t cipherType;
    /* Data follows:
     * whNvmMetadata metadata
     * uint8_t key[keySz]
     */
} whMessageKeystore_KeyUnwrapAndExportResponse;


/* Unwrap Key export translation functions */
int wh_MessageKeystore_TranslateKeyUnwrapAndExportRequest(
    uint16_t magic, const whMessageKeystore_KeyUnwrapAndExportRequest* src,
    whMessageKeystore_KeyUnwrapAndExportRequest* dest);

int wh_MessageKeystore_TranslateKeyUnwrapAndExportResponse(
    uint16_t magic, const whMessageKeystore_KeyUnwrapAndExportResponse* src,
    whMessageKeystore_KeyUnwrapAndExportResponse* dest);

/* Unwrap Key Cache Request */
typedef struct {
    uint16_t wrappedKeySz;
    uint16_t serverKeyId;
    uint16_t cipherType;
    uint8_t  WH_PAD[2];
    /* Data follows:
     * uint8_t wrappedKey[wrappedKeySz]
     */
} whMessageKeystore_KeyUnwrapAndCacheRequest;

/* Unwrap Key Cache Response*/
typedef struct {
    uint32_t rc;
    uint16_t keyId;
    uint16_t cipherType;
} whMessageKeystore_KeyUnwrapAndCacheResponse;

/* Unwrap Key Cache translation functions */
int wh_MessageKeystore_TranslateKeyUnwrapAndCacheRequest(
    uint16_t magic, const whMessageKeystore_KeyUnwrapAndCacheRequest* src,
    whMessageKeystore_KeyUnwrapAndCacheRequest* dest);

int wh_MessageKeystore_TranslateKeyUnwrapAndCacheResponse(
    uint16_t magic, const whMessageKeystore_KeyUnwrapAndCacheResponse* src,
    whMessageKeystore_KeyUnwrapAndCacheResponse* dest);

/* Wrap Data Request */
typedef struct {
    uint32_t dataSz;
    uint16_t serverKeyId;
    uint16_t cipherType;
    /* Data follows:
     * uint8_t data[dataSz]
     */
} whMessageKeystore_DataWrapRequest;

/* Wrap Data Response */
typedef struct {
    uint32_t rc;
    uint32_t wrappedDataSz;
    uint16_t cipherType;
    uint8_t  WH_PAD[2];
    /* Data follows:
     * uint8_t wrappedData[wrappedDataSz]
     */
} whMessageKeystore_DataWrapResponse;

/* Wrap key translation functions */
int wh_MessageKeystore_TranslateDataWrapRequest(
    uint16_t magic, const whMessageKeystore_DataWrapRequest* src,
    whMessageKeystore_DataWrapRequest* dest);

int wh_MessageKeystore_TranslateDataWrapResponse(
    uint16_t magic, const whMessageKeystore_DataWrapResponse* src,
    whMessageKeystore_DataWrapResponse* dest);

/* Unwrap Data export Request */
typedef struct {
    uint32_t wrappedDataSz;
    uint16_t serverKeyId;
    uint16_t cipherType;
    /* Data follows:
     * uint8_t wrappedData[wrappedDataSz]
     */
} whMessageKeystore_DataUnwrapRequest;

/* Unwrap Data Response*/
typedef struct {
    uint32_t rc;
    uint32_t dataSz;
    uint16_t cipherType;
    uint8_t  WH_PAD[2];
    /* Data follows:
     * uint8_t data[dataSz]
     */
} whMessageKeystore_DataUnwrapResponse;


/* Unwrap Data export translation functions */
int wh_MessageKeystore_TranslateDataUnwrapRequest(
    uint16_t magic, const whMessageKeystore_DataUnwrapRequest* src,
    whMessageKeystore_DataUnwrapRequest* dest);

int wh_MessageKeystore_TranslateDataUnwrapResponse(
    uint16_t magic, const whMessageKeystore_DataUnwrapResponse* src,
    whMessageKeystore_DataUnwrapResponse* dest);

#if defined(WOLFHSM_CFG_KEYWRAP)
/* A maximum-sized keywrap payload plus its header must fit the comm data
 * buffer. On failure, raise COMM_DATA_LEN or lower the keywrap maximum */
WH_UTILS_STATIC_ASSERT(
    (uint32_t)sizeof(whMessageKeystore_KeyWrapRequest) +
            (uint32_t)sizeof(whNvmMetadata) +
            (uint32_t)WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE <=
        (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
    "WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE too large for WOLFHSM_CFG_COMM_DATA_LEN");

WH_UTILS_STATIC_ASSERT(
    (uint32_t)sizeof(whMessageKeystore_KeyWrapResponse) +
            (uint32_t)WH_KEYWRAP_AES_GCM_MAX_WRAPPED_KEY_SIZE <=
        (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
    "WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE too large for WOLFHSM_CFG_COMM_DATA_LEN");

WH_UTILS_STATIC_ASSERT(
    (uint32_t)sizeof(whMessageKeystore_KeyWrapExportResponse) +
            (uint32_t)WH_KEYWRAP_AES_GCM_MAX_WRAPPED_KEY_SIZE <=
        (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
    "WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE too large for WOLFHSM_CFG_COMM_DATA_LEN");

WH_UTILS_STATIC_ASSERT(
    (uint32_t)sizeof(whMessageKeystore_KeyUnwrapAndExportRequest) +
            (uint32_t)WH_KEYWRAP_AES_GCM_MAX_WRAPPED_KEY_SIZE <=
        (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
    "WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE too large for WOLFHSM_CFG_COMM_DATA_LEN");

WH_UTILS_STATIC_ASSERT(
    (uint32_t)sizeof(whMessageKeystore_KeyUnwrapAndCacheRequest) +
            (uint32_t)WH_KEYWRAP_AES_GCM_MAX_WRAPPED_KEY_SIZE <=
        (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
    "WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE too large for WOLFHSM_CFG_COMM_DATA_LEN");

WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageKeystore_DataWrapRequest) +
                               (uint32_t)WOLFHSM_CFG_KEYWRAP_MAX_DATA_SIZE <=
                           (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
                       "WOLFHSM_CFG_KEYWRAP_MAX_DATA_SIZE too large for "
                       "WOLFHSM_CFG_COMM_DATA_LEN");

WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageKeystore_DataWrapResponse) +
                               (uint32_t)WOLFHSM_CFG_KEYWRAP_MAX_DATA_SIZE +
                               (uint32_t)WH_KEYWRAP_AES_GCM_HEADER_SIZE <=
                           (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
                       "WOLFHSM_CFG_KEYWRAP_MAX_DATA_SIZE too large for "
                       "WOLFHSM_CFG_COMM_DATA_LEN");

/* The unwrap request carries the wrap header on top of the maximum plaintext */
WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageKeystore_DataUnwrapRequest) +
                               (uint32_t)WOLFHSM_CFG_KEYWRAP_MAX_DATA_SIZE +
                               (uint32_t)WH_KEYWRAP_AES_GCM_HEADER_SIZE <=
                           (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
                       "WOLFHSM_CFG_KEYWRAP_MAX_DATA_SIZE too large for "
                       "WOLFHSM_CFG_COMM_DATA_LEN");

/* The defaults derive from these overheads, so they must cover the headers */
WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageKeystore_KeyWrapRequest) +
                               (uint32_t)sizeof(whNvmMetadata) <=
                           (uint32_t)WH_KEYWRAP_MAX_REQ_OVERHEAD,
                       "WH_KEYWRAP_MAX_REQ_OVERHEAD is too small");

WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageKeystore_DataWrapResponse) +
                               (uint32_t)WH_KEYWRAP_AES_GCM_HEADER_SIZE <=
                           (uint32_t)WH_KEYWRAP_MAX_REQ_OVERHEAD,
                       "WH_KEYWRAP_MAX_REQ_OVERHEAD is too small");

WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageKeystore_KeyWrapResponse) +
                               (uint32_t)WH_KEYWRAP_AES_GCM_HEADER_SIZE +
                               (uint32_t)sizeof(whNvmMetadata) <=
                           (uint32_t)WH_KEYWRAP_MAX_KEY_OVERHEAD,
                       "WH_KEYWRAP_MAX_KEY_OVERHEAD is too small");
#endif /* WOLFHSM_CFG_KEYWRAP */

#endif /* !WOLFHSM_WH_MESSAGE_KEYSTORE_H_ */
