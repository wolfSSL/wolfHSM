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
 * wolfhsm/wh_message_crypto.h
 *
 * Message structures and translation functions for crypto operations.
 */

#ifndef WOLFHSM_WH_MESSAGE_CRYPTO_H_
#define WOLFHSM_WH_MESSAGE_CRYPTO_H_

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#include <stdint.h>

#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_message.h"
#include "wolfhsm/wh_utils.h"

/*
 * Crypto Message Protocol Packet Structure
 *
 * +---------------------------+
 * |                           |
 * |      Comm Buffer Data     |
 * |                           |
 * | +-------------------------+
 * | |                         |
 * | | Generic Crypto Header   | <- Size of whMessageCrypto_GenericHeader
 * | | (Request or Response)   |    Could be either:
 * | |                         |    - whMessageCrypto_GenericRequestHeader
 * | |                         |       (client -> server)
 * | |                         |    - whMessageCrypto_GenericResponseHeader
 * | |                         |       (server -> client)
 * | +-------------------------+
 * | |                         |
 * | | Crypto-Specific Header  | <- Algorithm-specific request/response
 * | |                         |    (e.g., AesGcm, Rsa, Ecc, etc.)
 * | +-------------------------+
 * | |                         |
 * | |                         |
 * | |     Arbitrary Data      | <- Input/output data, keys, IVs, etc.
 * | |                         |    (layout defined by specific algorithm)
 * | |                         |
 * | +-------------------------+
 * |                           |
 * +---------------------------+
 */


/* Indicates the algorithm type for the requested crypto operation. Corresponds
 * to the wolfCrypt crypto callback subtype (e.g. cypher type, pk type, etc.) */
typedef uint32_t whMessageCrypto_AlgoType;

/* Generic crypto header message. This will always be the first element in any
 * crypto message and indicates how to interpret the rest of the message. */
typedef struct {
    whMessageCrypto_AlgoType algoType;    /* Type of crypto operation */
    whMessageCrypto_AlgoType algoSubType; /* Subtype, specific to algoType.
                                             Right now only used for PQ algos */
#define WH_MESSAGE_CRYPTO_ALGO_SUBTYPE_NONE 0
    uint32_t affinity; /* Crypto affinity for this request */
} whMessageCrypto_GenericRequestHeader;

/* Generic crypto response header message. This must always be the first element
 * in the response message. */
typedef struct {
    whMessageCrypto_AlgoType algoType; /* Type of crypto operation */
    int32_t                  rc;       /* Return code */
    uint32_t                 reserved; /* Reserved for future use */
} whMessageCrypto_GenericResponseHeader;

WH_UTILS_STATIC_ASSERT(
    sizeof(whMessageCrypto_GenericRequestHeader) ==
        sizeof(whMessageCrypto_GenericResponseHeader),
    "GenericRequestHeader and GenericResponseHeader must be the same size");

/* Size allocated in the comm buffer data for the crypto request and response
 * headers. Because crypto operations process data in-place in the comm buffer,
 * the header sizes for the request and response protocol messages must be the
 * same. If they are not, then crypto input and output buffers will not overlap,
 * and crypto operations will fail in mysterious ways. */
typedef union {
    whMessageCrypto_GenericRequestHeader  request;
    whMessageCrypto_GenericResponseHeader response;
} whMessageCrypto_GenericHeader;

/* Max number of bytes that can follow the generic crypto response header and
 * the given response struct in a single message buf */
#define WH_MESSAGE_CRYPTO_RES_MAX_INLINE_SZ(resType)           \
    (WOLFHSM_CFG_COMM_DATA_LEN -                               \
     (uint32_t)sizeof(whMessageCrypto_GenericResponseHeader) - \
     (uint32_t)sizeof(resType))

int wh_MessageCrypto_TranslateGenericRequestHeader(
    uint16_t magic, const whMessageCrypto_GenericRequestHeader* src,
    whMessageCrypto_GenericRequestHeader* dest);

int wh_MessageCrypto_TranslateGenericResponseHeader(
    uint16_t magic, const whMessageCrypto_GenericResponseHeader* src,
    whMessageCrypto_GenericResponseHeader* dest);


/*
 * RNG
 */

/* RNG Request */
typedef struct {
    uint32_t sz; /* Size of output data */
} whMessageCrypto_RngRequest;

/* RNG Response */
typedef struct {
    uint32_t sz; /* Size of output data */
    /* Data follows:
     * uint8_t out[sz]
     */
} whMessageCrypto_RngResponse;

/* Maximum number of random bytes that can be returned inline (after the generic
 * crypto response header and the RngResponse struct) in a single comm-buffer
 * message. Async callers must chunk requests larger than this; the blocking
 * wrapper handles chunking automatically. */
#define WH_MESSAGE_CRYPTO_RNG_MAX_INLINE_SZ \
    WH_MESSAGE_CRYPTO_RES_MAX_INLINE_SZ(whMessageCrypto_RngResponse)

int wh_MessageCrypto_TranslateRngRequest(uint16_t magic,
                                         const whMessageCrypto_RngRequest* src,
                                         whMessageCrypto_RngRequest* dest);

int wh_MessageCrypto_TranslateRngResponse(
    uint16_t magic, const whMessageCrypto_RngResponse* src,
    whMessageCrypto_RngResponse* dest);


/*
 * AES
 */
/* AES CTR Request - fields ordered by size to keep padding trailing */
typedef struct {
    uint32_t keyLen;    /* Length of key in bytes */
    uint32_t sz;        /* Size of input data */
    uint32_t left;      /* unused bytes left from last call */
    uint16_t keyId;     /* Key ID if using stored key */
    uint8_t  WH_PAD[2];
    /* Data follows:
     * uint8_t in[sz]
     * uint8_t key[keyLen]
     * uint8_t iv[AES_IV_SIZE]
     * uint8_t tmp[AES_BLOCK_SIZE]
     */
} whMessageCrypto_AesCtrRequest;

/* AES CTR Response */
typedef struct {
    uint32_t sz;   /* Size of output data */
    uint32_t left; /* unused bytes left from last call */
    /* Pad to ensure overlap for input and output buffers */
    uint8_t
        WH_PAD[sizeof(whMessageCrypto_AesCtrRequest) - (sizeof(uint32_t) * 2)];
    /* Data follows:
     * uint8_t out[sz]
     * uint8_t reg[AES_BLOCK_SIZE]
     * uint8_t tmp[AES_BLOCK_SIZE]
     */
} whMessageCrypto_AesCtrResponse;

WH_UTILS_STATIC_ASSERT(
    sizeof(whMessageCrypto_AesCtrRequest) ==
        sizeof(whMessageCrypto_AesCtrResponse),
    "AesCtrRequest and AesCtrResponse must be the same size");

int wh_MessageCrypto_TranslateAesCtrRequest(
    uint16_t magic, const whMessageCrypto_AesCtrRequest* src,
    whMessageCrypto_AesCtrRequest* dest);

int wh_MessageCrypto_TranslateAesCtrResponse(
    uint16_t magic, const whMessageCrypto_AesCtrResponse* src,
    whMessageCrypto_AesCtrResponse* dest);

/* AES ECB Request */
typedef struct {
    uint32_t enc;       /* 1 for encrypt, 0 for decrypt */
    uint32_t keyLen;    /* Length of key in bytes */
    uint32_t sz;        /* Size of input data */
    uint16_t keyId;     /* Key ID if using stored key */
    uint8_t  WH_PAD[2]; /* Padding for alignment */
    /* Data follows:
     * uint8_t in[sz]
     * uint8_t key[keyLen]
     */
} whMessageCrypto_AesEcbRequest;

/* AES ECB Response */
typedef struct {
    uint32_t sz; /* Size of output data */
    /* Pad to ensure overlap for input and output buffers */
    uint8_t WH_PAD[sizeof(whMessageCrypto_AesEcbRequest) - sizeof(uint32_t)];
    /* Data follows:
     * uint8_t out[sz]
     */
} whMessageCrypto_AesEcbResponse;

WH_UTILS_STATIC_ASSERT(
    sizeof(whMessageCrypto_AesEcbRequest) ==
        sizeof(whMessageCrypto_AesEcbResponse),
    "AesEcbRequest and AesEcbResponse must be the same size");

int wh_MessageCrypto_TranslateAesEcbRequest(
    uint16_t magic, const whMessageCrypto_AesEcbRequest* src,
    whMessageCrypto_AesEcbRequest* dest);

int wh_MessageCrypto_TranslateAesEcbResponse(
    uint16_t magic, const whMessageCrypto_AesEcbResponse* src,
    whMessageCrypto_AesEcbResponse* dest);


/* AES CBC Request */
typedef struct {
    uint32_t enc;       /* 1 for encrypt, 0 for decrypt */
    uint32_t keyLen;    /* Length of key in bytes */
    uint32_t sz;        /* Size of input data */
    uint16_t keyId;     /* Key ID if using stored key */
    uint8_t  WH_PAD[2]; /* Padding for alignment */
    /* Data follows:
     * uint8_t in[sz]
     * uint8_t key[keyLen]
     * uint8_t iv[AES_IV_SIZE]
     */
} whMessageCrypto_AesCbcRequest;

/* AES CBC Response */
typedef struct {
    uint32_t sz; /* Size of output data */
    /* Pad to ensure overlap for input and output buffers */
    uint8_t WH_PAD[sizeof(whMessageCrypto_AesCbcRequest) - sizeof(uint32_t)];
    /* Data follows:
     * uint8_t out[sz]
     * uint8_t iv[AES_IV_SIZE]
     */
} whMessageCrypto_AesCbcResponse;


WH_UTILS_STATIC_ASSERT(sizeof(whMessageCrypto_AesCbcRequest) ==
                   sizeof(whMessageCrypto_AesCbcResponse),
               "AesCbcRequest and AesCbcResponse must be the same size");

int wh_MessageCrypto_TranslateAesCbcRequest(
    uint16_t magic, const whMessageCrypto_AesCbcRequest* src,
    whMessageCrypto_AesCbcRequest* dest);

int wh_MessageCrypto_TranslateAesCbcResponse(
    uint16_t magic, const whMessageCrypto_AesCbcResponse* src,
    whMessageCrypto_AesCbcResponse* dest);

/* AES GCM Request */
typedef struct {
    uint32_t enc;       /* 1 for encrypt, 0 for decrypt */
    uint32_t keyLen;    /* Length of key in bytes */
    uint32_t sz;        /* Size of input data */
    uint32_t ivSz;      /* Size of IV */
    uint32_t authInSz;  /* Size of auth data */
    uint32_t authTagSz; /* Size of auth tag */
    uint16_t keyId;     /* Key ID if using stored key */
    uint8_t  WH_PAD[2]; /* Padding for alignment */
    /* Data follows:
     * uint8_t in[sz]
     * uint8_t key[keyLen]
     * uint8_t iv[ivSz]
     * uint8_t authIn[authInSz]
     * uint8_t authTag[authTagSz]
     */
} whMessageCrypto_AesGcmRequest;

/* AES GCM Response */
typedef struct {
    uint32_t sz;        /* Size of output data */
    uint32_t authTagSz; /* Size of auth tag */
    /* Pad to ensure overlap for input and output buffers */
    uint8_t
        WH_PAD[sizeof(whMessageCrypto_AesGcmRequest) - (sizeof(uint32_t) * 2)];
    /* Data follows:
     * uint8_t out[sz]
     * uint8_t authTag[authTagSz]
     */
} whMessageCrypto_AesGcmResponse;

WH_UTILS_STATIC_ASSERT(sizeof(whMessageCrypto_AesGcmRequest) ==
                   sizeof(whMessageCrypto_AesGcmResponse),
               "AesGcmRequest and AesGcmResponse must be the same size");

int wh_MessageCrypto_TranslateAesGcmRequest(
    uint16_t magic, const whMessageCrypto_AesGcmRequest* src,
    whMessageCrypto_AesGcmRequest* dest);

int wh_MessageCrypto_TranslateAesGcmResponse(
    uint16_t magic, const whMessageCrypto_AesGcmResponse* src,
    whMessageCrypto_AesGcmResponse* dest);


/*
 * SM2
 *
 * SM2 keys are ecc_key values on the SM2 curve, so they travel through the
 * existing ECC key cache and DER serialization. Only the three operations
 * need their own messages.
 */

/* SM2 Sign Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_SM2SIGN_OPTIONS_EVICT (1 << 0)
    uint32_t keyId;
    uint32_t sz;
    /* Data follows:
     * uint8_t in[sz];
     */
} whMessageCrypto_Sm2SignRequest;

/* SM2 Sign Response */
typedef struct {
    uint32_t sz;
    /* Pad to ensure overlap for input and output buffers: the signature is
     * written while the hash is still being read from the shared buffer, so
     * the payload must start at the same offset in both directions. */
    uint8_t WH_PAD[sizeof(whMessageCrypto_Sm2SignRequest) - sizeof(uint32_t)];
    /* Data follows:
     * uint8_t out[sz];
     */
} whMessageCrypto_Sm2SignResponse;

WH_UTILS_STATIC_ASSERT(
    sizeof(whMessageCrypto_Sm2SignRequest) ==
        sizeof(whMessageCrypto_Sm2SignResponse),
    "Sm2SignRequest and Sm2SignResponse must be the same size");

int wh_MessageCrypto_TranslateSm2SignRequest(
    uint16_t magic, const whMessageCrypto_Sm2SignRequest* src,
    whMessageCrypto_Sm2SignRequest* dest);

int wh_MessageCrypto_TranslateSm2SignResponse(
    uint16_t magic, const whMessageCrypto_Sm2SignResponse* src,
    whMessageCrypto_Sm2SignResponse* dest);

/* SM2 Verify Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_SM2VERIFY_OPTIONS_EVICT (1 << 0)
    uint32_t keyId;
    uint32_t sigSz;
    uint32_t hashSz;
    /* Data follows:
     * uint8_t sig[sigSz];
     * uint8_t hash[hashSz];
     */
} whMessageCrypto_Sm2VerifyRequest;

/* SM2 Verify Response */
typedef struct {
    uint32_t res;
    uint8_t  WH_PAD[4];
} whMessageCrypto_Sm2VerifyResponse;

int wh_MessageCrypto_TranslateSm2VerifyRequest(
    uint16_t magic, const whMessageCrypto_Sm2VerifyRequest* src,
    whMessageCrypto_Sm2VerifyRequest* dest);

int wh_MessageCrypto_TranslateSm2VerifyResponse(
    uint16_t magic, const whMessageCrypto_Sm2VerifyResponse* src,
    whMessageCrypto_Sm2VerifyResponse* dest);

/* SM2 Shared Secret Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_SM2DH_OPTIONS_EVICTPUB (1 << 0)
#define WH_MESSAGE_CRYPTO_SM2DH_OPTIONS_EVICTPRV (1 << 1)
    uint32_t privateKeyId;
    uint32_t publicKeyId;
} whMessageCrypto_Sm2DhRequest;

/* SM2 Shared Secret Response */
typedef struct {
    uint32_t sz;
    uint8_t  WH_PAD[4];
    /* Data follows:
     * uint8_t out[sz];
     */
} whMessageCrypto_Sm2DhResponse;

int wh_MessageCrypto_TranslateSm2DhRequest(
    uint16_t magic, const whMessageCrypto_Sm2DhRequest* src,
    whMessageCrypto_Sm2DhRequest* dest);

int wh_MessageCrypto_TranslateSm2DhResponse(
    uint16_t magic, const whMessageCrypto_Sm2DhResponse* src,
    whMessageCrypto_Sm2DhResponse* dest);


/*
 * SM4
 *
 * SM4 has a single 16-byte key size, so keyLen is carried only so the server
 * can reject a malformed request rather than to select a variant. Each request
 * carries both an inline key and a key id: the server prefers the key id when
 * it is not erased, exactly as the AES handlers do.
 */

/* SM4 ECB Request */
typedef struct {
    uint32_t enc;       /* 1 for encrypt, 0 for decrypt */
    uint32_t keyLen;    /* Length of key in bytes */
    uint32_t sz;        /* Size of input data */
    uint16_t keyId;     /* Key ID if using stored key */
    uint8_t  WH_PAD[2]; /* Padding for alignment */
    /* Data follows:
     * uint8_t in[sz]
     * uint8_t key[keyLen]
     */
} whMessageCrypto_Sm4EcbRequest;

/* SM4 ECB Response */
typedef struct {
    uint32_t sz; /* Size of output data */
    /* Pad to ensure overlap for input and output buffers */
    uint8_t WH_PAD[sizeof(whMessageCrypto_Sm4EcbRequest) - sizeof(uint32_t)];
    /* Data follows:
     * uint8_t out[sz]
     */
} whMessageCrypto_Sm4EcbResponse;

WH_UTILS_STATIC_ASSERT(
    sizeof(whMessageCrypto_Sm4EcbRequest) ==
        sizeof(whMessageCrypto_Sm4EcbResponse),
    "Sm4EcbRequest and Sm4EcbResponse must be the same size");

int wh_MessageCrypto_TranslateSm4EcbRequest(
    uint16_t magic, const whMessageCrypto_Sm4EcbRequest* src,
    whMessageCrypto_Sm4EcbRequest* dest);

int wh_MessageCrypto_TranslateSm4EcbResponse(
    uint16_t magic, const whMessageCrypto_Sm4EcbResponse* src,
    whMessageCrypto_Sm4EcbResponse* dest);

/* SM4 CBC Request */
typedef struct {
    uint32_t enc;       /* 1 for encrypt, 0 for decrypt */
    uint32_t keyLen;    /* Length of key in bytes */
    uint32_t sz;        /* Size of input data */
    uint16_t keyId;     /* Key ID if using stored key */
    uint8_t  WH_PAD[2]; /* Padding for alignment */
    /* Data follows:
     * uint8_t in[sz]
     * uint8_t key[keyLen]
     * uint8_t iv[SM4_IV_SIZE]
     */
} whMessageCrypto_Sm4CbcRequest;

/* SM4 CBC Response */
typedef struct {
    uint32_t sz; /* Size of output data */
    /* Pad to ensure overlap for input and output buffers */
    uint8_t WH_PAD[sizeof(whMessageCrypto_Sm4CbcRequest) - sizeof(uint32_t)];
    /* Data follows:
     * uint8_t out[sz]
     * uint8_t iv[SM4_IV_SIZE]
     */
} whMessageCrypto_Sm4CbcResponse;

WH_UTILS_STATIC_ASSERT(
    sizeof(whMessageCrypto_Sm4CbcRequest) ==
        sizeof(whMessageCrypto_Sm4CbcResponse),
    "Sm4CbcRequest and Sm4CbcResponse must be the same size");

int wh_MessageCrypto_TranslateSm4CbcRequest(
    uint16_t magic, const whMessageCrypto_Sm4CbcRequest* src,
    whMessageCrypto_Sm4CbcRequest* dest);

int wh_MessageCrypto_TranslateSm4CbcResponse(
    uint16_t magic, const whMessageCrypto_Sm4CbcResponse* src,
    whMessageCrypto_Sm4CbcResponse* dest);

/* SM4 CTR Request. The keystream makes encrypt and decrypt the same
 * operation, so there is no direction field. */
typedef struct {
    uint32_t keyLen;    /* Length of key in bytes */
    uint32_t sz;        /* Size of input data */
    uint32_t unused;    /* Keystream bytes left over from the last call */
    uint16_t keyId;     /* Key ID if using stored key */
    uint8_t  WH_PAD[2]; /* Padding for alignment */
    /* Data follows:
     * uint8_t in[sz]
     * uint8_t key[keyLen]
     * uint8_t iv[SM4_IV_SIZE]
     * uint8_t tmp[SM4_BLOCK_SIZE]
     */
} whMessageCrypto_Sm4CtrRequest;

/* SM4 CTR Response */
typedef struct {
    uint32_t sz;     /* Size of output data */
    uint32_t unused; /* Keystream bytes left over after this call */
    /* Pad to ensure overlap for input and output buffers */
    uint8_t
        WH_PAD[sizeof(whMessageCrypto_Sm4CtrRequest) - (sizeof(uint32_t) * 2)];
    /* Data follows:
     * uint8_t out[sz]
     * uint8_t iv[SM4_IV_SIZE]
     * uint8_t tmp[SM4_BLOCK_SIZE]
     */
} whMessageCrypto_Sm4CtrResponse;

WH_UTILS_STATIC_ASSERT(
    sizeof(whMessageCrypto_Sm4CtrRequest) ==
        sizeof(whMessageCrypto_Sm4CtrResponse),
    "Sm4CtrRequest and Sm4CtrResponse must be the same size");

int wh_MessageCrypto_TranslateSm4CtrRequest(
    uint16_t magic, const whMessageCrypto_Sm4CtrRequest* src,
    whMessageCrypto_Sm4CtrRequest* dest);

int wh_MessageCrypto_TranslateSm4CtrResponse(
    uint16_t magic, const whMessageCrypto_Sm4CtrResponse* src,
    whMessageCrypto_Sm4CtrResponse* dest);

/* SM4 authenticated cipher request, shared by GCM and CCM. The two modes take
 * the same arguments and differ only in the handler that runs them, so they
 * share one wire shape; the crypto type in the generic header tells them
 * apart. */
typedef struct {
    uint32_t enc;       /* 1 for encrypt, 0 for decrypt */
    uint32_t keyLen;    /* Length of key in bytes */
    uint32_t sz;        /* Size of input data */
    uint32_t ivSz;      /* Size of nonce */
    uint32_t authInSz;  /* Size of auth data */
    uint32_t authTagSz; /* Size of auth tag */
    uint16_t keyId;     /* Key ID if using stored key */
    uint8_t  WH_PAD[2]; /* Padding for alignment */
    /* Data follows:
     * uint8_t in[sz]
     * uint8_t key[keyLen]
     * uint8_t iv[ivSz]
     * uint8_t authIn[authInSz]
     * uint8_t authTag[authTagSz]
     */
} whMessageCrypto_Sm4AuthRequest;

/* SM4 authenticated cipher response, shared by GCM and CCM */
typedef struct {
    uint32_t sz;        /* Size of output data */
    uint32_t authTagSz; /* Size of auth tag */
    /* Pad to ensure overlap for input and output buffers */
    uint8_t
        WH_PAD[sizeof(whMessageCrypto_Sm4AuthRequest) - (sizeof(uint32_t) * 2)];
    /* Data follows:
     * uint8_t out[sz]
     * uint8_t authTag[authTagSz]
     */
} whMessageCrypto_Sm4AuthResponse;

WH_UTILS_STATIC_ASSERT(
    sizeof(whMessageCrypto_Sm4AuthRequest) ==
        sizeof(whMessageCrypto_Sm4AuthResponse),
    "Sm4AuthRequest and Sm4AuthResponse must be the same size");

int wh_MessageCrypto_TranslateSm4AuthRequest(
    uint16_t magic, const whMessageCrypto_Sm4AuthRequest* src,
    whMessageCrypto_Sm4AuthRequest* dest);

int wh_MessageCrypto_TranslateSm4AuthResponse(
    uint16_t magic, const whMessageCrypto_Sm4AuthResponse* src,
    whMessageCrypto_Sm4AuthResponse* dest);

/*
 * RSA
 */

/* RSA Key Generation Request */
typedef struct {
    uint32_t flags;
    uint32_t keyId;
    uint32_t size;
    uint32_t e;
    uint8_t  label[WH_NVM_LABEL_LEN];
} whMessageCrypto_RsaKeyGenRequest;

/* RSA Key Generation Response */
typedef struct {
    uint32_t keyId;
    uint32_t len;
    /* Data follows:
     * uint8_t out[len];
     */
} whMessageCrypto_RsaKeyGenResponse;

int wh_MessageCrypto_TranslateRsaKeyGenRequest(
    uint16_t magic, const whMessageCrypto_RsaKeyGenRequest* src,
    whMessageCrypto_RsaKeyGenRequest* dest);

int wh_MessageCrypto_TranslateRsaKeyGenResponse(
    uint16_t magic, const whMessageCrypto_RsaKeyGenResponse* src,
    whMessageCrypto_RsaKeyGenResponse* dest);


/* RSA Operation Request */
typedef struct {
    uint32_t opType;
    uint32_t options;
#define WH_MESSAGE_CRYPTO_RSA_OPTIONS_EVICT (1 << 0)
    uint32_t keyId;
    uint32_t inLen;
    uint32_t outLen;
    /* Data follows:
     * uint8_t in[inLen];
     */
} whMessageCrypto_RsaRequest;

/* RSA Operation Response */
typedef struct {
    uint32_t outLen;
    /* Data follows:
     * uint8_t out[outLen];
     */
} whMessageCrypto_RsaResponse;

int wh_MessageCrypto_TranslateRsaRequest(uint16_t magic,
                                         const whMessageCrypto_RsaRequest* src,
                                         whMessageCrypto_RsaRequest* dest);

int wh_MessageCrypto_TranslateRsaResponse(
    uint16_t magic, const whMessageCrypto_RsaResponse* src,
    whMessageCrypto_RsaResponse* dest);

/* RSA Get Size Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_RSA_GET_SIZE_OPTIONS_EVICT (1 << 0)
    uint32_t keyId;
} whMessageCrypto_RsaGetSizeRequest;

/* RSA Get Size Response */
typedef struct {
    uint32_t keySize;
} whMessageCrypto_RsaGetSizeResponse;

int wh_MessageCrypto_TranslateRsaGetSizeRequest(
    uint16_t magic, const whMessageCrypto_RsaGetSizeRequest* src,
    whMessageCrypto_RsaGetSizeRequest* dest);

int wh_MessageCrypto_TranslateRsaGetSizeResponse(
    uint16_t magic, const whMessageCrypto_RsaGetSizeResponse* src,
    whMessageCrypto_RsaGetSizeResponse* dest);

/*
 * HKDF
 */

/* HKDF Request */
typedef struct {
    uint32_t flags;    /* NVM flags */
    uint32_t keyIdIn;  /* Key ID for input key material (from cache) */
    uint32_t keyIdOut; /* Key ID if caching output */
    uint32_t hashType; /* WC_SHA256, etc. */
    uint32_t inKeySz;  /* Input key material size */
    uint32_t saltSz;   /* Salt size (0 if none) */
    uint32_t infoSz;   /* Info size (0 if none) */
    uint32_t outSz;    /* Output size */
    uint8_t  label[WH_NVM_LABEL_LEN];
    /* Data follows:
     * uint8_t inKey[inKeySz]
     * uint8_t salt[saltSz]
     * uint8_t info[infoSz]
     */
} whMessageCrypto_HkdfRequest;

/* HKDF Response */
typedef struct {
    uint32_t keyIdOut; /* Assigned key ID */
    uint32_t outSz; /* Output size */
    /* Data follows:
     * uint8_t out[outSz]
     */
} whMessageCrypto_HkdfResponse;

int wh_MessageCrypto_TranslateHkdfRequest(
    uint16_t magic, const whMessageCrypto_HkdfRequest* src,
    whMessageCrypto_HkdfRequest* dest);

int wh_MessageCrypto_TranslateHkdfResponse(
    uint16_t magic, const whMessageCrypto_HkdfResponse* src,
    whMessageCrypto_HkdfResponse* dest);

/*
 * CMAC KDF
 */

typedef struct {
    uint32_t flags;       /* NVM flags */
    uint32_t keyIdSalt;   /* Key ID for salt material (from cache) */
    uint32_t keyIdZ;      /* Key ID for Z material (from cache) */
    uint32_t keyIdOut;    /* Key ID if caching output */
    uint32_t saltSz;      /* Salt size (0 if using keyIdSalt) */
    uint32_t zSz;         /* Z input size (0 if using keyIdZ) */
    uint32_t fixedInfoSz; /* Fixed info size (0 if none) */
    uint32_t outSz;       /* Output size */
    uint8_t  label[WH_NVM_LABEL_LEN];
    /* Data follows:
     * uint8_t salt[saltSz]
     * uint8_t z[zSz]
     * uint8_t fixedInfo[fixedInfoSz]
     */
} whMessageCrypto_CmacKdfRequest;

typedef struct {
    uint32_t keyIdOut; /* Assigned key ID */
    uint32_t outSz;    /* Output size */
    /* Data follows:
     * uint8_t out[outSz]
     */
} whMessageCrypto_CmacKdfResponse;

int wh_MessageCrypto_TranslateCmacKdfRequest(
    uint16_t magic, const whMessageCrypto_CmacKdfRequest* src,
    whMessageCrypto_CmacKdfRequest* dest);

int wh_MessageCrypto_TranslateCmacKdfResponse(
    uint16_t magic, const whMessageCrypto_CmacKdfResponse* src,
    whMessageCrypto_CmacKdfResponse* dest);

/*
 * ECC
 */

/* ECC Key Generation Request */
typedef struct {
    uint32_t sz;
    uint32_t curveId;
    uint32_t keyId;
    uint32_t flags;
    uint32_t access;
    uint8_t  label[WH_NVM_LABEL_LEN];
} whMessageCrypto_EccKeyGenRequest;

/* ECC Key Generation Response */
typedef struct {
    uint32_t keyId;
    uint32_t len;
    /* Data follows:
     * uint8_t out[len];
     */
} whMessageCrypto_EccKeyGenResponse;

int wh_MessageCrypto_TranslateEccKeyGenRequest(
    uint16_t magic, const whMessageCrypto_EccKeyGenRequest* src,
    whMessageCrypto_EccKeyGenRequest* dest);

int wh_MessageCrypto_TranslateEccKeyGenResponse(
    uint16_t magic, const whMessageCrypto_EccKeyGenResponse* src,
    whMessageCrypto_EccKeyGenResponse* dest);

/* ECDH Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_ECDH_OPTIONS_EVICTPUB (1 << 0)
#define WH_MESSAGE_CRYPTO_ECDH_OPTIONS_EVICTPRV (1 << 1)
    uint32_t privateKeyId;
    uint32_t publicKeyId;
    uint32_t flags; /* whNvmFlags. EPHEMERAL -> return secret to client.
                       Otherwise cache on server. */
    uint32_t keyId; /* Requested cache slot, or WH_KEYID_ERASED to
                       have the server allocate one. Only used on the
                       cache path. */
    uint8_t label[WH_NVM_LABEL_LEN];
} whMessageCrypto_EcdhRequest;

/* ECDH Response */
typedef struct {
    uint32_t sz;    /* >0: secret bytes follow.  0: secret was cached. */
    uint32_t keyId; /* Assigned cache id when sz==0; 0 otherwise. */
    /* Data follows when sz > 0:
     * uint8_t out[sz];
     */
} whMessageCrypto_EcdhResponse;

int wh_MessageCrypto_TranslateEcdhRequest(
    uint16_t magic, const whMessageCrypto_EcdhRequest* src,
    whMessageCrypto_EcdhRequest* dest);

int wh_MessageCrypto_TranslateEcdhResponse(
    uint16_t magic, const whMessageCrypto_EcdhResponse* src,
    whMessageCrypto_EcdhResponse* dest);

/* ECC Sign Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_ECCSIGN_OPTIONS_EVICT (1 << 0)
    uint32_t keyId;
    uint32_t sz;
    /* Data follows:
     * uint8_t in[sz];
     */
} whMessageCrypto_EccSignRequest;

/* ECC Sign Response */
typedef struct {
    uint32_t sz;
    /* Data follows:
     * uint8_t out[sz];
     */
} whMessageCrypto_EccSignResponse;

int wh_MessageCrypto_TranslateEccSignRequest(
    uint16_t magic, const whMessageCrypto_EccSignRequest* src,
    whMessageCrypto_EccSignRequest* dest);

int wh_MessageCrypto_TranslateEccSignResponse(
    uint16_t magic, const whMessageCrypto_EccSignResponse* src,
    whMessageCrypto_EccSignResponse* dest);

/* ECC Verify Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_ECCVERIFY_OPTIONS_EVICT (1 << 0)
#define WH_MESSAGE_CRYPTO_ECCVERIFY_OPTIONS_EXPORTPUB (1 << 1)
    uint32_t keyId;
    uint32_t sigSz;
    uint32_t hashSz;
    /* Data follows:
     * uint8_t sig[sigSz];
     * uint8_t hash[hashSz];
     */
} whMessageCrypto_EccVerifyRequest;

/* ECC Verify Response */
typedef struct {
    uint32_t res;
    uint32_t pubSz;
    /* Data follows:
     * uint8_t pub[pubSz];
     */
} whMessageCrypto_EccVerifyResponse;

int wh_MessageCrypto_TranslateEccVerifyRequest(
    uint16_t magic, const whMessageCrypto_EccVerifyRequest* src,
    whMessageCrypto_EccVerifyRequest* dest);

int wh_MessageCrypto_TranslateEccVerifyResponse(
    uint16_t magic, const whMessageCrypto_EccVerifyResponse* src,
    whMessageCrypto_EccVerifyResponse* dest);

/* ECC Make Public Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_ECCMAKEPUB_OPTIONS_EVICT (1 << 0)
    uint32_t keyId;
} whMessageCrypto_EccMakePubRequest;

/* ECC Make Public Response */
typedef struct {
    uint32_t pubSz;
    /* Data follows:
     * uint8_t pub[pubSz];   X9.63 uncompressed point: 0x04 || X || Y
     */
} whMessageCrypto_EccMakePubResponse;

int wh_MessageCrypto_TranslateEccMakePubRequest(
    uint16_t magic, const whMessageCrypto_EccMakePubRequest* src,
    whMessageCrypto_EccMakePubRequest* dest);

int wh_MessageCrypto_TranslateEccMakePubResponse(
    uint16_t magic, const whMessageCrypto_EccMakePubResponse* src,
    whMessageCrypto_EccMakePubResponse* dest);

/* ECC Check Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_ECCCHECK_OPTIONS_EVICT (1 << 0)
    uint32_t keyId;
    uint32_t curveId;    /* wolfCrypt curve id, carried as int32:
                          * ECC_CURVE_INVALID (-1) for a custom curve. The curve
                          * travels with the key, so the server ignores this */
    uint32_t pubSz;      /* 0 when the caller holds no public point */
    /* Data follows:
     * uint8_t pub[pubSz];   X9.63 uncompressed point: 0x04 || X || Y
     */
} whMessageCrypto_EccCheckRequest;

/* ECC Check Response */
typedef struct {
    uint32_t ok;
} whMessageCrypto_EccCheckResponse;

int wh_MessageCrypto_TranslateEccCheckRequest(
    uint16_t magic, const whMessageCrypto_EccCheckRequest* src,
    whMessageCrypto_EccCheckRequest* dest);

int wh_MessageCrypto_TranslateEccCheckResponse(
    uint16_t magic, const whMessageCrypto_EccCheckResponse* src,
    whMessageCrypto_EccCheckResponse* dest);


/*
 * Curve25519
 */

/* Curve25519 Key Generation Request */
typedef struct {
    uint32_t sz;
    uint32_t flags;
    uint32_t keyId;
    uint8_t  label[WH_NVM_LABEL_LEN];
} whMessageCrypto_Curve25519KeyGenRequest;

/* Curve25519 Key Generation Response */
typedef struct {
    uint32_t keyId;
    uint32_t len;
    /* Data follows:
     * uint8_t out[len];
     */
} whMessageCrypto_Curve25519KeyGenResponse;

int wh_MessageCrypto_TranslateCurve25519KeyGenRequest(
    uint16_t magic, const whMessageCrypto_Curve25519KeyGenRequest* src,
    whMessageCrypto_Curve25519KeyGenRequest* dest);

int wh_MessageCrypto_TranslateCurve25519KeyGenResponse(
    uint16_t magic, const whMessageCrypto_Curve25519KeyGenResponse* src,
    whMessageCrypto_Curve25519KeyGenResponse* dest);

/* Curve25519 Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_CURVE25519_OPTIONS_EVICTPUB (1 << 0)
#define WH_MESSAGE_CRYPTO_CURVE25519_OPTIONS_EVICTPRV (1 << 1)
    uint32_t privateKeyId;
    uint32_t publicKeyId;
    uint32_t endian;
    uint32_t flags; /* whNvmFlags. EPHEMERAL -> return secret to client.
                       Otherwise cache on server. */
    uint32_t keyId; /* Requested cache slot, or WH_KEYID_ERASED. */
    uint8_t  label[WH_NVM_LABEL_LEN];
} whMessageCrypto_Curve25519Request;

/* Curve25519 Response */
typedef struct {
    uint32_t sz;    /* >0: secret bytes follow.  0: secret was cached. */
    uint32_t keyId; /* Assigned cache id when sz==0; 0 otherwise. */
    /* Data follows when sz > 0:
     * uint8_t out[sz];
     */
} whMessageCrypto_Curve25519Response;

int wh_MessageCrypto_TranslateCurve25519Request(
    uint16_t magic, const whMessageCrypto_Curve25519Request* src,
    whMessageCrypto_Curve25519Request* dest);

int wh_MessageCrypto_TranslateCurve25519Response(
    uint16_t magic, const whMessageCrypto_Curve25519Response* src,
    whMessageCrypto_Curve25519Response* dest);

/*
 * Ed25519
 */

/* Ed25519 Key Generation Request */
typedef struct {
    uint32_t flags;
    uint32_t keyId;
    uint32_t access;
    uint8_t  label[WH_NVM_LABEL_LEN];
} whMessageCrypto_Ed25519KeyGenRequest;

/* Ed25519 Key Generation Response */
typedef struct {
    uint32_t keyId;
    uint32_t outSz;
    /* Data follows:
     * uint8_t out[outSz];
     */
} whMessageCrypto_Ed25519KeyGenResponse;

int wh_MessageCrypto_TranslateEd25519KeyGenRequest(
    uint16_t magic, const whMessageCrypto_Ed25519KeyGenRequest* src,
    whMessageCrypto_Ed25519KeyGenRequest* dest);

int wh_MessageCrypto_TranslateEd25519KeyGenResponse(
    uint16_t magic, const whMessageCrypto_Ed25519KeyGenResponse* src,
    whMessageCrypto_Ed25519KeyGenResponse* dest);

/* Ed25519 Sign Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_ED25519_SIGN_OPTIONS_EVICT (1 << 0)
    uint32_t keyId;
    uint32_t msgSz;
    uint32_t type;  /* wolfCrypt Ed25519 mode */
    uint32_t ctxSz; /* Optional context length */
    /* Data follows:
     * uint8_t msg[msgSz];
     * uint8_t ctx[ctxSz];
     */
} whMessageCrypto_Ed25519SignRequest;

/* Ed25519 Sign Response */
typedef struct {
    uint32_t sigSz;
    /* Data follows:
     * uint8_t sig[sigSz];
     */
} whMessageCrypto_Ed25519SignResponse;

int wh_MessageCrypto_TranslateEd25519SignRequest(
    uint16_t magic, const whMessageCrypto_Ed25519SignRequest* src,
    whMessageCrypto_Ed25519SignRequest* dest);

int wh_MessageCrypto_TranslateEd25519SignResponse(
    uint16_t magic, const whMessageCrypto_Ed25519SignResponse* src,
    whMessageCrypto_Ed25519SignResponse* dest);

/* Ed25519 Verify Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_ED25519_VERIFY_OPTIONS_EVICT (1 << 0)
    uint32_t keyId;
    uint32_t sigSz;
    uint32_t msgSz;
    uint32_t type;  /* wolfCrypt Ed25519 mode */
    uint32_t ctxSz; /* Optional context length */
    /* Data follows:
     * uint8_t sig[sigSz];
     * uint8_t msg[msgSz];
     * uint8_t ctx[ctxSz];
     */
} whMessageCrypto_Ed25519VerifyRequest;

/* Ed25519 Verify Response */
typedef struct {
    int32_t res;
} whMessageCrypto_Ed25519VerifyResponse;

int wh_MessageCrypto_TranslateEd25519VerifyRequest(
    uint16_t magic, const whMessageCrypto_Ed25519VerifyRequest* src,
    whMessageCrypto_Ed25519VerifyRequest* dest);

int wh_MessageCrypto_TranslateEd25519VerifyResponse(
    uint16_t magic, const whMessageCrypto_Ed25519VerifyResponse* src,
    whMessageCrypto_Ed25519VerifyResponse* dest);

/*
 * SHA
 */

/* SHA256/SHA224 Request (variable-length input data follows the struct).
 *
 * Wire layout in the comm buffer:
 *   whMessageCrypto_GenericRequestHeader
 *   whMessageCrypto_Sha256Request
 *   uint8_t in[inSz]
 *
 * Non-final updates: inSz must be a multiple of WC_SHA256_BLOCK_SIZE (or
 * WC_SHA224_BLOCK_SIZE for SHA224, which is the same value).
 * Final: 0..(BLOCK_SIZE - 1). The client buffers any partial-block tail
 * locally and only sends the final tail with isLastBlock=1.
 */
typedef struct {
    struct {
        uint32_t hiLen;
        uint32_t loLen;
        /* intermediate hash value */
        uint8_t hash[32]; /* WC_SHA256_DIGEST_SIZE */
    } resumeState;
    /* 1 = last block; server finalizes after consuming inSz bytes.
     * 0 = non-final update; inSz MUST be a multiple of the block size. */
    uint32_t isLastBlock;
    /* Number of input bytes trailing this struct. */
    uint32_t inSz;
} whMessageCrypto_Sha256Request;

/* Maximum number of input bytes that can be carried inline (after the generic
 * crypto request header and the Sha256Request struct) in a single comm-buffer
 * message, rounded down to a multiple of WC_SHA256_BLOCK_SIZE so non-final
 * updates always carry whole blocks. */
#define WH_MESSAGE_CRYPTO_SHA256_MAX_INLINE_UPDATE_SZ           \
    (((WOLFHSM_CFG_COMM_DATA_LEN -                              \
       (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
       (uint32_t)sizeof(whMessageCrypto_Sha256Request)) /       \
      64u) *                                                    \
     64u)

/* Needed whenever the SHA256-family wire format (block 64) is compiled:
 * SHA256 (!NO_SHA256) or SHA224, which reuses it. */
#if !defined(NO_SHA256) || defined(WOLFSSL_SHA224)
WH_UTILS_STATIC_ASSERT(WH_MESSAGE_CRYPTO_SHA256_MAX_INLINE_UPDATE_SZ >= 64u,
                       "Comm buffer too small to fit a SHA256 block");
#endif

/* SHA224 shares the SHA256 wire format and block size (64), so the same
 * per-call inline capacity applies. Exposed as a separate macro so SHA224
 * call sites stay self-documenting. */
#define WH_MESSAGE_CRYPTO_SHA224_MAX_INLINE_UPDATE_SZ \
    WH_MESSAGE_CRYPTO_SHA256_MAX_INLINE_UPDATE_SZ

int wh_MessageCrypto_TranslateSha256Request(
    uint16_t magic, const whMessageCrypto_Sha256Request* src,
    whMessageCrypto_Sha256Request* dest);


/* SHA512/SHA384 Request (variable-length input data follows the struct).
 *
 * Wire layout in the comm buffer:
 *   whMessageCrypto_GenericRequestHeader
 *   whMessageCrypto_Sha512Request
 *   uint8_t in[inSz]
 *
 * Non-final updates: inSz must be a multiple of WC_SHA512_BLOCK_SIZE (or
 * WC_SHA384_BLOCK_SIZE for SHA384, which is the same value).
 * Final: 0..(BLOCK_SIZE - 1). The client buffers any partial-block tail
 * locally and only sends the final tail with isLastBlock=1.
 */
typedef struct {
    struct {
        uint32_t hiLen;
        uint32_t loLen;
        /* intermediate hash value */
        uint8_t  hash[64]; /* WC_SHA512_DIGEST_SIZE */
        uint32_t hashType;
    } resumeState;
    /* 1 = last block; server finalizes after consuming inSz bytes.
     * 0 = non-final update; inSz MUST be a multiple of the block size. */
    uint32_t isLastBlock;
    /* Number of input bytes trailing this struct. */
    uint32_t inSz;
} whMessageCrypto_Sha512Request;

/* Maximum number of input bytes that can be carried inline (after the generic
 * crypto request header and the Sha512Request struct) in a single comm-buffer
 * message, rounded down to a multiple of WC_SHA512_BLOCK_SIZE so non-final
 * updates always carry whole blocks. */
#define WH_MESSAGE_CRYPTO_SHA512_MAX_INLINE_UPDATE_SZ           \
    (((WOLFHSM_CFG_COMM_DATA_LEN -                              \
       (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
       (uint32_t)sizeof(whMessageCrypto_Sha512Request)) /       \
      128u) *                                                   \
     128u)

/* Needed whenever the SHA512-family wire format (block 128) is compiled:
 * SHA512 or SHA384, which reuses it. */
#if defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384)
WH_UTILS_STATIC_ASSERT(WH_MESSAGE_CRYPTO_SHA512_MAX_INLINE_UPDATE_SZ >= 128u,
                       "Comm buffer too small to fit a SHA512 block");
#endif

/* SHA384 shares the SHA512 wire format and block size (128), so the same
 * per-call inline capacity applies. Exposed as a separate macro so SHA384
 * call sites stay self-documenting. */
#define WH_MESSAGE_CRYPTO_SHA384_MAX_INLINE_UPDATE_SZ \
    WH_MESSAGE_CRYPTO_SHA512_MAX_INLINE_UPDATE_SZ

/* SHA2 Response */
typedef struct {
    /* Resulting hash value */
    uint32_t hiLen;
    uint32_t loLen;
    uint8_t  hash[64]; /* TODO WC_SHA512_DIGEST_SIZE */
    uint32_t hashType;
} whMessageCrypto_Sha2Response;

int wh_MessageCrypto_TranslateSha512Request(
    uint16_t magic, const whMessageCrypto_Sha512Request* src,
    whMessageCrypto_Sha512Request* dest);

int wh_MessageCrypto_TranslateSha2Response(
    uint16_t magic, const whMessageCrypto_Sha2Response* src,
    whMessageCrypto_Sha2Response* dest);

/*
 * SHA3 (all variants: 224/256/384/512)
 *
 * All SHA3 variants share the same wc_Sha3 struct and the same 200-byte
 * Keccak state, so one wire format serves all four. The variant is
 * communicated via the algoType field in the generic crypto request
 * header (WC_HASH_TYPE_SHA3_224/256/384/512). Per-variant constraints
 * (block size, digest size) are enforced by the server.
 *
 * Wire layout in the comm buffer:
 *   whMessageCrypto_GenericRequestHeader
 *   whMessageCrypto_Sha3Request
 *   uint8_t in[inSz]
 *
 * Non-final updates: inSz must be a multiple of the variant's block
 * size (144/136/104/72). The client buffers any partial-block tail
 * locally in sha3->t[] and only sends it on Final with isLastBlock=1.
 */

/* SHA3 resume state - 200-byte Keccak state, shared across
 * SHA3-224/256/384/512. The partial-block buffer lives on the
 * client and the wire only carries whole-block input. */
typedef struct {
    uint64_t s[25]; /* Keccak state */
} whMessageCrypto_Sha3State;

/* SHA3 Request (variable-length input data follows the struct). */
typedef struct {
    uint32_t                  isLastBlock;
    uint32_t                  inSz;
    whMessageCrypto_Sha3State resumeState;
} whMessageCrypto_Sha3Request;

/* SHA3 Response. On non-final updates, carries the updated Keccak state.
 * On Final, the hash[] field carries the digest (length implied by the
 * variant). */
typedef struct {
    whMessageCrypto_Sha3State resumeState;
    uint8_t hash[64]; /* WC_SHA3_512_DIGEST_SIZE - max across variants */
} whMessageCrypto_Sha3Response;

/* Per-variant max-inline update sizes (block sizes differ across variants
 * so each gets its own macro, rounded down to a whole-block multiple). */
#define WH_MESSAGE_CRYPTO_SHA3_224_MAX_INLINE_UPDATE_SZ         \
    (((WOLFHSM_CFG_COMM_DATA_LEN -                              \
       (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
       (uint32_t)sizeof(whMessageCrypto_Sha3Request)) /         \
      144u) *                                                   \
     144u)

#define WH_MESSAGE_CRYPTO_SHA3_256_MAX_INLINE_UPDATE_SZ         \
    (((WOLFHSM_CFG_COMM_DATA_LEN -                              \
       (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
       (uint32_t)sizeof(whMessageCrypto_Sha3Request)) /         \
      136u) *                                                   \
     136u)

#define WH_MESSAGE_CRYPTO_SHA3_384_MAX_INLINE_UPDATE_SZ         \
    (((WOLFHSM_CFG_COMM_DATA_LEN -                              \
       (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
       (uint32_t)sizeof(whMessageCrypto_Sha3Request)) /         \
      104u) *                                                   \
     104u)

#define WH_MESSAGE_CRYPTO_SHA3_512_MAX_INLINE_UPDATE_SZ         \
    (((WOLFHSM_CFG_COMM_DATA_LEN -                              \
       (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
       (uint32_t)sizeof(whMessageCrypto_Sha3Request)) /         \
      72u) *                                                    \
     72u)

/* Each enabled SHA3 variant must fit at least one block inline. Gated
 * per-variant (mirroring the dispatch table and cryptocb cases) so a build that
 * compiles out a variant isn't forced to size its comm buffer for it; SHA3-224
 * has the largest block (144) and sets the floor when enabled. Written in
 * additive form (like the DMA assert below) because the capacity macros above
 * subtract header sizes as unsigned values: on an undersized comm buffer they
 * wrap to a huge value and a `capacity >= block` check would falsely pass. */
#if defined(WOLFSSL_SHA3)
#ifndef WOLFSSL_NOSHA3_224
WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) +
                               (uint32_t)sizeof(whMessageCrypto_Sha3Request) +
                               144u <=
                           (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
                       "Comm buffer too small to fit a SHA3-224 block");
#endif
#ifndef WOLFSSL_NOSHA3_256
WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) +
                               (uint32_t)sizeof(whMessageCrypto_Sha3Request) +
                               136u <=
                           (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
                       "Comm buffer too small to fit a SHA3-256 block");
#endif
#ifndef WOLFSSL_NOSHA3_384
WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) +
                               (uint32_t)sizeof(whMessageCrypto_Sha3Request) +
                               104u <=
                           (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
                       "Comm buffer too small to fit a SHA3-384 block");
#endif
#ifndef WOLFSSL_NOSHA3_512
WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) +
                               (uint32_t)sizeof(whMessageCrypto_Sha3Request) +
                               72u <=
                           (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
                       "Comm buffer too small to fit a SHA3-512 block");
#endif
#endif /* WOLFSSL_SHA3 */

int wh_MessageCrypto_TranslateSha3State(uint16_t                         magic,
                                        const whMessageCrypto_Sha3State* src,
                                        whMessageCrypto_Sha3State*       dest);

int wh_MessageCrypto_TranslateSha3Request(
    uint16_t magic, const whMessageCrypto_Sha3Request* src,
    whMessageCrypto_Sha3Request* dest);

int wh_MessageCrypto_TranslateSha3Response(
    uint16_t magic, const whMessageCrypto_Sha3Response* src,
    whMessageCrypto_Sha3Response* dest);


/*
 * SHAKE
 */

/* SHAKE ops, set by the request's isLastBlock and outSz:
 *   isLastBlock=0, outSz=0: update with whole blocks
 *   isLastBlock=0, outSz>0: squeeze whole blocks, no input
 *   isLastBlock=1, outSz=0: absorb, pad the tail into the state
 *   isLastBlock=1, outSz>0: final, pad the tail and output outSz bytes */
typedef enum {
    WH_MESSAGE_CRYPTO_SHAKE_OP_UPDATE = 0,
    WH_MESSAGE_CRYPTO_SHAKE_OP_SQUEEZE,
    WH_MESSAGE_CRYPTO_SHAKE_OP_ABSORB,
    WH_MESSAGE_CRYPTO_SHAKE_OP_FINAL
} whMessageCrypto_ShakeOp;

/* SHAKE Request. Data follows: in[inSz] */
typedef struct {
    uint32_t                  isLastBlock;
    uint32_t                  inSz;
    uint32_t                  outSz;
    uint8_t                   WH_PAD[4];
    whMessageCrypto_Sha3State resumeState;
} whMessageCrypto_ShakeRequest;

/* SHAKE Response, same size as the request. Data follows: out[outSz] */
typedef struct {
    whMessageCrypto_Sha3State resumeState;
    uint32_t                  outSz;
    uint8_t                   WH_PAD[12];
} whMessageCrypto_ShakeResponse;

WH_UTILS_STATIC_ASSERT(sizeof(whMessageCrypto_ShakeResponse) ==
                           sizeof(whMessageCrypto_ShakeRequest),
                       "ShakeRequest and ShakeResponse must be the same size");

/* Per-variant max inline update sizes, in whole blocks */
#define WH_MESSAGE_CRYPTO_SHAKE128_MAX_INLINE_UPDATE_SZ         \
    (((WOLFHSM_CFG_COMM_DATA_LEN -                              \
       (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
       (uint32_t)sizeof(whMessageCrypto_ShakeRequest)) /        \
      168u) *                                                   \
     168u)

#define WH_MESSAGE_CRYPTO_SHAKE256_MAX_INLINE_UPDATE_SZ         \
    (((WOLFHSM_CFG_COMM_DATA_LEN -                              \
       (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
       (uint32_t)sizeof(whMessageCrypto_ShakeRequest)) /        \
      136u) *                                                   \
     136u)

/* Max output per response. Longer output takes an absorb and squeezes. */
#define WH_MESSAGE_CRYPTO_SHAKE_MAX_INLINE_OUTPUT_SZ           \
    (WOLFHSM_CFG_COMM_DATA_LEN -                               \
     (uint32_t)sizeof(whMessageCrypto_GenericResponseHeader) - \
     (uint32_t)sizeof(whMessageCrypto_ShakeResponse))

/* Each SHAKE variant must fit one block inline */
#ifdef WOLFSSL_SHAKE128
WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) +
                               (uint32_t)sizeof(whMessageCrypto_ShakeRequest) +
                               168u <=
                           (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
                       "Comm buffer too small to fit a SHAKE128 block");
#endif
#ifdef WOLFSSL_SHAKE256
WH_UTILS_STATIC_ASSERT((uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) +
                               (uint32_t)sizeof(whMessageCrypto_ShakeRequest) +
                               136u <=
                           (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
                       "Comm buffer too small to fit a SHAKE256 block");
#endif

int wh_MessageCrypto_TranslateShakeRequest(
    uint16_t magic, const whMessageCrypto_ShakeRequest* src,
    whMessageCrypto_ShakeRequest* dest);

int wh_MessageCrypto_TranslateShakeResponse(
    uint16_t magic, const whMessageCrypto_ShakeResponse* src,
    whMessageCrypto_ShakeResponse* dest);


/*
 * CMAC (AES)
 */

/* CMAC-AES intermediate state - non-sensitive fields only.
 * k1/k2 subkeys are NOT included as they are key-derived material.
 * Server re-derives them via wc_InitCmac_ex on each request. */
typedef struct {
    uint8_t  buffer[16]; /* AES_BLOCK_SIZE: partial block buffer */
    uint8_t  digest[16]; /* AES_BLOCK_SIZE: running CBC-MAC digest */
    uint32_t bufferSz;   /* bytes in partial block buffer */
    uint32_t totalSz;    /* total bytes processed */
} whMessageCrypto_CmacAesState;

/* CMAC-AES Request */
typedef struct {
    uint32_t outSz; /* output MAC size (0 if not finalizing) */
    uint32_t inSz;  /* input data size */
    uint32_t keySz; /* key size (0 if using keyId or already initialized) */
    uint16_t keyId; /* key ID for HSM-stored key */
    uint8_t  WH_PAD[2];
    whMessageCrypto_CmacAesState resumeState;
    /* Data follows:
     * uint8_t in[inSz]
     * uint8_t key[keySz]
     */
} whMessageCrypto_CmacAesRequest;

/* CMAC-AES Response */
typedef struct {
    whMessageCrypto_CmacAesState resumeState;
    uint32_t                     outSz; /* actual output MAC size */
    uint16_t                     keyId; /* key ID (ERASED for non-HSM) */
    uint8_t                      WH_PAD[2];
    /* Data follows:
     * uint8_t out[outSz]
     */
} whMessageCrypto_CmacAesResponse;

/* Maximum number of input bytes that wh_Client_CmacGenerateRequest can carry
 * inline in one message. Oneshot CMAC accepts arbitrary input length, so
 * this is NOT block-aligned. Conservatively reserves AES_256_KEY_SIZE (32)
 * bytes for the key. */
#define WH_MESSAGE_CRYPTO_CMAC_MAX_INLINE_GENERATE_SZ         \
    (WOLFHSM_CFG_COMM_DATA_LEN -                              \
     (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
     (uint32_t)sizeof(whMessageCrypto_CmacAesRequest) - 32u)

/* Max bytes per update with any key size. No alignment is required. */
#define WH_MESSAGE_CRYPTO_CMAC_MAX_INLINE_UPDATE_SZ \
    WH_MESSAGE_CRYPTO_CMAC_MAX_INLINE_GENERATE_SZ

int wh_MessageCrypto_TranslateCmacAesState(
    uint16_t magic, const whMessageCrypto_CmacAesState* src,
    whMessageCrypto_CmacAesState* dest);

int wh_MessageCrypto_TranslateCmacAesRequest(
    uint16_t magic, const whMessageCrypto_CmacAesRequest* src,
    whMessageCrypto_CmacAesRequest* dest);

int wh_MessageCrypto_TranslateCmacAesResponse(
    uint16_t magic, const whMessageCrypto_CmacAesResponse* src,
    whMessageCrypto_CmacAesResponse* dest);


/*
 * HMAC
 */

/* The whole message must be in one request. Streaming is not supported. */
typedef struct {
    uint32_t hashType; /* wolfCrypt hash type (WC_SHA256, etc.) */
    uint32_t inSz;
    uint32_t keySz; /* inline key size (0 if using keyId) */
    uint16_t keyId;
    uint8_t  WH_PAD[2];
    /* Data follows:
     * uint8_t in[inSz]
     * uint8_t key[keySz]
     */
} whMessageCrypto_HmacRequest;

typedef struct {
    uint32_t outSz; /* MAC size, the digest size of hashType */
    /* Data follows:
     * uint8_t out[outSz]
     */
} whMessageCrypto_HmacResponse;

/* The number of inline bytes that one HMAC request can hold. The message and
 * an inline key share them, so inSz + keySz must not be more than this. */
#define WH_MESSAGE_CRYPTO_HMAC_MAX_INLINE_GENERATE_SZ         \
    (WOLFHSM_CFG_COMM_DATA_LEN -                              \
     (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) - \
     (uint32_t)sizeof(whMessageCrypto_HmacRequest))

int wh_MessageCrypto_TranslateHmacRequest(
    uint16_t magic, const whMessageCrypto_HmacRequest* src,
    whMessageCrypto_HmacRequest* dest);

int wh_MessageCrypto_TranslateHmacResponse(
    uint16_t magic, const whMessageCrypto_HmacResponse* src,
    whMessageCrypto_HmacResponse* dest);


/*
 * ML-DSA
 */

/* ML-DSA Key Generation Request */
typedef struct {
    uint32_t sz;
    uint32_t level;
    uint32_t keyId;
    uint32_t flags;
    uint32_t access;
    uint8_t  label[WH_NVM_LABEL_LEN];
} whMessageCrypto_MlDsaKeyGenRequest;

/* ML-DSA Key Generation Response */
typedef struct {
    uint32_t keyId;
    uint32_t len;
    /* Data follows:
     * uint8_t out[len];
     */
} whMessageCrypto_MlDsaKeyGenResponse;

int wh_MessageCrypto_TranslateMlDsaKeyGenRequest(
    uint16_t magic, const whMessageCrypto_MlDsaKeyGenRequest* src,
    whMessageCrypto_MlDsaKeyGenRequest* dest);

int wh_MessageCrypto_TranslateMlDsaKeyGenResponse(
    uint16_t magic, const whMessageCrypto_MlDsaKeyGenResponse* src,
    whMessageCrypto_MlDsaKeyGenResponse* dest);

/* ML-DSA Sign Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_MLDSA_SIGN_OPTIONS_EVICT (1 << 0)
    uint32_t level;
    uint32_t keyId;
    uint32_t sz;
    uint32_t contextSz;   /* FIPS 204 context length (0-255) */
    uint32_t preHashType;  /* enum wc_HashType, 0 for pure ML-DSA */
    /* Data follows:
     * uint8_t in[sz];
     * uint8_t context[contextSz];
     */
} whMessageCrypto_MlDsaSignRequest;

/* ML-DSA Sign Response */
typedef struct {
    uint32_t sz;
    uint8_t  WH_PAD[4];
    /* Data follows:
     * uint8_t out[sz];
     */
} whMessageCrypto_MlDsaSignResponse;

int wh_MessageCrypto_TranslateMlDsaSignRequest(
    uint16_t magic, const whMessageCrypto_MlDsaSignRequest* src,
    whMessageCrypto_MlDsaSignRequest* dest);

int wh_MessageCrypto_TranslateMlDsaSignResponse(
    uint16_t magic, const whMessageCrypto_MlDsaSignResponse* src,
    whMessageCrypto_MlDsaSignResponse* dest);

/* ML-DSA Verify Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_MLDSA_VERIFY_OPTIONS_EVICT (1 << 0)
#define WH_MESSAGE_CRYPTO_MLDSA_VERIFY_OPTIONS_EXPORTPUB (1 << 1)
    uint32_t level;
    uint32_t keyId;
    uint32_t sigSz;
    uint32_t hashSz;
    uint32_t contextSz;   /* FIPS 204 context length (0-255) */
    uint32_t preHashType;  /* enum wc_HashType, 0 for pure ML-DSA */
    uint8_t  WH_PAD[4];
    /* Data follows:
     * uint8_t sig[sigSz];
     * uint8_t hash[hashSz];
     * uint8_t context[contextSz];
     */
} whMessageCrypto_MlDsaVerifyRequest;

/* ML-DSA Verify Response */
typedef struct {
    uint32_t res;
    uint8_t  WH_PAD[4];
} whMessageCrypto_MlDsaVerifyResponse;

int wh_MessageCrypto_TranslateMlDsaVerifyRequest(
    uint16_t magic, const whMessageCrypto_MlDsaVerifyRequest* src,
    whMessageCrypto_MlDsaVerifyRequest* dest);

int wh_MessageCrypto_TranslateMlDsaVerifyResponse(
    uint16_t magic, const whMessageCrypto_MlDsaVerifyResponse* src,
    whMessageCrypto_MlDsaVerifyResponse* dest);


/*
 * SLH-DSA
 */

/* SLH-DSA Key Generation Request */
typedef struct {
    uint32_t sz;
    uint32_t param; /* enum SlhDsaParam parameter set */
    uint32_t keyId;
    uint32_t flags;
    uint32_t access;
    uint32_t seedSz; /* 0 for random keygen, else SK.seed||SK.prf||PK.seed */
    uint8_t  label[WH_NVM_LABEL_LEN];
    /* Data follows:
     * uint8_t seed[seedSz];
     */
} whMessageCrypto_SlhDsaKeyGenRequest;

/* SLH-DSA Key Generation Response */
typedef struct {
    uint32_t keyId;
    uint32_t len;
    /* Data follows:
     * uint8_t out[len];
     */
} whMessageCrypto_SlhDsaKeyGenResponse;

int wh_MessageCrypto_TranslateSlhDsaKeyGenRequest(
    uint16_t magic, const whMessageCrypto_SlhDsaKeyGenRequest* src,
    whMessageCrypto_SlhDsaKeyGenRequest* dest);

int wh_MessageCrypto_TranslateSlhDsaKeyGenResponse(
    uint16_t magic, const whMessageCrypto_SlhDsaKeyGenResponse* src,
    whMessageCrypto_SlhDsaKeyGenResponse* dest);

/* SLH-DSA Sign Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_SLHDSA_SIGN_OPTIONS_EVICT (1 << 0)
/* Input is a caller-built M', so context and pre-hash do not apply */
#define WH_MESSAGE_CRYPTO_SLHDSA_SIGN_OPTIONS_MPRIME (1 << 1)
/* Caller asked for a hedged signature; the server supplies the randomizer */
#define WH_MESSAGE_CRYPTO_SLHDSA_SIGN_OPTIONS_RANDOMIZED (1 << 2)
    uint32_t param;
    uint32_t keyId;
    uint32_t sz;
    uint32_t contextSz;   /* FIPS 205 context length (0-255) */
    uint32_t preHashType; /* enum wc_HashType, 0 for pure SLH-DSA */
    uint32_t addRndSz;    /* Caller-supplied randomizer length, 0 if none */
    uint8_t  WH_PAD[4];
    /* Data follows:
     * uint8_t in[sz];
     * uint8_t context[contextSz];
     * uint8_t addRnd[addRndSz];
     */
} whMessageCrypto_SlhDsaSignRequest;

/* SLH-DSA Sign Response */
typedef struct {
    uint32_t sz;
    uint8_t  WH_PAD[4];
    /* Data follows:
     * uint8_t out[sz];
     */
} whMessageCrypto_SlhDsaSignResponse;

int wh_MessageCrypto_TranslateSlhDsaSignRequest(
    uint16_t magic, const whMessageCrypto_SlhDsaSignRequest* src,
    whMessageCrypto_SlhDsaSignRequest* dest);

int wh_MessageCrypto_TranslateSlhDsaSignResponse(
    uint16_t magic, const whMessageCrypto_SlhDsaSignResponse* src,
    whMessageCrypto_SlhDsaSignResponse* dest);

/* SLH-DSA Verify Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_SLHDSA_VERIFY_OPTIONS_EVICT (1 << 0)
/* Message is a caller-built M', so context and pre-hash do not apply */
#define WH_MESSAGE_CRYPTO_SLHDSA_VERIFY_OPTIONS_MPRIME (1 << 2)
    uint32_t param;
    uint32_t keyId;
    uint32_t sigSz;
    uint32_t hashSz;
    uint32_t contextSz;   /* FIPS 205 context length (0-255) */
    uint32_t preHashType; /* enum wc_HashType, 0 for pure SLH-DSA */
    uint8_t  WH_PAD[4];
    /* Data follows:
     * uint8_t sig[sigSz];
     * uint8_t hash[hashSz];
     * uint8_t context[contextSz];
     */
} whMessageCrypto_SlhDsaVerifyRequest;

/* SLH-DSA Verify Response */
typedef struct {
    uint32_t res;
    uint8_t  WH_PAD[4];
} whMessageCrypto_SlhDsaVerifyResponse;

int wh_MessageCrypto_TranslateSlhDsaVerifyRequest(
    uint16_t magic, const whMessageCrypto_SlhDsaVerifyRequest* src,
    whMessageCrypto_SlhDsaVerifyRequest* dest);

int wh_MessageCrypto_TranslateSlhDsaVerifyResponse(
    uint16_t magic, const whMessageCrypto_SlhDsaVerifyResponse* src,
    whMessageCrypto_SlhDsaVerifyResponse* dest);

/* SLH-DSA Check Private Key Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_SLHDSA_CHECKPRIVKEY_OPTIONS_EVICT (1 << 0)
    uint32_t param;
    uint32_t keyId;
    uint32_t pubSz; /* PK.seed||PK.root, 2n bytes */
    /* Data follows:
     * uint8_t pub[pubSz];
     */
} whMessageCrypto_SlhDsaCheckPrivKeyRequest;

/* SLH-DSA Check Private Key Response */
typedef struct {
    int32_t res;
    uint8_t WH_PAD[4];
} whMessageCrypto_SlhDsaCheckPrivKeyResponse;

int wh_MessageCrypto_TranslateSlhDsaCheckPrivKeyRequest(
    uint16_t magic, const whMessageCrypto_SlhDsaCheckPrivKeyRequest* src,
    whMessageCrypto_SlhDsaCheckPrivKeyRequest* dest);

int wh_MessageCrypto_TranslateSlhDsaCheckPrivKeyResponse(
    uint16_t magic, const whMessageCrypto_SlhDsaCheckPrivKeyResponse* src,
    whMessageCrypto_SlhDsaCheckPrivKeyResponse* dest);

/*
 * ML-KEM
 */

/* ML-KEM Key Generation Request */
typedef struct {
    uint32_t level;
    uint32_t keyId;
    uint32_t flags;
    uint32_t access;
    uint8_t  label[WH_NVM_LABEL_LEN];
} whMessageCrypto_MlKemKeyGenRequest;

/* ML-KEM Key Generation Response */
typedef struct {
    uint32_t keyId;
    uint32_t len;
    /* Data follows:
     * uint8_t out[len];
     */
} whMessageCrypto_MlKemKeyGenResponse;

int wh_MessageCrypto_TranslateMlKemKeyGenRequest(
    uint16_t magic, const whMessageCrypto_MlKemKeyGenRequest* src,
    whMessageCrypto_MlKemKeyGenRequest* dest);

int wh_MessageCrypto_TranslateMlKemKeyGenResponse(
    uint16_t magic, const whMessageCrypto_MlKemKeyGenResponse* src,
    whMessageCrypto_MlKemKeyGenResponse* dest);

/* ML-KEM Encapsulation Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_MLKEM_ENCAPS_OPTIONS_EVICT (1 << 0)
    uint32_t level;
    uint32_t keyId;
    uint8_t  WH_PAD[4];
} whMessageCrypto_MlKemEncapsRequest;

/* ML-KEM Encapsulation Response */
typedef struct {
    uint32_t ctSz;
    uint32_t ssSz;
    /* Data follows:
     * uint8_t ct[ctSz];
     * uint8_t ss[ssSz];
     */
} whMessageCrypto_MlKemEncapsResponse;

int wh_MessageCrypto_TranslateMlKemEncapsRequest(
    uint16_t magic, const whMessageCrypto_MlKemEncapsRequest* src,
    whMessageCrypto_MlKemEncapsRequest* dest);

int wh_MessageCrypto_TranslateMlKemEncapsResponse(
    uint16_t magic, const whMessageCrypto_MlKemEncapsResponse* src,
    whMessageCrypto_MlKemEncapsResponse* dest);

/* ML-KEM Decapsulation Request */
typedef struct {
    uint32_t options;
#define WH_MESSAGE_CRYPTO_MLKEM_DECAPS_OPTIONS_EVICT (1 << 0)
    uint32_t level;
    uint32_t keyId;
    uint32_t ctSz;
    /* Data follows:
     * uint8_t ct[ctSz];
     */
} whMessageCrypto_MlKemDecapsRequest;

/* ML-KEM Decapsulation Response */
typedef struct {
    uint32_t ssSz;
    uint8_t  WH_PAD[4];
    /* Data follows:
     * uint8_t ss[ssSz];
     */
} whMessageCrypto_MlKemDecapsResponse;

int wh_MessageCrypto_TranslateMlKemDecapsRequest(
    uint16_t magic, const whMessageCrypto_MlKemDecapsRequest* src,
    whMessageCrypto_MlKemDecapsRequest* dest);

int wh_MessageCrypto_TranslateMlKemDecapsResponse(
    uint16_t magic, const whMessageCrypto_MlKemDecapsResponse* src,
    whMessageCrypto_MlKemDecapsResponse* dest);


/*
 * DMA-based crypto messages
 */

/* DMA buffer structure */
typedef struct {
    uint64_t addr;
    uint64_t sz;
} whMessageCrypto_DmaBuffer;

/* DMA address status structure */
typedef struct {
    /* If packet->rc == WH_ERROR_ACCESS, this field will contain the offending
     * address/size pair. Invalid otherwise. */
    whMessageCrypto_DmaBuffer badAddr;
} whMessageCrypto_DmaAddrStatus;


/* SHA256/SHA224 DMA Request - state is passed inline (not via DMA) for
 * cross-architecture safety. Only input data goes via DMA.
 *
 * Wire layout in the comm buffer:
 *   whMessageCrypto_GenericRequestHeader
 *   whMessageCrypto_Sha256DmaRequest
 *   uint8_t in[inSz]   (inline trailing data: assembled first block from
 *                        partial buffer, or partial tail on Final)
 *
 * Non-final: DMA input must be whole blocks. inSz is 0 or BLOCK_SIZE
 *   (assembled first block from client partial-block buffer).
 * Final: inSz = buffLen (0..BLOCK_SIZE-1), no DMA input. */
typedef struct {
    struct {
        uint32_t hiLen;
        uint32_t loLen;
        uint8_t  hash[32]; /* WC_SHA256_DIGEST_SIZE */
    } resumeState;
    whMessageCrypto_DmaBuffer input; /* DMA whole blocks (Update only) */
    uint32_t                  isLastBlock;
    uint32_t                  inSz; /* inline trailing data size */
} whMessageCrypto_Sha256DmaRequest;

/* SHA512/SHA384 DMA Request */
typedef struct {
    struct {
        uint32_t hiLen;
        uint32_t loLen;
        uint8_t  hash[64]; /* WC_SHA512_DIGEST_SIZE */
        uint32_t hashType;
        uint8_t  WH_PAD[4];
    } resumeState;
    whMessageCrypto_DmaBuffer input;
    uint32_t                  isLastBlock;
    uint32_t                  inSz;
} whMessageCrypto_Sha512DmaRequest;

/* SHA2 DMA Response - carries updated state or final hash inline.
 * Fields ordered by size (8-byte-aligned struct first) to keep padding
 * trailing. */
typedef struct {
    whMessageCrypto_DmaAddrStatus
             dmaAddrStatus; /* 8-byte aligned, place first */
    uint8_t  hash[64];      /* big enough for all SHA2 variants */
    uint32_t hiLen;
    uint32_t loLen;
    uint32_t hashType;
    uint8_t  WH_PAD[4];
} whMessageCrypto_Sha2DmaResponse;

/* SHA2 DMA translation functions */
int wh_MessageCrypto_TranslateSha256DmaRequest(
    uint16_t magic, const whMessageCrypto_Sha256DmaRequest* src,
    whMessageCrypto_Sha256DmaRequest* dest);

int wh_MessageCrypto_TranslateSha512DmaRequest(
    uint16_t magic, const whMessageCrypto_Sha512DmaRequest* src,
    whMessageCrypto_Sha512DmaRequest* dest);

int wh_MessageCrypto_TranslateSha2DmaResponse(
    uint16_t magic, const whMessageCrypto_Sha2DmaResponse* src,
    whMessageCrypto_Sha2DmaResponse* dest);

/* SHA3 DMA Request - state is passed inline (not via DMA) for
 * cross-architecture safety. Only whole-block input data goes via DMA.
 * Variant is conveyed in the generic request header's algoType field.
 *
 * Wire layout in the comm buffer:
 *   whMessageCrypto_GenericRequestHeader
 *   whMessageCrypto_Sha3DmaRequest
 *   uint8_t in[inSz]   (inline trailing data: assembled first block from
 *                        partial buffer, or partial tail on Final)
 *
 * Non-final: DMA input must be whole blocks. inSz is 0 or BLOCK_SIZE
 *   (assembled first block from client partial buffer).
 * Final: inSz is 0..(BLOCK_SIZE-1), no DMA input.
 */
typedef struct {
    whMessageCrypto_DmaBuffer input;
    uint32_t                  isLastBlock;
    uint32_t                  inSz;
    whMessageCrypto_Sha3State resumeState;
} whMessageCrypto_Sha3DmaRequest;

/* SHA3 DMA Response - carries updated state or final hash inline */
typedef struct {
    whMessageCrypto_Sha3State     resumeState;
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint8_t                       hash[64]; /* WC_SHA3_512_DIGEST_SIZE */
} whMessageCrypto_Sha3DmaResponse;

/* Largest block among the *enabled* SHA3 variants; bounds the single assembled
 * block the DMA path copies inline. Tracks the per-variant gating above so
 * disabling SHA3-224 doesn't keep its 144-byte requirement. Left undefined when
 * every variant is disabled, which drops the DMA assert below. */
#if defined(WOLFSSL_SHA3)
#ifndef WOLFSSL_NOSHA3_224
#define WH_MESSAGE_CRYPTO_SHA3_MAX_BLOCK_SZ 144u
#elif !defined(WOLFSSL_NOSHA3_256)
#define WH_MESSAGE_CRYPTO_SHA3_MAX_BLOCK_SZ 136u
#elif !defined(WOLFSSL_NOSHA3_384)
#define WH_MESSAGE_CRYPTO_SHA3_MAX_BLOCK_SZ 104u
#elif !defined(WOLFSSL_NOSHA3_512)
#define WH_MESSAGE_CRYPTO_SHA3_MAX_BLOCK_SZ 72u
#endif
#endif /* WOLFSSL_SHA3 */

#if defined(WOLFHSM_CFG_DMA) && defined(WH_MESSAGE_CRYPTO_SHA3_MAX_BLOCK_SZ)
/* The DMA update/final paths copy one assembled block inline immediately after
 * the (larger) Sha3DmaRequest header, before wh_Client_SendRequest can reject
 * an oversized message. The non-DMA asserts above bound only
 * sizeof(Sha3Request), so the DMA wire size needs its own bound. The largest
 * inline copy is one full block of the largest enabled variant. */
WH_UTILS_STATIC_ASSERT(
    (uint32_t)sizeof(whMessageCrypto_GenericRequestHeader) +
            (uint32_t)sizeof(whMessageCrypto_Sha3DmaRequest) +
            WH_MESSAGE_CRYPTO_SHA3_MAX_BLOCK_SZ <=
        (uint32_t)WOLFHSM_CFG_COMM_DATA_LEN,
    "Comm buffer too small for a SHA3 DMA block");
#endif /* WOLFHSM_CFG_DMA && WH_MESSAGE_CRYPTO_SHA3_MAX_BLOCK_SZ */

int wh_MessageCrypto_TranslateSha3DmaRequest(
    uint16_t magic, const whMessageCrypto_Sha3DmaRequest* src,
    whMessageCrypto_Sha3DmaRequest* dest);

int wh_MessageCrypto_TranslateSha3DmaResponse(
    uint16_t magic, const whMessageCrypto_Sha3DmaResponse* src,
    whMessageCrypto_Sha3DmaResponse* dest);

/* CMAC-AES DMA Request - state, key, and output are passed inline in the
 * message for cross-architecture safety. Input may be carried via DMA
 * (input.sz bytes, whole-block aligned) AND/OR inline (inlineInSz bytes) —
 * when both are present the inline portion is logically processed BEFORE the
 * DMA portion. The assembled first block from the client's partial-block
 * buffer goes inline; the bulk of whole-block input goes via DMA. On Final
 * the tail (0..AES_BLOCK_SIZE-1 bytes) goes inline with input.sz = 0.
 *
 * Wire layout in the comm buffer:
 *   whMessageCrypto_GenericRequestHeader
 *   whMessageCrypto_CmacAesDmaRequest
 *   uint8_t in[inlineInSz]
 *   uint8_t key[keySz]
 */
typedef struct {
    whMessageCrypto_CmacAesState resumeState; /* portable CMAC state */
    whMessageCrypto_DmaBuffer    input;       /* Whole-block DMA input */
    uint32_t outSz;      /* output MAC size (0 = not finalizing) */
    uint32_t keySz;      /* inline key size (0 = use keyId) */
    uint32_t inlineInSz; /* inline trailing input size (assembled first
                          * block on Update, partial tail on Final, 0 on
                          * oneshot Generate) */
    uint16_t keyId;      /* HSM key ID */
    uint8_t  WH_PAD[2];
    /* Trailing data: uint8_t in[inlineInSz]; uint8_t key[keySz]; */
} whMessageCrypto_CmacAesDmaRequest;

/* CMAC-AES DMA Response - state and output MAC returned inline */
typedef struct {
    whMessageCrypto_CmacAesState  resumeState; /* portable CMAC state */
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz; /* actual output MAC size */
    uint16_t                      keyId;
    uint8_t                       WH_PAD[2];
    /* Trailing data: uint8_t out[outSz] (max AES_BLOCK_SIZE = 16 bytes) */
} whMessageCrypto_CmacAesDmaResponse;

/* CMAC-AES DMA translation functions */
int wh_MessageCrypto_TranslateCmacAesDmaRequest(
    uint16_t magic, const whMessageCrypto_CmacAesDmaRequest* src,
    whMessageCrypto_CmacAesDmaRequest* dest);

int wh_MessageCrypto_TranslateCmacAesDmaResponse(
    uint16_t magic, const whMessageCrypto_CmacAesDmaResponse* src,
    whMessageCrypto_CmacAesDmaResponse* dest);

/* Only the message goes by DMA. The key and the MAC are inline.
 *
 * Wire layout in the comm buffer:
 *   whMessageCrypto_GenericRequestHeader
 *   whMessageCrypto_HmacDmaRequest
 *   uint8_t key[keySz]
 */
typedef struct {
    whMessageCrypto_DmaBuffer input;    /* message */
    uint32_t                  hashType; /* wolfCrypt hash type */
    uint32_t                  keySz;    /* inline key size (0 = use keyId) */
    uint16_t                  keyId;
    uint8_t                   WH_PAD[6];
} whMessageCrypto_HmacDmaRequest;

typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz;
    uint8_t                       WH_PAD[4];
    /* Data follows:
     * uint8_t out[outSz]
     */
} whMessageCrypto_HmacDmaResponse;

int wh_MessageCrypto_TranslateHmacDmaRequest(
    uint16_t magic, const whMessageCrypto_HmacDmaRequest* src,
    whMessageCrypto_HmacDmaRequest* dest);

int wh_MessageCrypto_TranslateHmacDmaResponse(
    uint16_t magic, const whMessageCrypto_HmacDmaResponse* src,
    whMessageCrypto_HmacDmaResponse* dest);

/* AES-ECB DMA Request - only input and output data go via DMA. Key is
 * passed inline. */
typedef struct {
    whMessageCrypto_DmaBuffer input;     /* Input buffer */
    whMessageCrypto_DmaBuffer output;    /* Output buffer */
    uint32_t                  enc;       /* 1 for encrypt, 0 for decrypt */
    uint32_t                  keyId;
    uint32_t                  keySz;     /* inline key size (0 = use keyId) */
    uint8_t                   WH_PAD[4]; /* Pad to 8-byte alignment */
    /* Trailing data: uint8_t key[keySz] */
} whMessageCrypto_AesEcbDmaRequest;

/* AES-ECB DMA Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz;
    uint8_t WH_PAD[4]; /* Round struct to 8-byte alignment */
} whMessageCrypto_AesEcbDmaResponse;

/* AES-ECB DMA translation functions */
int wh_MessageCrypto_TranslateAesEcbDmaRequest(
    uint16_t magic, const whMessageCrypto_AesEcbDmaRequest* src,
    whMessageCrypto_AesEcbDmaRequest* dest);

int wh_MessageCrypto_TranslateAesEcbDmaResponse(
    uint16_t magic, const whMessageCrypto_AesEcbDmaResponse* src,
    whMessageCrypto_AesEcbDmaResponse* dest);

/* AES-CBC DMA Request - only input and output data go via DMA. Key and IV
 * are passed inline. */
typedef struct {
    whMessageCrypto_DmaBuffer input;    /* Input buffer */
    whMessageCrypto_DmaBuffer output;   /* Output buffer */
    uint32_t                  enc;      /* 1 for encrypt, 0 for decrypt */
    uint32_t                  keyId;
    uint32_t                  keySz;    /* inline key size (0 = use keyId) */
    uint8_t                   WH_PAD[4]; /* Pad to 8-byte alignment */
    /* Trailing data:
     *     uint8_t iv[AES_IV_SIZE]
     *     uint8_t key[keySz]
     */
} whMessageCrypto_AesCbcDmaRequest;

/* AES-CBC DMA Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz;
    uint8_t WH_PAD[4]; /* Round struct to 8-byte alignment */
    /* Trailing data: uint8_t iv[AES_IV_SIZE] */
} whMessageCrypto_AesCbcDmaResponse;

/* AES-CBC DMA translation functions */
int wh_MessageCrypto_TranslateAesCbcDmaRequest(
    uint16_t magic, const whMessageCrypto_AesCbcDmaRequest* src,
    whMessageCrypto_AesCbcDmaRequest* dest);

int wh_MessageCrypto_TranslateAesCbcDmaResponse(
    uint16_t magic, const whMessageCrypto_AesCbcDmaResponse* src,
    whMessageCrypto_AesCbcDmaResponse* dest);

/* AES-CTR DMA Request */
typedef struct {
    whMessageCrypto_DmaBuffer input;    /* Input buffer */
    whMessageCrypto_DmaBuffer output;   /* Output buffer */
    uint32_t                  left;     /* unused bytes left from last call */
    uint32_t                  keyId;
    uint32_t                  keySz;    /* inline key size (0 = use keyId) */
    uint8_t                   WH_PAD[4]; /* Pad to 8-byte alignment */
    /* Trailing data:
     *     uint8_t iv[AES_IV_SIZE]
     *     uint8_t tmp[AES_BLOCK_SIZE]
     *     uint8_t key[keySz]
     */
} whMessageCrypto_AesCtrDmaRequest;

/* AES-CTR DMA Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz;
    uint32_t                      left;     /* unused bytes left from last call */
    /* Trailing data:
     *    uint8_t iv[AES_IV_SIZE]
     *    uint8_t tmp[AES_BLOCK_SIZE] */
} whMessageCrypto_AesCtrDmaResponse;

/* AES-CTR DMA translation functions */
int wh_MessageCrypto_TranslateAesCtrDmaRequest(
    uint16_t magic, const whMessageCrypto_AesCtrDmaRequest* src,
    whMessageCrypto_AesCtrDmaRequest* dest);

int wh_MessageCrypto_TranslateAesCtrDmaResponse(
    uint16_t magic, const whMessageCrypto_AesCtrDmaResponse* src,
    whMessageCrypto_AesCtrDmaResponse* dest);

/* AES-GCM DMA Request */
typedef struct {
    whMessageCrypto_DmaBuffer input;     /* Input buffer */
    whMessageCrypto_DmaBuffer output;    /* Output buffer */
    whMessageCrypto_DmaBuffer aad;       /* AAD buffer */
    uint32_t                  enc;       /* 1 for encrypt, 0 for decrypt */
    uint32_t                  keyId;
    uint32_t                  keySz;     /* inline key size (0 = use keyId) */
    uint32_t                  ivSz;      /* Size of IV */
    uint32_t                  authTagSz; /* Size of auth tag */
    uint8_t                   WH_PAD[4]; /* Pad to 8-byte alignment */
    /* Trailing data:
     *     uint8_t iv[ivSz]
     *     uint8_t authTag[authTagSz]
     *     uint8_t key[keySz]
     *     uint8_t aad[aad.sz]         only when aad.addr == 0
     */
} whMessageCrypto_AesGcmDmaRequest;

/* AES-GCM DMA Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz;
    uint32_t                      authTagSz; /* Size of auth tag */
    /* Trailing data: uint8_t authTag[authTagSz] */
} whMessageCrypto_AesGcmDmaResponse;

/* AES-GCM DMA translation functions */
int wh_MessageCrypto_TranslateAesGcmDmaRequest(
    uint16_t magic, const whMessageCrypto_AesGcmDmaRequest* src,
    whMessageCrypto_AesGcmDmaRequest* dest);

int wh_MessageCrypto_TranslateAesGcmDmaResponse(
    uint16_t magic, const whMessageCrypto_AesGcmDmaResponse* src,
    whMessageCrypto_AesGcmDmaResponse* dest);

/* SM4-ECB DMA Request - only the bulk data moves by DMA. The key travels
 * inline because it is at most 16 bytes, and keySz of 0 means use keyId. */
typedef struct {
    whMessageCrypto_DmaBuffer input;
    whMessageCrypto_DmaBuffer output;
    uint32_t                  enc;
    uint32_t                  keyId;
    uint32_t                  keySz;
    uint8_t                   WH_PAD[4];
    /* Trailing data: uint8_t key[keySz] */
} whMessageCrypto_Sm4EcbDmaRequest;

/* SM4-ECB DMA Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz;
    uint8_t                       WH_PAD[4];
} whMessageCrypto_Sm4EcbDmaResponse;

int wh_MessageCrypto_TranslateSm4EcbDmaRequest(
    uint16_t magic, const whMessageCrypto_Sm4EcbDmaRequest* src,
    whMessageCrypto_Sm4EcbDmaRequest* dest);

int wh_MessageCrypto_TranslateSm4EcbDmaResponse(
    uint16_t magic, const whMessageCrypto_Sm4EcbDmaResponse* src,
    whMessageCrypto_Sm4EcbDmaResponse* dest);

/* SM4-CBC DMA Request */
typedef struct {
    whMessageCrypto_DmaBuffer input;
    whMessageCrypto_DmaBuffer output;
    uint32_t                  enc;
    uint32_t                  keyId;
    uint32_t                  keySz;
    uint8_t                   WH_PAD[4];
    /* Trailing data:
     *     uint8_t iv[SM4_IV_SIZE]
     *     uint8_t key[keySz]
     */
} whMessageCrypto_Sm4CbcDmaRequest;

/* SM4-CBC DMA Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz;
    uint8_t                       WH_PAD[4];
    /* Trailing data: uint8_t iv[SM4_IV_SIZE] */
} whMessageCrypto_Sm4CbcDmaResponse;

int wh_MessageCrypto_TranslateSm4CbcDmaRequest(
    uint16_t magic, const whMessageCrypto_Sm4CbcDmaRequest* src,
    whMessageCrypto_Sm4CbcDmaRequest* dest);

int wh_MessageCrypto_TranslateSm4CbcDmaResponse(
    uint16_t magic, const whMessageCrypto_Sm4CbcDmaResponse* src,
    whMessageCrypto_Sm4CbcDmaResponse* dest);

/* SM4-CTR DMA Request. No direction field, and the leftover keystream state
 * rides along so a split stream resumes exactly, as in the non-DMA form. */
typedef struct {
    whMessageCrypto_DmaBuffer input;
    whMessageCrypto_DmaBuffer output;
    uint32_t                  unused;
    uint32_t                  keyId;
    uint32_t                  keySz;
    uint8_t                   WH_PAD[4];
    /* Trailing data:
     *     uint8_t iv[SM4_IV_SIZE]
     *     uint8_t tmp[SM4_BLOCK_SIZE]
     *     uint8_t key[keySz]
     */
} whMessageCrypto_Sm4CtrDmaRequest;

/* SM4-CTR DMA Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz;
    uint32_t                      unused;
    /* Trailing data:
     *     uint8_t iv[SM4_IV_SIZE]
     *     uint8_t tmp[SM4_BLOCK_SIZE]
     */
} whMessageCrypto_Sm4CtrDmaResponse;

int wh_MessageCrypto_TranslateSm4CtrDmaRequest(
    uint16_t magic, const whMessageCrypto_Sm4CtrDmaRequest* src,
    whMessageCrypto_Sm4CtrDmaRequest* dest);

int wh_MessageCrypto_TranslateSm4CtrDmaResponse(
    uint16_t magic, const whMessageCrypto_Sm4CtrDmaResponse* src,
    whMessageCrypto_Sm4CtrDmaResponse* dest);

/* SM4 authenticated cipher DMA request, shared by GCM and CCM. The AAD moves
 * by DMA alongside the payload; the nonce and tag stay inline because both
 * are small and the tag has to come back in the response. */
typedef struct {
    whMessageCrypto_DmaBuffer input;
    whMessageCrypto_DmaBuffer output;
    whMessageCrypto_DmaBuffer aad;
    uint32_t                  enc;
    uint32_t                  keyId;
    uint32_t                  keySz;
    uint32_t                  ivSz;
    uint32_t                  authTagSz;
    uint8_t                   WH_PAD[4];
    /* Trailing data:
     *     uint8_t iv[ivSz]
     *     uint8_t authTag[authTagSz]
     *     uint8_t key[keySz]
     */
} whMessageCrypto_Sm4AuthDmaRequest;

/* SM4 authenticated cipher DMA response, shared by GCM and CCM */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      outSz;
    uint32_t                      authTagSz;
    /* Trailing data: uint8_t authTag[authTagSz] */
} whMessageCrypto_Sm4AuthDmaResponse;

int wh_MessageCrypto_TranslateSm4AuthDmaRequest(
    uint16_t magic, const whMessageCrypto_Sm4AuthDmaRequest* src,
    whMessageCrypto_Sm4AuthDmaRequest* dest);

int wh_MessageCrypto_TranslateSm4AuthDmaResponse(
    uint16_t magic, const whMessageCrypto_Sm4AuthDmaResponse* src,
    whMessageCrypto_Sm4AuthDmaResponse* dest);

/* ML-DSA DMA Key Generation Request */
typedef struct {
    whMessageCrypto_DmaBuffer key;
    uint32_t                  level;
    uint32_t                  flags;
    uint32_t                  keyId;
    uint32_t                  access; /* Key access permissions */
    uint32_t                  labelSize;
    uint8_t                   label[WH_NVM_LABEL_LEN];
    uint8_t WH_PAD2[4]; /* Final padding for 8-byte alignment */
} whMessageCrypto_MlDsaKeyGenDmaRequest;

/* ML-DSA DMA Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      keyId;   /* Assigned key ID */
    uint32_t                      keySize; /* Actual size of generated key */
} whMessageCrypto_MlDsaKeyGenDmaResponse;

/* ML-DSA DMA Sign Request */
typedef struct {
    whMessageCrypto_DmaBuffer msg;         /* Message buffer */
    whMessageCrypto_DmaBuffer sig;         /* Signature buffer */
    uint32_t                  options;     /* Same options as non-DMA version */
    uint32_t                  level;       /* ML-DSA security level */
    uint32_t                  keyId;       /* Key ID to use for signing */
    uint32_t                  contextSz;   /* FIPS 204 context length (0-255) */
    uint32_t                  preHashType;  /* enum wc_HashType */
    uint8_t                   WH_PAD[4];   /* Pad to 8-byte alignment */
    /* Data follows:
     * uint8_t context[contextSz];
     */
} whMessageCrypto_MlDsaSignDmaRequest;

/* ML-DSA DMA Sign Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      sigLen;    /* Actual signature length */
    uint8_t                       WH_PAD[4]; /* Pad to 8-byte alignment */
} whMessageCrypto_MlDsaSignDmaResponse;

/* ML-DSA DMA Verify Request */
typedef struct {
    whMessageCrypto_DmaBuffer sig;         /* Signature buffer */
    whMessageCrypto_DmaBuffer msg;         /* Message buffer */
    uint32_t                  options;     /* Same options as non-DMA version */
    uint32_t                  level;       /* ML-DSA security level */
    uint32_t                  keyId;       /* Key ID to use for verification */
    uint32_t                  contextSz;   /* FIPS 204 context length (0-255) */
    uint32_t                  preHashType;  /* enum wc_HashType */
    uint8_t                   WH_PAD[4];   /* Pad to 8-byte alignment */
    /* Data follows:
     * uint8_t context[contextSz];
     */
} whMessageCrypto_MlDsaVerifyDmaRequest;

/* ML-DSA DMA Verify Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    int32_t                       verifyResult; /* Result of verification */
    uint8_t                       WH_PAD[4];    /* Pad to 8-byte alignment */
} whMessageCrypto_MlDsaVerifyDmaResponse;

/* ML-DSA DMA translation functions */
int wh_MessageCrypto_TranslateMlDsaKeyGenDmaRequest(
    uint16_t magic, const whMessageCrypto_MlDsaKeyGenDmaRequest* src,
    whMessageCrypto_MlDsaKeyGenDmaRequest* dest);

int wh_MessageCrypto_TranslateMlDsaKeyGenDmaResponse(
    uint16_t magic, const whMessageCrypto_MlDsaKeyGenDmaResponse* src,
    whMessageCrypto_MlDsaKeyGenDmaResponse* dest);

int wh_MessageCrypto_TranslateMlDsaSignDmaRequest(
    uint16_t magic, const whMessageCrypto_MlDsaSignDmaRequest* src,
    whMessageCrypto_MlDsaSignDmaRequest* dest);

int wh_MessageCrypto_TranslateMlDsaSignDmaResponse(
    uint16_t magic, const whMessageCrypto_MlDsaSignDmaResponse* src,
    whMessageCrypto_MlDsaSignDmaResponse* dest);

int wh_MessageCrypto_TranslateMlDsaVerifyDmaRequest(
    uint16_t magic, const whMessageCrypto_MlDsaVerifyDmaRequest* src,
    whMessageCrypto_MlDsaVerifyDmaRequest* dest);

int wh_MessageCrypto_TranslateMlDsaVerifyDmaResponse(
    uint16_t magic, const whMessageCrypto_MlDsaVerifyDmaResponse* src,
    whMessageCrypto_MlDsaVerifyDmaResponse* dest);

/* SLH-DSA DMA Key Generation Request */
typedef struct {
    whMessageCrypto_DmaBuffer key;
    whMessageCrypto_DmaBuffer seed; /* sz 0 for random keygen */
    uint32_t                  param;
    uint32_t                  flags;
    uint32_t                  keyId;
    uint32_t                  access; /* Key access permissions */
    uint32_t                  labelSize;
    uint8_t                   label[WH_NVM_LABEL_LEN];
    uint8_t                   WH_PAD[4];
} whMessageCrypto_SlhDsaKeyGenDmaRequest;

/* SLH-DSA DMA Key Generation Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      keyId;   /* Assigned key ID */
    uint32_t                      keySize; /* Actual size of generated key */
} whMessageCrypto_SlhDsaKeyGenDmaResponse;

/* SLH-DSA DMA Sign Request */
typedef struct {
    whMessageCrypto_DmaBuffer msg;         /* Message buffer */
    whMessageCrypto_DmaBuffer sig;         /* Signature buffer */
    uint32_t                  options;     /* Same options as non-DMA version */
    uint32_t                  param;       /* enum SlhDsaParam parameter set */
    uint32_t                  keyId;       /* Key ID to use for signing */
    uint32_t                  contextSz;   /* FIPS 205 context length (0-255) */
    uint32_t                  preHashType; /* enum wc_HashType */
    uint32_t                  addRndSz;    /* Randomizer length, 0 if none */
    /* Data follows:
     * uint8_t context[contextSz];
     * uint8_t addRnd[addRndSz];
     */
} whMessageCrypto_SlhDsaSignDmaRequest;

/* SLH-DSA DMA Sign Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      sigLen;    /* Actual signature length */
    uint8_t                       WH_PAD[4]; /* Pad to 8-byte alignment */
} whMessageCrypto_SlhDsaSignDmaResponse;

/* SLH-DSA DMA Verify Request */
typedef struct {
    whMessageCrypto_DmaBuffer sig;         /* Signature buffer */
    whMessageCrypto_DmaBuffer msg;         /* Message buffer */
    uint32_t                  options;     /* Same options as non-DMA version */
    uint32_t                  param;       /* enum SlhDsaParam parameter set */
    uint32_t                  keyId;       /* Key ID to use for verification */
    uint32_t                  contextSz;   /* FIPS 205 context length (0-255) */
    uint32_t                  preHashType; /* enum wc_HashType */
    uint8_t                   WH_PAD[4];   /* Pad to 8-byte alignment */
    /* Data follows:
     * uint8_t context[contextSz];
     */
} whMessageCrypto_SlhDsaVerifyDmaRequest;

/* SLH-DSA DMA Verify Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    int32_t                       verifyResult; /* Result of verification */
    uint8_t                       WH_PAD[4];    /* Pad to 8-byte alignment */
} whMessageCrypto_SlhDsaVerifyDmaResponse;

/* SLH-DSA DMA translation functions */
int wh_MessageCrypto_TranslateSlhDsaKeyGenDmaRequest(
    uint16_t magic, const whMessageCrypto_SlhDsaKeyGenDmaRequest* src,
    whMessageCrypto_SlhDsaKeyGenDmaRequest* dest);

int wh_MessageCrypto_TranslateSlhDsaKeyGenDmaResponse(
    uint16_t magic, const whMessageCrypto_SlhDsaKeyGenDmaResponse* src,
    whMessageCrypto_SlhDsaKeyGenDmaResponse* dest);

int wh_MessageCrypto_TranslateSlhDsaSignDmaRequest(
    uint16_t magic, const whMessageCrypto_SlhDsaSignDmaRequest* src,
    whMessageCrypto_SlhDsaSignDmaRequest* dest);

int wh_MessageCrypto_TranslateSlhDsaSignDmaResponse(
    uint16_t magic, const whMessageCrypto_SlhDsaSignDmaResponse* src,
    whMessageCrypto_SlhDsaSignDmaResponse* dest);

int wh_MessageCrypto_TranslateSlhDsaVerifyDmaRequest(
    uint16_t magic, const whMessageCrypto_SlhDsaVerifyDmaRequest* src,
    whMessageCrypto_SlhDsaVerifyDmaRequest* dest);

int wh_MessageCrypto_TranslateSlhDsaVerifyDmaResponse(
    uint16_t magic, const whMessageCrypto_SlhDsaVerifyDmaResponse* src,
    whMessageCrypto_SlhDsaVerifyDmaResponse* dest);

/* ML-KEM DMA Key Generation Request */
typedef struct {
    whMessageCrypto_DmaBuffer key;
    uint32_t                  level;
    uint32_t                  flags;
    uint32_t                  keyId;
    uint32_t                  access; /* Key access permissions */
    uint32_t                  labelSize;
    uint8_t                   label[WH_NVM_LABEL_LEN];
    uint8_t                   WH_PAD2[4]; /* Pad to 8-byte alignment */
} whMessageCrypto_MlKemKeyGenDmaRequest;

/* ML-KEM DMA Key Generation Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      keyId;
    uint32_t                      keySize;
} whMessageCrypto_MlKemKeyGenDmaResponse;

/* ML-KEM DMA Encapsulation Request
 * Note: The shared secret is transferred inline in the response (not via DMA)
 * since it is always WC_ML_KEM_SS_SZ (32) bytes, similar to AES key handling.
 */
typedef struct {
    whMessageCrypto_DmaBuffer ct;
    uint32_t                  options;
    uint32_t                  level;
    uint32_t                  keyId;
    uint8_t                   WH_PAD[4]; /* Pad to 8-byte alignment */
} whMessageCrypto_MlKemEncapsDmaRequest;

/* ML-KEM DMA Encapsulation Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      ctLen;
    uint32_t                      ssLen;
    /* Data follows:
     * uint8_t ss[ssLen];
     */
} whMessageCrypto_MlKemEncapsDmaResponse;

/* ML-KEM DMA Decapsulation Request
 * Note: The shared secret is transferred inline in the response (not via DMA).
 */
typedef struct {
    whMessageCrypto_DmaBuffer ct;
    uint32_t                  options;
    uint32_t                  level;
    uint32_t                  keyId;
    uint8_t                   WH_PAD[4]; /* Pad to 8-byte alignment */
} whMessageCrypto_MlKemDecapsDmaRequest;

/* ML-KEM DMA Decapsulation Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      ssLen;
    uint8_t                       WH_PAD[4]; /* Pad to 8-byte alignment */
    /* Data follows:
     * uint8_t ss[ssLen];
     */
} whMessageCrypto_MlKemDecapsDmaResponse;

/* ML-KEM DMA translation functions */
int wh_MessageCrypto_TranslateMlKemKeyGenDmaRequest(
    uint16_t magic, const whMessageCrypto_MlKemKeyGenDmaRequest* src,
    whMessageCrypto_MlKemKeyGenDmaRequest* dest);

int wh_MessageCrypto_TranslateMlKemKeyGenDmaResponse(
    uint16_t magic, const whMessageCrypto_MlKemKeyGenDmaResponse* src,
    whMessageCrypto_MlKemKeyGenDmaResponse* dest);

int wh_MessageCrypto_TranslateMlKemEncapsDmaRequest(
    uint16_t magic, const whMessageCrypto_MlKemEncapsDmaRequest* src,
    whMessageCrypto_MlKemEncapsDmaRequest* dest);

int wh_MessageCrypto_TranslateMlKemEncapsDmaResponse(
    uint16_t magic, const whMessageCrypto_MlKemEncapsDmaResponse* src,
    whMessageCrypto_MlKemEncapsDmaResponse* dest);

int wh_MessageCrypto_TranslateMlKemDecapsDmaRequest(
    uint16_t magic, const whMessageCrypto_MlKemDecapsDmaRequest* src,
    whMessageCrypto_MlKemDecapsDmaRequest* dest);

int wh_MessageCrypto_TranslateMlKemDecapsDmaResponse(
    uint16_t magic, const whMessageCrypto_MlKemDecapsDmaResponse* src,
    whMessageCrypto_MlKemDecapsDmaResponse* dest);

/* Stateful hash-based signature (LMS / XMSS) DMA messages.
 *
 * The discriminator (LMS vs XMSS) rides on the generic request header's
 * algoSubType field, set to WC_PQC_STATEFUL_SIG_TYPE_LMS or _XMSS by the
 * client. Parameter selection on keygen uses lmsLevels/lmsHeight/lmsWinternitz
 * when algoSubType == LMS, or xmssParamStr when algoSubType == XMSS.
 * xmssParamStr is sized to fit the longest XMSS^MT name (e.g.
 * "XMSSMT-SHAKE256_60/12_256") plus NUL.
 */

/* Stateful sig DMA Key Generation Request */
typedef struct {
    whMessageCrypto_DmaBuffer pub;        /* Server writes pub key here */
    uint32_t                  flags;
    uint32_t                  keyId;
    uint32_t                  access;
    uint32_t                  labelSize;
    uint32_t                  lmsLevels;
    uint32_t                  lmsHeight;
    uint32_t                  lmsWinternitz;
    uint8_t                   label[WH_NVM_LABEL_LEN];
    char                      xmssParamStr[32];
    uint8_t                   WH_PAD[4]; /* Pad to 8-byte alignment */
} whMessageCrypto_PqcStatefulSigKeyGenDmaRequest;

/* Stateful sig DMA Key Generation Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      keyId;
    uint32_t                      pubSize;
} whMessageCrypto_PqcStatefulSigKeyGenDmaResponse;

/* Stateful sig DMA Sign Request */
typedef struct {
    whMessageCrypto_DmaBuffer msg;        /* Message to sign */
    whMessageCrypto_DmaBuffer sig;        /* Server writes signature here */
    uint32_t                  options;
#define WH_MESSAGE_CRYPTO_STATEFUL_SIG_OPTIONS_EVICT (1 << 0)
    uint32_t                  keyId;
} whMessageCrypto_PqcStatefulSigSignDmaRequest;

/* Stateful sig DMA Sign Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      sigLen;
    uint8_t                       WH_PAD[4];
} whMessageCrypto_PqcStatefulSigSignDmaResponse;

/* Stateful sig DMA Verify Request */
typedef struct {
    whMessageCrypto_DmaBuffer sig;        /* Signature to verify */
    whMessageCrypto_DmaBuffer msg;        /* Message that was signed */
    uint32_t                  options;
    uint32_t                  keyId;
} whMessageCrypto_PqcStatefulSigVerifyDmaRequest;

/* Stateful sig DMA Verify Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    uint32_t                      res;    /* 1 if signature valid, 0 otherwise */
    uint8_t                       WH_PAD[4];
} whMessageCrypto_PqcStatefulSigVerifyDmaResponse;

/* Stateful sig DMA Signatures-Left Request.
 *
 * No DMA buffers are required for this query; the request is named with the
 * Dma suffix purely for naming consistency with the rest of the family. */
typedef struct {
    uint32_t keyId;
} whMessageCrypto_PqcStatefulSigSigsLeftDmaRequest;

/* Stateful sig DMA Signatures-Left Response. */
typedef struct {
    uint32_t  sigsLeft;
} whMessageCrypto_PqcStatefulSigSigsLeftDmaResponse;

/* Stateful sig DMA translation functions */
int wh_MessageCrypto_TranslatePqcStatefulSigKeyGenDmaRequest(
    uint16_t magic,
    const whMessageCrypto_PqcStatefulSigKeyGenDmaRequest* src,
    whMessageCrypto_PqcStatefulSigKeyGenDmaRequest* dest);

int wh_MessageCrypto_TranslatePqcStatefulSigKeyGenDmaResponse(
    uint16_t magic,
    const whMessageCrypto_PqcStatefulSigKeyGenDmaResponse* src,
    whMessageCrypto_PqcStatefulSigKeyGenDmaResponse* dest);

int wh_MessageCrypto_TranslatePqcStatefulSigSignDmaRequest(
    uint16_t magic,
    const whMessageCrypto_PqcStatefulSigSignDmaRequest* src,
    whMessageCrypto_PqcStatefulSigSignDmaRequest* dest);

int wh_MessageCrypto_TranslatePqcStatefulSigSignDmaResponse(
    uint16_t magic,
    const whMessageCrypto_PqcStatefulSigSignDmaResponse* src,
    whMessageCrypto_PqcStatefulSigSignDmaResponse* dest);

int wh_MessageCrypto_TranslatePqcStatefulSigVerifyDmaRequest(
    uint16_t magic,
    const whMessageCrypto_PqcStatefulSigVerifyDmaRequest* src,
    whMessageCrypto_PqcStatefulSigVerifyDmaRequest* dest);

int wh_MessageCrypto_TranslatePqcStatefulSigVerifyDmaResponse(
    uint16_t magic,
    const whMessageCrypto_PqcStatefulSigVerifyDmaResponse* src,
    whMessageCrypto_PqcStatefulSigVerifyDmaResponse* dest);

int wh_MessageCrypto_TranslatePqcStatefulSigSigsLeftDmaRequest(
    uint16_t magic,
    const whMessageCrypto_PqcStatefulSigSigsLeftDmaRequest* src,
    whMessageCrypto_PqcStatefulSigSigsLeftDmaRequest* dest);

int wh_MessageCrypto_TranslatePqcStatefulSigSigsLeftDmaResponse(
    uint16_t magic,
    const whMessageCrypto_PqcStatefulSigSigsLeftDmaResponse* src,
    whMessageCrypto_PqcStatefulSigSigsLeftDmaResponse* dest);

/* Ed25519 DMA Verify Request */
typedef struct {
    whMessageCrypto_DmaBuffer sig; /* Signature buffer */
    whMessageCrypto_DmaBuffer msg; /* Message buffer */
    whMessageCrypto_DmaBuffer pub; /* Public key buffer if exported */
    uint32_t                  options;
    uint32_t                  keyId;
    uint32_t                  type;      /* wolfCrypt Ed25519 mode */
    uint32_t                  ctxSz;     /* Optional context length */
    /* Data follows:
     * uint8_t ctx[ctxSz];
     */
} whMessageCrypto_Ed25519VerifyDmaRequest;

/* Ed25519 DMA Verify Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
    int32_t                       verifyResult;
    uint32_t                      pubSz;
} whMessageCrypto_Ed25519VerifyDmaResponse;

int wh_MessageCrypto_TranslateEd25519VerifyDmaRequest(
    uint16_t magic, const whMessageCrypto_Ed25519VerifyDmaRequest* src,
    whMessageCrypto_Ed25519VerifyDmaRequest* dest);

int wh_MessageCrypto_TranslateEd25519VerifyDmaResponse(
    uint16_t magic, const whMessageCrypto_Ed25519VerifyDmaResponse* src,
    whMessageCrypto_Ed25519VerifyDmaResponse* dest);

/* RNG DMA Request */
typedef struct {
    whMessageCrypto_DmaBuffer output; /* Output buffer for random bytes */
} whMessageCrypto_RngDmaRequest;

/* RNG DMA Response */
typedef struct {
    whMessageCrypto_DmaAddrStatus dmaAddrStatus;
} whMessageCrypto_RngDmaResponse;

/* RNG DMA translation functions */
int wh_MessageCrypto_TranslateRngDmaRequest(
    uint16_t magic, const whMessageCrypto_RngDmaRequest* src,
    whMessageCrypto_RngDmaRequest* dest);

int wh_MessageCrypto_TranslateRngDmaResponse(
    uint16_t magic, const whMessageCrypto_RngDmaResponse* src,
    whMessageCrypto_RngDmaResponse* dest);

#endif /* !WOLFHSM_WH_MESSAGE_CRYPTO_H_ */
