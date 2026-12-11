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
 * test-refactor/misc/wh_test_portkey_crypto.c
 *
 * End-to-end test of port keys in AES and CMAC requests and as key wrap
 * KEKs, with clients loading keys (WOLFHSM_CFG_PORTKEY_LOAD). Two clients
 * talk to two servers that share one NVM and one port key context, like one
 * HSM serving two cores.
 *
 * The servers' crypto callback is a mock AES engine with eight write-only
 * AES-128 key slots with some arbitrary restrictions:
 *   K0, K1  device keys that no client can name
 *   K2      a key the port loads at boot. Clients can use it but not set or
 *           clear it
 *   K3, K4  loadable by clients for generic use
 *   K5-K7   used as scratch keys for port-internal functionality
 * The mock runs each operation with wolfCrypt in software, using the key in
 * the slot, and implements the wolfCrypt keystore callback that loads and
 * clears slots and exports by-value keys. At boot it registers K2 as a fixed
 * key and K3 and K4 as loadable keys.
 *
 * Each client talks to its server over the autopoll mem transport
 * (wh_test_transport_mem_autopoll.h), so the blocking client APIs work without
 * threads.
 *
 *   _whTest_PortKeyMap          - GetInfo for every port key ID
 *   _whTest_PortKeyFixed        - both clients use K2 but can't set or clear it
 *   _whTest_PortKeyLoadAndUse   - load a keystore key into a port key and use
 *                                 it in every AES mode and CMAC, standard and
 *                                 DMA
 *   _whTest_PortKeyOwner        - each client's own key, reloading, and
 *                                 another client's keys
 *   _whTest_PortKeyUsage        - the copy keeps the source key's usage flags,
 *                                 and every AES and CMAC request checks them
 *   _whTest_PortKeySource       - evict keeps the copy, erase and revoke clear
 *                                 it
 *   _whTest_PortKeyDeleteFails  - a copy the port can't clear can't be used,
 *                                 and erase, revoke and Clear report the error
 *   _whTest_PortKeyImportFails  - a failed load over a loaded key clears
 *                                 it
 *   _whTest_PortKeyRefused      - sources and targets the server or port
 *                                 refuses
 *   _whTest_PortKeyClear        - Clear and ClearAll
 *   _whTest_PortKeyShared       - keys loaded with the global flag
 *   _whTest_PortKeyNoFallback   - a key the port lost fails instead of running
 *                                 in software
 *   _whTest_PortKeyCmacAfterPort - a software key CMAC right after a port key
 *                                 one reaches the port with no key reference
 *   _whTest_PortKeyKek          - the fixed key and client-loaded keys as key
 *                                 wrap KEKs: only fixed keys are trusted
 *   _whTest_PortKeyFixedOwner   - a fixed key registered for one client
 *   _whTest_PortKeyByValue      - by-value keys run in software in every mode
 *                                 and as KEKs, after the usual checks
 */

#include "wolfhsm/wh_settings.h"

#if defined(WOLFHSM_CFG_ENABLE_CLIENT) &&                                      \
    defined(WOLFHSM_CFG_ENABLE_SERVER) && defined(WOLFHSM_CFG_PORTKEY_LOAD) && \
    defined(HAVE_AES_ECB) && defined(HAVE_AES_CBC) &&                          \
    defined(WOLFSSL_AES_COUNTER) && defined(HAVE_AESGCM) &&                    \
    defined(WOLFSSL_CMAC) && defined(WOLFSSL_AES_DIRECT)

#include <stdint.h>
#include <string.h>

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/error-crypt.h"
#include "wolfssl/wolfcrypt/aes.h"
#include "wolfssl/wolfcrypt/cmac.h"
#include "wolfssl/wolfcrypt/cryptocb.h"
#include "wolfssl/wolfcrypt/random.h"

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_keyid.h"
#include "wolfhsm/wh_utils.h"
#include "wolfhsm/wh_portkey.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_nvm_flash.h"
#include "wolfhsm/wh_flash_ramsim.h"
#include "wolfhsm/wh_transport_mem.h"
#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_client_crypto.h"
#include "wolfhsm/wh_server.h"
#include "wolfhsm/wh_server_keystore.h"

#include "wh_test_common.h"
#include "wh_test_list.h"
#include "wh_test_transport_mem_autopoll.h"

#define BUFFER_SIZE 4096
#define FLASH_RAM_SIZE (1024 * 1024)
#define FLASH_SECTOR_SIZE (128 * 1024)
#define FLASH_PAGE_SIZE 8

/* wolfCrypt devIds: the mock engine, and one per client */
#define MOCK_DEVID 0x4D4B4553
#define CLIENT1_DEVID 0x484B4331
#define CLIENT2_DEVID 0x484B4332

#define CLIENT1_ID WH_TEST_DEFAULT_CLIENT_ID
#define CLIENT2_ID (WH_TEST_DEFAULT_CLIENT_ID + 1)

/* Mock engine slots */
#define MOCK_SLOTS 8
#define MOCK_FIXED_SLOT 2
#define MOCK_LOAD_FIRST 3
#define MOCK_LOAD_LAST 4

/* By-value keys, which the mock port exports. Their IDs are outside the
 * engine's slots, so the engine fails any reference to them */
#define MOCK_BYVALUE_ID 9        /* AES-128 for AES and CMAC, shared */
#define MOCK_BYVALUE_OWNED_ID 10 /* AES-128 encrypt only, client 1's */
#define MOCK_BYVALUE_KEK_ID 11   /* AES-256 key wrap KEK, shared */

/* A port's own error code, for an export to fail with */
#define MOCK_PORT_ERROR (-30001)

/* Client keyIds of the port keys */
#define PORTKEY(id) ((whKeyId)WH_CLIENT_KEYID_MAKE_PORT(id))

#define USAGE_AES_CMAC                                         \
    (WH_NVM_FLAGS_USAGE_ENCRYPT | WH_NVM_FLAGS_USAGE_DECRYPT | \
     WH_NVM_FLAGS_USAGE_SIGN | WH_NVM_FLAGS_USAGE_VERIFY)

/* Test data sizes */
#define TEST_MSG_SZ 80
#define TEST_BLOCKS_SZ (3 * AES_BLOCK_SIZE) /* ECB and CBC */
#define TEST_CTR_SZ 37
#define TEST_GCM_SZ 37
#define TEST_CMAC_SZ 70
#define TEST_GCM_IV_SZ 12

/* Keystore IDs used by the tests */
#define SRC_SHARED_ID 0x20
#define SRC_TRUSTED_ID 0x21
#define SRC_MISSING_ID 0x22

/* ------------------------------------------------------------------------
 * Mock AES engine
 * ------------------------------------------------------------------------ */

/* What each slot may hold */
enum {
    MOCK_NONE = 0, /* Not a port key */
    MOCK_LOAD,     /* Loaded and cleared by clients */
    MOCK_PORT,     /* Loaded by the port at boot */
};

static const uint8_t _mockRole[MOCK_SLOTS] = {
    MOCK_NONE, /* K0 */
    MOCK_NONE, /* K1 */
    MOCK_PORT, /* K2 */
    MOCK_LOAD, /* K3 */
    MOCK_LOAD, /* K4 */
    MOCK_NONE, /* K5 */
    MOCK_NONE, /* K6 */
    MOCK_NONE, /* K7 */
};

typedef struct {
    uint8_t key[MOCK_SLOTS][AES_128_KEY_SIZE];
    uint8_t loaded[MOCK_SLOTS];
    int     ops;        /* Operations run with a slot key */
    int     failDelete; /* Fail WC_KEYSTORE_DELETE and keep the key */
    int     failImport; /* Fail WC_KEYSTORE_IMPORT_PLAIN after the write */
} MockEngine;

static MockEngine _mock;

/* Test data */
static uint8_t _fixedKey[AES_128_KEY_SIZE];
static uint8_t _keyA[AES_128_KEY_SIZE];
static uint8_t _keyB[AES_128_KEY_SIZE];
static uint8_t _keyC[AES_128_KEY_SIZE];
static uint8_t _key256[AES_256_KEY_SIZE];
static uint8_t _byValueKey[AES_128_KEY_SIZE];
static uint8_t _msg[TEST_MSG_SZ];
static uint8_t _iv[AES_BLOCK_SIZE];
static uint8_t _aad[20];

/* Slot named by a key reference, or -1 */
static int _MockRefSlot(const byte* ref, word32 refSz)
{
    whKeyId id = WH_KEYID_ERASED;

    /* Port key n is slot n */
    if ((wh_PortKey_KeyRefToId(ref, refSz, &id) != WH_ERROR_OK) ||
        (id >= MOCK_SLOTS) || (_mockRole[id] == MOCK_NONE)) {
        return -1;
    }
    return (int)id;
}

/* Slot of a key set up by reference. A key wolfCrypt holds itself runs in
 * software. A reference to a slot with no key fails, since software has no
 * copy of it */
static int _MockKeySlot(const unsigned char* id, int idLen, int* slot)
{
    if (idLen <= 0) {
        return CRYPTOCB_UNAVAILABLE;
    }
    *slot = _MockRefSlot(id, (word32)idLen);
    if ((*slot < 0) || (_mock.loaded[*slot] == 0)) {
        return WC_HW_E;
    }
    return 0;
}

/* Exports, and an error for an export to return instead, or 0 */
static int _byValueCalls;
static int _byValueFail;

/* Export the bytes of the by-value keys */
static int _MockExport(wc_CryptoInfo* info)
{
    whKeyId        id    = WH_KEYID_ERASED;
    const uint8_t* key   = _byValueKey;
    word32         keySz = sizeof(_byValueKey);
    byte*          out   = info->keystore.op.exportPlain.key;
    word32*        outSz = info->keystore.op.exportPlain.keySz;

    _byValueCalls++;
    if (_byValueFail != 0) {
        return _byValueFail;
    }
    if (wh_PortKey_KeyRefToId(info->keystore.op.exportPlain.keyRef,
                              info->keystore.op.exportPlain.keyRefSz,
                              &id) != WH_ERROR_OK) {
        return BAD_FUNC_ARG;
    }
    if (id == MOCK_BYVALUE_KEK_ID) {
        key   = _key256;
        keySz = sizeof(_key256);
    }
    else if ((id != MOCK_BYVALUE_ID) && (id != MOCK_BYVALUE_OWNED_ID)) {
        return BAD_FUNC_ARG;
    }
    if (out == NULL) {
        /* Size query */
        *outSz = keySz;
        return 0;
    }
    if (*outSz < keySz) {
        return BUFFER_E;
    }
    memcpy(out, key, keySz);
    *outSz = keySz;
    return 0;
}

static int _MockKeystore(wc_CryptoInfo* info)
{
    int slot;

    switch (info->keystore.type) {
        case WC_KEYSTORE_IMPORT_PLAIN:
            slot = _MockRefSlot(info->keystore.op.importPlain.keyRef,
                                info->keystore.op.importPlain.keyRefSz);
            /* Only the loadable slots, and only AES-128 keys */
            if ((slot < 0) || (_mockRole[slot] != MOCK_LOAD) ||
                (info->keystore.op.importPlain.keySz != AES_128_KEY_SIZE)) {
                return BAD_FUNC_ARG;
            }
            memcpy(_mock.key[slot], info->keystore.op.importPlain.key,
                   AES_128_KEY_SIZE);
            _mock.loaded[slot] = 1;
            if (_mock.failImport != 0) {
                return WC_HW_E;
            }
            return 0;

        case WC_KEYSTORE_DELETE:
            slot = _MockRefSlot(info->keystore.op.deleteKey.keyRef,
                                info->keystore.op.deleteKey.keyRefSz);
            if ((slot < 0) || (_mockRole[slot] != MOCK_LOAD)) {
                return BAD_FUNC_ARG;
            }
            if (_mock.failDelete != 0) {
                return WC_HW_E;
            }
            wh_Utils_ForceZero(_mock.key[slot], AES_128_KEY_SIZE);
            _mock.loaded[slot] = 0;
            return 0;

        case WC_KEYSTORE_EXPORT_PLAIN:
            return _MockExport(info);

        default:
            return CRYPTOCB_UNAVAILABLE;
    }
}

static int _MockCipher(wc_CryptoInfo* info)
{
    Aes  sw[1];
    Aes* aes;
    int  slot;
    int  ret;

    switch (info->cipher.type) {
        case WC_CIPHER_AES_ECB:
            aes = info->cipher.aesecb.aes;
            break;
        case WC_CIPHER_AES_CBC:
            aes = info->cipher.aescbc.aes;
            break;
        case WC_CIPHER_AES_CTR:
            aes = info->cipher.aesctr.aes;
            break;
        case WC_CIPHER_AES_GCM:
            aes = (info->cipher.enc != 0) ? info->cipher.aesgcm_enc.aes
                                          : info->cipher.aesgcm_dec.aes;
            break;
        default:
            return CRYPTOCB_UNAVAILABLE;
    }

    ret = _MockKeySlot(aes->id, aes->idLen, &slot);
    if (ret != 0) {
        return ret;
    }

    ret = wc_AesInit(sw, NULL, INVALID_DEVID);
    if (ret == 0) {
        switch (info->cipher.type) {
            case WC_CIPHER_AES_ECB:
                ret = wc_AesSetKey(sw, _mock.key[slot], AES_128_KEY_SIZE, NULL,
                                   (info->cipher.enc != 0) ? AES_ENCRYPTION
                                                           : AES_DECRYPTION);
                if ((ret == 0) && (info->cipher.enc != 0)) {
                    ret = wc_AesEcbEncrypt(sw, info->cipher.aesecb.out,
                                           info->cipher.aesecb.in,
                                           info->cipher.aesecb.sz);
                }
                else if (ret == 0) {
                    ret = wc_AesEcbDecrypt(sw, info->cipher.aesecb.out,
                                           info->cipher.aesecb.in,
                                           info->cipher.aesecb.sz);
                }
                break;

            case WC_CIPHER_AES_CBC:
                ret = wc_AesSetKey(sw, _mock.key[slot], AES_128_KEY_SIZE,
                                   (const byte*)aes->reg,
                                   (info->cipher.enc != 0) ? AES_ENCRYPTION
                                                           : AES_DECRYPTION);
                if ((ret == 0) && (info->cipher.enc != 0)) {
                    ret = wc_AesCbcEncrypt(sw, info->cipher.aescbc.out,
                                           info->cipher.aescbc.in,
                                           info->cipher.aescbc.sz);
                }
                else if (ret == 0) {
                    ret = wc_AesCbcDecrypt(sw, info->cipher.aescbc.out,
                                           info->cipher.aescbc.in,
                                           info->cipher.aescbc.sz);
                }
                /* Hand back the chaining value */
                memcpy(aes->reg, sw->reg, AES_BLOCK_SIZE);
                break;

            case WC_CIPHER_AES_CTR:
                ret = wc_AesSetKey(sw, _mock.key[slot], AES_128_KEY_SIZE,
                                   (const byte*)aes->reg, AES_ENCRYPTION);
                if (ret == 0) {
                    /* Continue from the caller's counter and unused
                     * keystream, and hand back the new state */
                    memcpy(sw->tmp, aes->tmp, AES_BLOCK_SIZE);
                    sw->left = aes->left;
                    ret      = wc_AesCtrEncrypt(sw, info->cipher.aesctr.out,
                                                info->cipher.aesctr.in,
                                                info->cipher.aesctr.sz);
                    memcpy(aes->reg, sw->reg, AES_BLOCK_SIZE);
                    memcpy(aes->tmp, sw->tmp, AES_BLOCK_SIZE);
                    aes->left = sw->left;
                }
                break;

            case WC_CIPHER_AES_GCM:
                ret = wc_AesGcmSetKey(sw, _mock.key[slot], AES_128_KEY_SIZE);
                if ((ret == 0) && (info->cipher.enc != 0)) {
                    wc_CryptoCb_AesAuthEnc* e = &info->cipher.aesgcm_enc;
                    ret = wc_AesGcmEncrypt(sw, e->out, e->in, e->sz, e->iv,
                                           e->ivSz, e->authTag, e->authTagSz,
                                           e->authIn, e->authInSz);
                }
                else if (ret == 0) {
                    wc_CryptoCb_AesAuthDec* d = &info->cipher.aesgcm_dec;
                    ret = wc_AesGcmDecrypt(sw, d->out, d->in, d->sz, d->iv,
                                           d->ivSz, d->authTag, d->authTagSz,
                                           d->authIn, d->authInSz);
                }
                break;

            default:
                break;
        }
        wc_AesFree(sw);
    }
    wh_Utils_ForceZero(sw, sizeof(sw));

    if (ret == 0) {
        _mock.ops++;
    }
    return ret;
}

static int _MockCmac(wc_CryptoInfo* info)
{
    Cmac* cmac = info->cmac.cmac;
    Cmac  sw[1];
    int   slot;
    int   ret;

    /* Key bytes passed in are a software key. The server clears cmac before
     * sending them, so fail on a key reference to catch a stale one */
    if (info->cmac.key != NULL) {
        return (cmac->idLen != 0) ? BAD_STATE_E : CRYPTOCB_UNAVAILABLE;
    }
    ret = _MockKeySlot(cmac->id, cmac->idLen, &slot);
    if (ret != 0) {
        return ret;
    }
    /* Init has nothing to set up: the running state lives in cmac */
    if ((info->cmac.in == NULL) && (info->cmac.out == NULL)) {
        return 0;
    }

    /* Run the step on a software copy keyed from the slot */
    ret = wc_InitCmac_ex(sw, _mock.key[slot], AES_128_KEY_SIZE, WC_CMAC_AES,
                         NULL, NULL, INVALID_DEVID);
    if (ret == 0) {
        memcpy(sw->buffer, cmac->buffer, sizeof(sw->buffer));
        memcpy(sw->digest, cmac->digest, sizeof(sw->digest));
        sw->bufferSz = cmac->bufferSz;
        sw->totalSz  = cmac->totalSz;

        if (info->cmac.in != NULL) {
            ret = wc_CmacUpdate(sw, info->cmac.in, info->cmac.inSz);
        }
        if ((ret == 0) && (info->cmac.out != NULL)) {
            ret = wc_CmacFinalNoFree(sw, info->cmac.out, info->cmac.outSz);
        }

        memcpy(cmac->buffer, sw->buffer, sizeof(cmac->buffer));
        memcpy(cmac->digest, sw->digest, sizeof(cmac->digest));
        cmac->bufferSz = sw->bufferSz;
        cmac->totalSz  = sw->totalSz;
        (void)wc_CmacFree(sw);
    }
    wh_Utils_ForceZero(sw, sizeof(sw));

    if (ret == 0) {
        _mock.ops++;
    }
    return ret;
}

static int _MockCryptoCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;

    switch (info->algo_type) {
        case WC_ALGO_TYPE_KEYSTORE:
            return _MockKeystore(info);
        case WC_ALGO_TYPE_CIPHER:
            return _MockCipher(info);
        case WC_ALGO_TYPE_CMAC:
            return _MockCmac(info);
        default:
            return CRYPTOCB_UNAVAILABLE;
    }
}

/* Boot the mock engine: empty every slot, load the fixed key into K2, and
 * register it and the loadable keys as port keys. owner is the client that may
 * use the fixed key, or 0 for every client, and flags the usage it allows */
static int _MockBoot(whPortKeyContext* portKey, uint16_t owner,
                     whNvmFlags flags)
{
    int ret;
    int slot;

    memset(&_mock, 0, sizeof(_mock));
    memcpy(_mock.key[MOCK_FIXED_SLOT], _fixedKey, sizeof(_fixedKey));
    _mock.loaded[MOCK_FIXED_SLOT] = 1;

    ret = wh_PortKey_RegisterFixed(
        portKey, WH_MAKE_KEYID(WH_KEYTYPE_PORT, owner, MOCK_FIXED_SLOT), flags,
        AES_128_KEY_SIZE, WH_PORTKEY_ACCESS_BY_REF);
    for (slot = 0; (ret == WH_ERROR_OK) && (slot < MOCK_SLOTS); slot++) {
        if (_mockRole[slot] == MOCK_LOAD) {
            ret = wh_PortKey_RegisterLoadable(
                portKey,
                WH_MAKE_KEYID(WH_KEYTYPE_PORT, WH_KEYUSER_GLOBAL, slot));
        }
    }
    return ret;
}

/* ------------------------------------------------------------------------
 * Client/server setup
 * ------------------------------------------------------------------------ */

/* One client and the server it talks to */
typedef struct {
    whServerContext                     server[1];
    whClientContext                     client[1];
    whServerCryptoContext               crypto[1];
    uint8_t                             reqBuf[BUFFER_SIZE];
    uint8_t                             respBuf[BUFFER_SIZE];
    whTransportMemConfig                tmcf[1];
    whTransportServerCb                 tscb[1];
    whTransportMemServerContext         tmsc[1];
    whCommServerConfig                  cs_conf[1];
    whTransportClientCb                 tccb[1];
    whTransportMemAutopollClientContext tmcc[1];
    whCommClientConfig                  cc_conf[1];
    whClientConfig                      c_conf[1];
    whServerConfig                      s_conf[1];
} TestPair;

typedef struct {
    TestPair pair[2];
    /* Shared by both servers */
    whNvmContext      nvm[1];
    whPortKeyContext  portKey[1];
    whPortKeyConfig   pks_conf[1];
    whFlashRamsimCtx  fc[1];
    whFlashRamsimCfg  fc_conf[1];
    whFlashCb         fcb[1];
    whNvmFlashConfig  nf_conf[1];
    whNvmFlashContext nfc[1];
    whNvmCb           nfcb[1];
    whNvmConfig       n_conf[1];
} TestCtx;

static TestCtx _testCtx;
static uint8_t _flashMemory[FLASH_RAM_SIZE];

static void _Pattern(uint8_t* buf, uint32_t sz, uint8_t seed)
{
    uint32_t i;

    for (i = 0; i < sz; i++) {
        buf[i] = (uint8_t)(seed ^ (i * 0x1D));
    }
}

static int _SetupPair(TestCtx* t, TestPair* p, uint16_t clientId,
                      int clientDevId, uint16_t serverId)
{
    uint32_t outClientId = 0;
    uint32_t outServerId = 0;

    p->tmcf[0] = (whTransportMemConfig){
        .req       = (whTransportMemCsr*)p->reqBuf,
        .req_size  = sizeof(p->reqBuf),
        .resp      = (whTransportMemCsr*)p->respBuf,
        .resp_size = sizeof(p->respBuf),
    };
    p->tscb[0]    = (whTransportServerCb)WH_TRANSPORT_MEM_SERVER_CB;
    p->cs_conf[0] = (whCommServerConfig){
        .transport_cb      = p->tscb,
        .transport_context = (void*)p->tmsc,
        .transport_config  = (void*)p->tmcf,
        .server_id         = serverId,
    };
    p->tccb[0]      = (whTransportClientCb)WH_TRANSPORT_MEM_AUTOPOLL_CLIENT_CB;
    p->tmcc->server = p->server;
    p->cc_conf[0]   = (whCommClientConfig){
          .transport_cb      = p->tccb,
          .transport_context = (void*)p->tmcc,
          .transport_config  = (void*)p->tmcf,
          .client_id         = clientId,
    };
    p->c_conf[0] = (whClientConfig){
        .comm  = p->cc_conf,
        .devId = clientDevId,
    };
    p->s_conf[0] = (whServerConfig){
        .comm_config = p->cs_conf,
        .nvm         = t->nvm,
        .crypto      = p->crypto,
        .devId       = MOCK_DEVID,
        .portKey     = t->portKey,
    };

    WH_TEST_RETURN_ON_FAIL(wc_InitRng_ex(p->crypto->rng, NULL, INVALID_DEVID));
    WH_TEST_RETURN_ON_FAIL(wh_Server_Init(p->server, p->s_conf));
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_SetConnected(p->server, WH_COMM_CONNECTED));
    WH_TEST_RETURN_ON_FAIL(wh_Client_Init(p->client, p->c_conf));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_CommInit(p->client, &outClientId, &outServerId));
    WH_TEST_ASSERT_RETURN(outClientId == clientId);
    return WH_ERROR_OK;
}

static int _Setup(TestCtx* t)
{
    memset(t, 0, sizeof(*t));
    memset(_flashMemory, 0, sizeof(_flashMemory));

    _Pattern(_fixedKey, sizeof(_fixedKey), 0x2B);
    _Pattern(_keyA, sizeof(_keyA), 0xA5);
    _Pattern(_keyB, sizeof(_keyB), 0x5A);
    _Pattern(_keyC, sizeof(_keyC), 0xC3);
    _Pattern(_key256, sizeof(_key256), 0x77);
    _Pattern(_byValueKey, sizeof(_byValueKey), 0x3C);
    _Pattern(_msg, sizeof(_msg), 0x11);
    _Pattern(_iv, sizeof(_iv), 0xE0);
    _Pattern(_aad, sizeof(_aad), 0x42);

    t->fc_conf[0] = (whFlashRamsimCfg){
        .size       = FLASH_RAM_SIZE,
        .sectorSize = FLASH_SECTOR_SIZE,
        .pageSize   = FLASH_PAGE_SIZE,
        .erasedByte = ~(uint8_t)0,
        .memory     = _flashMemory,
    };
    t->fcb[0]     = (whFlashCb)WH_FLASH_RAMSIM_CB;
    t->nf_conf[0] = (whNvmFlashConfig){
        .cb      = t->fcb,
        .context = t->fc,
        .config  = t->fc_conf,
    };
    t->nfcb[0]   = (whNvmCb)WH_NVM_FLASH_CB;
    t->n_conf[0] = (whNvmConfig){
        .cb      = t->nfcb,
        .context = t->nfc,
        .config  = t->nf_conf,
    };
    WH_TEST_RETURN_ON_FAIL(wolfCrypt_Init());
    WH_TEST_RETURN_ON_FAIL(
        wc_CryptoCb_RegisterDevice(MOCK_DEVID, _MockCryptoCb, NULL));
    WH_TEST_RETURN_ON_FAIL(wh_Nvm_Init(t->nvm, t->n_conf));
    WH_TEST_RETURN_ON_FAIL(wh_PortKey_Init(t->portKey, t->pks_conf));
    WH_TEST_RETURN_ON_FAIL(
        _MockBoot(t->portKey, WH_KEYUSER_GLOBAL, USAGE_AES_CMAC));
    WH_TEST_RETURN_ON_FAIL(
        _SetupPair(t, &t->pair[0], CLIENT1_ID, CLIENT1_DEVID, 201));
    WH_TEST_RETURN_ON_FAIL(
        _SetupPair(t, &t->pair[1], CLIENT2_ID, CLIENT2_DEVID, 202));
    return WH_ERROR_OK;
}

static void _Cleanup(TestCtx* t)
{
    int i;

    for (i = 0; i < 2; i++) {
        (void)wh_Client_Cleanup(t->pair[i].client);
        (void)wh_Server_Cleanup(t->pair[i].server);
        (void)wc_FreeRng(t->pair[i].crypto->rng);
    }
    (void)wh_PortKey_Cleanup(t->portKey);
    (void)wh_Nvm_Cleanup(t->nvm);
    wc_CryptoCb_UnRegisterDevice(MOCK_DEVID);
    (void)wolfCrypt_Cleanup();
    wh_Utils_ForceZero(&_mock, sizeof(_mock));
}

/* Simulate an HSM reset: the slots and the port key records start empty and
 * the port registers its fixed key again, this time for owner with flags */
static int _Reboot(TestCtx* t, uint16_t owner, whNvmFlags flags)
{
    (void)wh_PortKey_Cleanup(t->portKey);
    WH_TEST_RETURN_ON_FAIL(wh_PortKey_Init(t->portKey, t->pks_conf));
    return _MockBoot(t->portKey, owner, flags);
}

/* ------------------------------------------------------------------------
 * Helpers
 * ------------------------------------------------------------------------ */

/* Cache an AES key in the client's keystore. *inout_id 0 picks a free ID */
static int _Cache(whClientContext* c, whNvmFlags flags, const uint8_t* key,
                  uint16_t keySz, whKeyId* inout_id)
{
    uint8_t  label[WH_NVM_LABEL_LEN] = "portkey source";
    uint16_t id                      = *inout_id;
    int      ret;

    ret = wh_Client_KeyCache(c, flags, label, sizeof(label), (uint8_t*)key,
                             keySz, &id);
    if (ret == WH_ERROR_OK) {
        *inout_id = id;
    }
    return ret;
}

static int _Load(whClientContext* c, whKeyId portKeyId, whKeyId srcId)
{
    return wh_Client_PortKeyLoadFromKeystore(c, portKeyId, srcId);
}

/* Check what GetInfo reports for a port key */
static int _CheckInfo(whClientContext* c, int id, int loaded, whNvmFlags flags,
                      uint16_t owner)
{
    whPortKeyInfo info;

    memset(&info, 0xFF, sizeof(info));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyGetInfo(c, PORTKEY(id), &info));
    if (loaded) {
        WH_TEST_ASSERT_RETURN(info.keyBits == 128);
        WH_TEST_ASSERT_RETURN(info.flags == flags);
        WH_TEST_ASSERT_RETURN(info.owner == owner);
    }
    else {
        WH_TEST_ASSERT_RETURN(info.keyBits == 0);
        WH_TEST_ASSERT_RETURN(info.flags == 0);
        WH_TEST_ASSERT_RETURN(info.owner == 0);
    }
    return WH_ERROR_OK;
}

/* Clear every key both clients loaded, and check the loadable slots are
 * empty again */
static int _ClearAll(TestCtx* t)
{
    int id;

    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearAll(t->pair[0].client));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearAll(t->pair[1].client));
    for (id = MOCK_LOAD_FIRST; id <= MOCK_LOAD_LAST; id++) {
        WH_TEST_RETURN_ON_FAIL(_CheckInfo(t->pair[0].client, id, 0, 0, 0));
    }
    return WH_ERROR_OK;
}

/* Expected results, from software */
typedef struct {
    uint8_t ecb[TEST_BLOCKS_SZ];
    uint8_t cbc[TEST_BLOCKS_SZ];
    uint8_t ctr[TEST_CTR_SZ];
    uint8_t gcm[TEST_GCM_SZ];
    uint8_t gcmTag[AES_BLOCK_SIZE];
    uint8_t gcm16[TEST_GCM_SZ]; /* With a 16-byte IV */
    uint8_t gcm16Tag[AES_BLOCK_SIZE];
    uint8_t cmac[AES_BLOCK_SIZE];
} Expected;

static int _SwExpected(const uint8_t* key, Expected* e)
{
    Aes    aes[1];
    word32 macSz = AES_BLOCK_SIZE;
    int    ret;

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_AesSetKey(aes, key, AES_128_KEY_SIZE, NULL, AES_ENCRYPTION);
    }
    if (ret == 0) {
        ret = wc_AesEcbEncrypt(aes, e->ecb, _msg, TEST_BLOCKS_SZ);
    }
    if (ret == 0) {
        ret = wc_AesSetKey(aes, key, AES_128_KEY_SIZE, _iv, AES_ENCRYPTION);
    }
    if (ret == 0) {
        ret = wc_AesCbcEncrypt(aes, e->cbc, _msg, TEST_BLOCKS_SZ);
    }
    if (ret == 0) {
        ret = wc_AesSetKey(aes, key, AES_128_KEY_SIZE, _iv, AES_ENCRYPTION);
    }
    if (ret == 0) {
        ret = wc_AesCtrEncrypt(aes, e->ctr, _msg, TEST_CTR_SZ);
    }
    if (ret == 0) {
        ret = wc_AesGcmSetKey(aes, key, AES_128_KEY_SIZE);
    }
    if (ret == 0) {
        ret = wc_AesGcmEncrypt(aes, e->gcm, _msg, TEST_GCM_SZ, _iv,
                               TEST_GCM_IV_SZ, e->gcmTag, AES_BLOCK_SIZE, _aad,
                               sizeof(_aad));
    }
    if (ret == 0) {
        ret =
            wc_AesGcmEncrypt(aes, e->gcm16, _msg, TEST_GCM_SZ, _iv, sizeof(_iv),
                             e->gcm16Tag, AES_BLOCK_SIZE, _aad, sizeof(_aad));
    }
    wc_AesFree(aes);
    if (ret == 0) {
        ret = wc_AesCmacGenerate(e->cmac, &macSz, _msg, TEST_CMAC_SZ, key,
                                 AES_128_KEY_SIZE);
    }
    return ret;
}

/* Fresh Aes that names keyId, with iv if not NULL */
static int _AesStart(Aes* aes, whKeyId keyId, const uint8_t* iv)
{
    int ret;

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wh_Client_AesSetKeyId(aes, keyId);
    }
    if ((ret == 0) && (iv != NULL)) {
        ret = wc_AesSetIV(aes, iv);
    }
    return ret;
}

static int _Ecb(whClientContext* c, Aes* aes, int dma, int enc,
                const uint8_t* in, uint8_t* out, uint32_t sz)
{
#ifdef WOLFHSM_CFG_DMA
    if (dma) {
        return wh_Client_AesEcbDma(c, aes, enc, in, sz, out);
    }
#endif
    (void)dma;
    return wh_Client_AesEcb(c, aes, enc, in, sz, out);
}

static int _Cbc(whClientContext* c, Aes* aes, int dma, int enc,
                const uint8_t* in, uint8_t* out, uint32_t sz)
{
#ifdef WOLFHSM_CFG_DMA
    if (dma) {
        return wh_Client_AesCbcDma(c, aes, enc, in, sz, out);
    }
#endif
    (void)dma;
    return wh_Client_AesCbc(c, aes, enc, in, sz, out);
}

static int _Ctr(whClientContext* c, Aes* aes, int dma, const uint8_t* in,
                uint8_t* out, uint32_t sz)
{
#ifdef WOLFHSM_CFG_DMA
    if (dma) {
        return wh_Client_AesCtrDma(c, aes, in, sz, out);
    }
#endif
    (void)dma;
    return wh_Client_AesCtr(c, aes, in, sz, out);
}

static int _Gcm(whClientContext* c, Aes* aes, int dma, int enc,
                const uint8_t* in, uint8_t* out, uint32_t sz, uint32_t ivSz,
                const uint8_t* decTag, uint8_t* encTag)
{
#ifdef WOLFHSM_CFG_DMA
    if (dma) {
        return wh_Client_AesGcmDma(c, aes, enc, in, sz, _iv, ivSz, _aad,
                                   sizeof(_aad), decTag, encTag, AES_BLOCK_SIZE,
                                   out);
    }
#endif
    (void)dma;
    return wh_Client_AesGcm(c, aes, enc, in, sz, _iv, ivSz, _aad, sizeof(_aad),
                            decTag, encTag, AES_BLOCK_SIZE, out);
}

/* Fresh Cmac that names keyId (0 for key bytes in the request) */
static int _CmacStart(whClientContext* c, Cmac* cmac, whKeyId keyId)
{
    int ret;

    ret = wc_InitCmac_ex(cmac, NULL, 0, WC_CMAC_AES, NULL, NULL, c->devId);
    if (ret == 0) {
        ret = wh_Client_CmacSetKeyId(cmac, keyId);
    }
    return ret;
}

/* One-shot CMAC of the test message, with key in the request if not NULL */
static int _CmacGenerate(whClientContext* c, Cmac* cmac, const uint8_t* key,
                         int dma, uint8_t* tag)
{
    uint32_t keySz = (key != NULL) ? AES_128_KEY_SIZE : 0;
    uint32_t tagSz = AES_BLOCK_SIZE;

#ifdef WOLFHSM_CFG_DMA
    if (dma) {
        return wh_Client_CmacDma(c, cmac, WC_CMAC_AES, key, keySz, _msg,
                                 TEST_CMAC_SZ, tag, &tagSz);
    }
#endif
    (void)dma;
    return wh_Client_Cmac(c, cmac, WC_CMAC_AES, key, keySz, _msg, TEST_CMAC_SZ,
                          tag, &tagSz);
}

/* One-shot CMAC of the test message */
static int _Cmac(whClientContext* c, whKeyId keyId, int dma, uint8_t* tag)
{
    Cmac cmac[1];
    int  ret;

    ret = _CmacStart(c, cmac, keyId);
    if (ret == 0) {
        ret = _CmacGenerate(c, cmac, NULL, dma, tag);
    }
    (void)wc_CmacFree(cmac);
    return ret;
}

/* One CMAC update request, standard or DMA */
static int _CmacUpdate(whClientContext* c, Cmac* cmac, int dma,
                       const uint8_t* in, uint32_t sz)
{
    bool sent = false;
    int  ret;

#ifdef WOLFHSM_CFG_DMA
    if (dma) {
        ret = wh_Client_CmacDmaUpdateRequest(c, cmac, WC_CMAC_AES, NULL, 0, in,
                                             sz, &sent);
        if ((ret == 0) && sent) {
            ret = wh_Client_CmacDmaUpdateResponse(c, cmac);
        }
        return ret;
    }
#endif
    (void)dma;
    ret = wh_Client_CmacUpdateRequest(c, cmac, WC_CMAC_AES, NULL, 0, in, sz,
                                      &sent);
    if ((ret == 0) && sent) {
        ret = wh_Client_CmacUpdateResponse(c, cmac);
    }
    return ret;
}

/* CMAC final request, standard or DMA */
static int _CmacFinal(whClientContext* c, Cmac* cmac, int dma, uint8_t* tag,
                      uint32_t* tagSz)
{
    int ret;

#ifdef WOLFHSM_CFG_DMA
    if (dma) {
        ret = wh_Client_CmacDmaFinalRequest(c, cmac);
        if (ret == 0) {
            ret = wh_Client_CmacDmaFinalResponse(c, cmac, tag, tagSz);
        }
        return ret;
    }
#endif
    (void)dma;
    ret = wh_Client_CmacFinalRequest(c, cmac);
    if (ret == 0) {
        ret = wh_Client_CmacFinalResponse(c, cmac, tag, tagSz);
    }
    return ret;
}

/* CMAC of the test message over several requests, so the server picks up the
 * running state each time */
static int _CmacSteps(whClientContext* c, whKeyId keyId, int dma, uint8_t* tag)
{
    Cmac     cmac[1];
    uint32_t tagSz = AES_BLOCK_SIZE;
    int      ret;

    ret = wc_InitCmac_ex(cmac, NULL, 0, WC_CMAC_AES, NULL, NULL, c->devId);
    if (ret == 0) {
        ret = wh_Client_CmacSetKeyId(cmac, keyId);
    }
    if (ret == 0) {
        ret = _CmacUpdate(c, cmac, dma, _msg, 40);
    }
    if (ret == 0) {
        ret = _CmacUpdate(c, cmac, dma, _msg + 40, TEST_CMAC_SZ - 40);
    }
    if (ret == 0) {
        ret = _CmacFinal(c, cmac, dma, tag, &tagSz);
    }
    (void)wc_CmacFree(cmac);
    return ret;
}

/* AES modes for _TryAes */
enum {
    MODE_ECB = 0,
    MODE_CBC,
    MODE_CTR,
    MODE_GCM,
    MODE_COUNT,
};

/* Result of one request in mode with keyId. A GCM decrypt uses the software
 * ciphertext and tag in e, so it succeeds with the right key */
static int _TryAes(whClientContext* c, whKeyId keyId, int mode, int dma,
                   int enc, const Expected* e)
{
    Aes     aes[1];
    uint8_t out[TEST_GCM_SZ];
    uint8_t tag[AES_BLOCK_SIZE];
    int     ret;

    ret = _AesStart(aes, keyId,
                    ((mode == MODE_CBC) || (mode == MODE_CTR)) ? _iv : NULL);
    if (ret == 0) {
        switch (mode) {
            case MODE_ECB:
                ret = _Ecb(c, aes, dma, enc, _msg, out, AES_BLOCK_SIZE);
                break;
            case MODE_CBC:
                ret = _Cbc(c, aes, dma, enc, _msg, out, AES_BLOCK_SIZE);
                break;
            case MODE_CTR:
                ret = _Ctr(c, aes, dma, _msg, out, AES_BLOCK_SIZE);
                break;
            case MODE_GCM:
                if (enc) {
                    ret = _Gcm(c, aes, dma, 1, _msg, out, TEST_GCM_SZ,
                               TEST_GCM_IV_SZ, NULL, tag);
                }
                else {
                    ret = _Gcm(c, aes, dma, 0, e->gcm, out, TEST_GCM_SZ,
                               TEST_GCM_IV_SZ, e->gcmTag, NULL);
                }
                break;
            default:
                ret = WH_ERROR_BADARGS;
                break;
        }
    }
    wc_AesFree(aes);
    return ret;
}

/* Result of a one-block ECB request with keyId */
static int _TryEcb(whClientContext* c, whKeyId keyId, int enc)
{
    return _TryAes(c, keyId, MODE_ECB, 0, enc, NULL);
}

/* Result of a one-shot CMAC request with keyId */
static int _TryCmac(whClientContext* c, whKeyId keyId)
{
    uint8_t tag[AES_BLOCK_SIZE];

    return _Cmac(c, keyId, 0, tag);
}

/* One-block ECB with keyId must match software with key */
static int _EcbMatches(whClientContext* c, whKeyId keyId, const uint8_t* key)
{
    Expected e;
    Aes      aes[1];
    uint8_t  out[AES_BLOCK_SIZE];

    WH_TEST_RETURN_ON_FAIL(_SwExpected(key, &e));
    WH_TEST_RETURN_ON_FAIL(_AesStart(aes, keyId, NULL));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_AesEcb(c, aes, 1, _msg, AES_BLOCK_SIZE, out));
    wc_AesFree(aes);
    WH_TEST_ASSERT_RETURN(memcmp(out, e.ecb, AES_BLOCK_SIZE) == 0);
    return WH_ERROR_OK;
}

/* The mock ran an operation since before (port key), or didn't (key held
 * in software) */
#define CHECK_RAN(before, hw)                           \
    WH_TEST_ASSERT_RETURN((hw) ? (_mock.ops > (before)) \
                               : (_mock.ops == (before)))

/* Run every AES mode and CMAC with keyId and compare with software results
 * for key. hw says whether the mock engine must run them */
static int _CheckModes(whClientContext* c, whKeyId keyId, const uint8_t* key,
                       int dma, int hw)
{
    Expected e;
    Aes      aes[1];
    uint8_t  out[TEST_MSG_SZ];
    uint8_t  back[TEST_MSG_SZ];
    uint8_t  tag[AES_BLOCK_SIZE];
    int      ops;

    WH_TEST_RETURN_ON_FAIL(_SwExpected(key, &e));

    /* ECB */
    ops = _mock.ops;
    WH_TEST_RETURN_ON_FAIL(_AesStart(aes, keyId, NULL));
    WH_TEST_RETURN_ON_FAIL(_Ecb(c, aes, dma, 1, _msg, out, TEST_BLOCKS_SZ));
    WH_TEST_ASSERT_RETURN(memcmp(out, e.ecb, TEST_BLOCKS_SZ) == 0);
    WH_TEST_RETURN_ON_FAIL(_Ecb(c, aes, dma, 0, out, back, TEST_BLOCKS_SZ));
    WH_TEST_ASSERT_RETURN(memcmp(back, _msg, TEST_BLOCKS_SZ) == 0);
    wc_AesFree(aes);
    CHECK_RAN(ops, hw);

    /* CBC, encrypted in two requests to check the chaining value */
    ops = _mock.ops;
    WH_TEST_RETURN_ON_FAIL(_AesStart(aes, keyId, _iv));
    WH_TEST_RETURN_ON_FAIL(_Cbc(c, aes, dma, 1, _msg, out, 32));
    WH_TEST_RETURN_ON_FAIL(
        _Cbc(c, aes, dma, 1, _msg + 32, out + 32, TEST_BLOCKS_SZ - 32));
    WH_TEST_ASSERT_RETURN(memcmp(out, e.cbc, TEST_BLOCKS_SZ) == 0);
    wc_AesFree(aes);
    WH_TEST_RETURN_ON_FAIL(_AesStart(aes, keyId, _iv));
    WH_TEST_RETURN_ON_FAIL(_Cbc(c, aes, dma, 0, out, back, TEST_BLOCKS_SZ));
    WH_TEST_ASSERT_RETURN(memcmp(back, _msg, TEST_BLOCKS_SZ) == 0);
    wc_AesFree(aes);
    CHECK_RAN(ops, hw);

    /* CTR, in two requests that split a block */
    ops = _mock.ops;
    WH_TEST_RETURN_ON_FAIL(_AesStart(aes, keyId, _iv));
    WH_TEST_RETURN_ON_FAIL(_Ctr(c, aes, dma, _msg, out, 20));
    WH_TEST_RETURN_ON_FAIL(
        _Ctr(c, aes, dma, _msg + 20, out + 20, TEST_CTR_SZ - 20));
    WH_TEST_ASSERT_RETURN(memcmp(out, e.ctr, TEST_CTR_SZ) == 0);
    wc_AesFree(aes);
    WH_TEST_RETURN_ON_FAIL(_AesStart(aes, keyId, _iv));
    WH_TEST_RETURN_ON_FAIL(_Ctr(c, aes, dma, out, back, TEST_CTR_SZ));
    WH_TEST_ASSERT_RETURN(memcmp(back, _msg, TEST_CTR_SZ) == 0);
    wc_AesFree(aes);
    CHECK_RAN(ops, hw);

    /* GCM with a 12-byte IV, a 16-byte IV, and a bad tag */
    ops = _mock.ops;
    WH_TEST_RETURN_ON_FAIL(_AesStart(aes, keyId, NULL));
    WH_TEST_RETURN_ON_FAIL(_Gcm(c, aes, dma, 1, _msg, out, TEST_GCM_SZ,
                                TEST_GCM_IV_SZ, NULL, tag));
    WH_TEST_ASSERT_RETURN(memcmp(out, e.gcm, TEST_GCM_SZ) == 0);
    WH_TEST_ASSERT_RETURN(memcmp(tag, e.gcmTag, AES_BLOCK_SIZE) == 0);
    WH_TEST_RETURN_ON_FAIL(_Gcm(c, aes, dma, 0, out, back, TEST_GCM_SZ,
                                TEST_GCM_IV_SZ, tag, NULL));
    WH_TEST_ASSERT_RETURN(memcmp(back, _msg, TEST_GCM_SZ) == 0);
    tag[0] ^= 0x01;
    WH_TEST_ASSERT_RETURN(AES_GCM_AUTH_E == _Gcm(c, aes, dma, 0, out, back,
                                                 TEST_GCM_SZ, TEST_GCM_IV_SZ,
                                                 tag, NULL));
    WH_TEST_RETURN_ON_FAIL(
        _Gcm(c, aes, dma, 1, _msg, out, TEST_GCM_SZ, sizeof(_iv), NULL, tag));
    WH_TEST_ASSERT_RETURN(memcmp(out, e.gcm16, TEST_GCM_SZ) == 0);
    WH_TEST_ASSERT_RETURN(memcmp(tag, e.gcm16Tag, AES_BLOCK_SIZE) == 0);
    wc_AesFree(aes);
    CHECK_RAN(ops, hw);

    /* CMAC in one request, and over several */
    ops = _mock.ops;
    WH_TEST_RETURN_ON_FAIL(_Cmac(c, keyId, dma, tag));
    WH_TEST_ASSERT_RETURN(memcmp(tag, e.cmac, AES_BLOCK_SIZE) == 0);
    CHECK_RAN(ops, hw);
    ops = _mock.ops;
    memset(tag, 0, sizeof(tag));
    WH_TEST_RETURN_ON_FAIL(_CmacSteps(c, keyId, dma, tag));
    WH_TEST_ASSERT_RETURN(memcmp(tag, e.cmac, AES_BLOCK_SIZE) == 0);
    CHECK_RAN(ops, hw);

    return WH_ERROR_OK;
}

/* ------------------------------------------------------------------------
 * Tests
 * ------------------------------------------------------------------------ */

/* GetInfo for every port key ID */
static int _whTest_PortKeyMap(TestCtx* t)
{
    whClientContext* c = t->pair[0].client;
    whPortKeyInfo    info;
    int              id;

    for (id = 1; id <= MOCK_SLOTS; id++) {
        if (id == MOCK_FIXED_SLOT) {
            WH_TEST_RETURN_ON_FAIL(
                _CheckInfo(c, id, 1, USAGE_AES_CMAC, WH_KEYUSER_GLOBAL));
        }
        else if ((id >= MOCK_LOAD_FIRST) && (id <= MOCK_LOAD_LAST)) {
            WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, id, 0, 0, 0));
        }
        else {
            /* The port didn't register this ID */
            WH_TEST_ASSERT_RETURN(
                WH_ERROR_NOTFOUND ==
                wh_Client_PortKeyGetInfo(c, PORTKEY(id), &info));
        }
    }

    /* ID 0 names no key */
    WH_TEST_ASSERT_RETURN(WH_ERROR_BADARGS ==
                          wh_Client_PortKeyGetInfo(c, PORTKEY(0), &info));

    /* The split request and response */
    memset(&info, 0, sizeof(info));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_PortKeyGetInfoRequest(c, PORTKEY(MOCK_FIXED_SLOT)));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyGetInfoResponse(c, &info));
    WH_TEST_ASSERT_RETURN(info.keyBits == 128);
    WH_TEST_ASSERT_RETURN(info.flags == USAGE_AES_CMAC);

    return WH_ERROR_OK;
}

/* Both clients can use the fixed key in K2, but neither can set or clear it */
static int _whTest_PortKeyFixed(TestCtx* t)
{
    whClientContext* c;
    whKeyId          src;
    int              i;
    int              dma;

    for (i = 0; i < 2; i++) {
        c = t->pair[i].client;

        for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
            WH_TEST_RETURN_ON_FAIL(
                _CheckModes(c, PORTKEY(MOCK_FIXED_SLOT), _fixedKey, dma, 1));
        }

        src = WH_KEYID_ERASED;
        WH_TEST_RETURN_ON_FAIL(
            _Cache(c, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));
        WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                              _Load(c, PORTKEY(MOCK_FIXED_SLOT), src));
        WH_TEST_ASSERT_RETURN(
            WH_ERROR_ACCESS ==
            wh_Client_PortKeyClear(c, PORTKEY(MOCK_FIXED_SLOT)));
        WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearAll(c));
        WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, MOCK_FIXED_SLOT, 1, USAGE_AES_CMAC,
                                          WH_KEYUSER_GLOBAL));
        WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src));
    }

    return WH_ERROR_OK;
}

/* Load a keystore key into a port key and use it in every mode */
static int _whTest_PortKeyLoadAndUse(TestCtx* t)
{
    whClientContext* c         = t->pair[0].client;
    whKeyId          src       = WH_KEYID_ERASED;
    whKeyId          portKeyId = PORTKEY(MOCK_LOAD_FIRST);
    Expected         e;
    Aes              aes[1];
    uint8_t          out[TEST_GCM_SZ];
    uint8_t          tag[AES_BLOCK_SIZE];
    int              dma;

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));

    /* The keystore key itself runs in software */
    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        WH_TEST_RETURN_ON_FAIL(_CheckModes(c, src, _keyA, dma, 0));
    }

    /* The split request and response */
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_PortKeyLoadFromKeystoreRequest(c, portKeyId, src));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyLoadFromKeystoreResponse(c));
    WH_TEST_RETURN_ON_FAIL(
        _CheckInfo(c, MOCK_LOAD_FIRST, 1, USAGE_AES_CMAC, CLIENT1_ID));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(t->pair[1].client, MOCK_LOAD_FIRST, 1,
                                      USAGE_AES_CMAC, CLIENT1_ID));

    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        WH_TEST_RETURN_ON_FAIL(_CheckModes(c, portKeyId, _keyA, dma, 1));
    }

    /* The wolfCrypt API works too: the client's crypto callback sends the
     * port keyId */
    WH_TEST_RETURN_ON_FAIL(_SwExpected(_keyA, &e));
    WH_TEST_RETURN_ON_FAIL(wc_AesInit(aes, NULL, c->devId));
    WH_TEST_RETURN_ON_FAIL(wh_Client_AesSetKeyId(aes, portKeyId));
    WH_TEST_RETURN_ON_FAIL(wc_AesGcmEncrypt(aes, out, _msg, TEST_GCM_SZ, _iv,
                                            TEST_GCM_IV_SZ, tag, sizeof(tag),
                                            _aad, sizeof(_aad)));
    wc_AesFree(aes);
    WH_TEST_ASSERT_RETURN(memcmp(out, e.gcm, TEST_GCM_SZ) == 0);
    WH_TEST_ASSERT_RETURN(memcmp(tag, e.gcmTag, AES_BLOCK_SIZE) == 0);

    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClear(c, portKeyId));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, MOCK_LOAD_FIRST, 0, 0, 0));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src));
    return WH_ERROR_OK;
}

/* Each client's own key, reloading, and keys that belong to the other
 * client */
static int _whTest_PortKeyOwner(TestCtx* t)
{
    whClientContext* c1    = t->pair[0].client;
    whClientContext* c2    = t->pair[1].client;
    whKeyId          src1  = WH_KEYID_ERASED;
    whKeyId          src2  = WH_KEYID_ERASED;
    whKeyId          src3  = WH_KEYID_ERASED;
    whKeyId          port1 = PORTKEY(MOCK_LOAD_FIRST);
    whKeyId          port2 = PORTKEY(MOCK_LOAD_LAST);

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src1));
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c2, USAGE_AES_CMAC, _keyB, sizeof(_keyB), &src2));

    /* Each client loads a key of its own */
    WH_TEST_RETURN_ON_FAIL(_Load(c1, port1, src1));
    WH_TEST_RETURN_ON_FAIL(_Load(c2, port2, src2));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c1, port1, _keyA));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c2, port2, _keyB));

    /* A client can't use, replace or clear the other client's key */
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == _TryEcb(c2, port1, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == _TryCmac(c2, port1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == _TryEcb(c1, port2, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == _Load(c2, port1, src2));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == wh_Client_PortKeyClear(c2, port1));
    WH_TEST_RETURN_ON_FAIL(
        _CheckInfo(c2, MOCK_LOAD_FIRST, 1, USAGE_AES_CMAC, CLIENT1_ID));

    /* The owner can load its key again. The copy then follows the new
     * source, so erasing the old one leaves it alone */
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, WH_NVM_FLAGS_USAGE_ENCRYPT, _keyC, sizeof(_keyC), &src3));
    WH_TEST_RETURN_ON_FAIL(_Load(c1, port1, src3));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c1, port1, _keyC));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c1, MOCK_LOAD_FIRST, 1,
                                      WH_NVM_FLAGS_USAGE_ENCRYPT, CLIENT1_ID));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyErase(c1, src1));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c1, port1, _keyC));

    /* ID 0 names no key, and the port didn't register ID 9 */
    WH_TEST_ASSERT_RETURN(WH_ERROR_BADARGS == _TryEcb(c1, PORTKEY(0), 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryEcb(c1, PORTKEY(9), 1));

    WH_TEST_RETURN_ON_FAIL(_ClearAll(t));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, src3));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c2, src2));
    return WH_ERROR_OK;
}

/* The copy keeps the source key's usage flags, checked for each AES mode and
 * CMAC, standard and DMA */
static int _whTest_PortKeyUsage(TestCtx* t)
{
    whClientContext* c = t->pair[0].client;
    Expected         e;
    uint8_t          tag[AES_BLOCK_SIZE];
    whKeyId          src1;
    whKeyId          src2;
    whKeyId          port1 = PORTKEY(MOCK_LOAD_FIRST);
    whKeyId          port2 = PORTKEY(MOCK_LOAD_LAST);
    whKeyId          src;
    int              mode;
    int              dma;

    WH_TEST_RETURN_ON_FAIL(_SwExpected(_keyA, &e));

    /* Encrypt only and decrypt only: each works one way in every AES mode but
     * CTR, which needs only encrypt, and AES-GCM decryption over DMA, which
     * needs both. Neither can do CMAC */
    src1 = WH_KEYID_ERASED;
    src2 = WH_KEYID_ERASED;
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, WH_NVM_FLAGS_USAGE_ENCRYPT, _keyA, sizeof(_keyA), &src1));
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, WH_NVM_FLAGS_USAGE_DECRYPT, _keyA, sizeof(_keyA), &src2));
    WH_TEST_RETURN_ON_FAIL(_Load(c, port1, src1));
    WH_TEST_RETURN_ON_FAIL(_Load(c, port2, src2));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, WH_KEYID_ID(port1), 1,
                                      WH_NVM_FLAGS_USAGE_ENCRYPT, CLIENT1_ID));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, WH_KEYID_ID(port2), 1,
                                      WH_NVM_FLAGS_USAGE_DECRYPT, CLIENT1_ID));
    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        for (mode = 0; mode < MODE_COUNT; mode++) {
            WH_TEST_RETURN_ON_FAIL(_TryAes(c, port1, mode, dma, 1, &e));
            if (mode == MODE_CTR) {
                WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                                      _TryAes(c, port2, mode, dma, 1, &e));
            }
            else if ((mode == MODE_GCM) && (dma != 0)) {
                WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                                      _TryAes(c, port1, mode, dma, 0, &e));
                WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                                      _TryAes(c, port2, mode, dma, 0, &e));
                WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                                      _TryAes(c, port2, mode, dma, 1, &e));
            }
            else {
                WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                                      _TryAes(c, port1, mode, dma, 0, &e));
                WH_TEST_RETURN_ON_FAIL(_TryAes(c, port2, mode, dma, 0, &e));
                WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                                      _TryAes(c, port2, mode, dma, 1, &e));
            }
        }
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _Cmac(c, port1, dma, tag));
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _CmacSteps(c, port1, dma, tag));
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _Cmac(c, port2, dma, tag));
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _CmacSteps(c, port2, dma, tag));
    }
    WH_TEST_RETURN_ON_FAIL(_ClearAll(t));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src1));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src2));

    /* Sign only can do CMAC but not AES. Verify only can do neither: every
     * CMAC request returns a tag or the CMAC state */
    src1 = WH_KEYID_ERASED;
    src2 = WH_KEYID_ERASED;
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, WH_NVM_FLAGS_USAGE_SIGN, _keyA, sizeof(_keyA), &src1));
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, WH_NVM_FLAGS_USAGE_VERIFY, _keyA, sizeof(_keyA), &src2));
    WH_TEST_RETURN_ON_FAIL(_Load(c, port1, src1));
    WH_TEST_RETURN_ON_FAIL(_Load(c, port2, src2));
    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        WH_TEST_RETURN_ON_FAIL(_Cmac(c, port1, dma, tag));
        WH_TEST_RETURN_ON_FAIL(_CmacSteps(c, port1, dma, tag));
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _Cmac(c, port2, dma, tag));
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _CmacSteps(c, port2, dma, tag));
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                              _TryAes(c, port1, MODE_ECB, dma, 1, &e));
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                              _TryAes(c, port2, MODE_ECB, dma, 0, &e));
    }
    WH_TEST_RETURN_ON_FAIL(_ClearAll(t));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src1));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src2));

    /* A key with no usage could never be used, so it isn't loaded */
    src = WH_KEYID_ERASED;
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, WH_NVM_FLAGS_NONE, _keyA, sizeof(_keyA), &src));
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _Load(c, port1, src));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, MOCK_LOAD_FIRST, 0, 0, 0));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src));

    /* A non-exportable key can be loaded: the key stays in the HSM */
    src = WH_KEYID_ERASED;
    WH_TEST_RETURN_ON_FAIL(_Cache(c,
                                  USAGE_AES_CMAC | WH_NVM_FLAGS_NONEXPORTABLE,
                                  _keyA, sizeof(_keyA), &src));
    WH_TEST_RETURN_ON_FAIL(_Load(c, port1, src));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c, port1, _keyA));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClear(c, port1));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src));

    return WH_ERROR_OK;
}

/* Evicting the source keeps the copy. Erasing or revoking it clears every
 * copy, but only copies of that client's key */
static int _whTest_PortKeySource(TestCtx* t)
{
    whClientContext* c1 = t->pair[0].client;
    whClientContext* c2 = t->pair[1].client;
    whKeyId          src;
    whKeyId          other;
    whKeyId          portKeyId = PORTKEY(MOCK_LOAD_FIRST);

    /* Evict */
    src = WH_KEYID_ERASED;
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));
    WH_TEST_RETURN_ON_FAIL(_Load(c1, portKeyId, src));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, src));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c1, portKeyId, _keyA));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClear(c1, portKeyId));

    /* Erase */
    src = WH_KEYID_ERASED;
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));
    WH_TEST_RETURN_ON_FAIL(_Load(c1, portKeyId, src));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyErase(c1, src));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c1, WH_KEYID_ID(portKeyId), 0, 0, 0));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryEcb(c1, portKeyId, 1));

    /* Revoke. A revoked key has no usage, so it can't be loaded again */
    src = WH_KEYID_ERASED;
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyB, sizeof(_keyB), &src));
    WH_TEST_RETURN_ON_FAIL(_Load(c1, portKeyId, src));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyRevoke(c1, src));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c1, WH_KEYID_ID(portKeyId), 0, 0, 0));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryEcb(c1, portKeyId, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _Load(c1, portKeyId, src));

    /* The other client's key with the same ID is a different key */
    src   = SRC_SHARED_ID;
    other = SRC_SHARED_ID;
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c2, USAGE_AES_CMAC, _keyB, sizeof(_keyB), &other));
    WH_TEST_RETURN_ON_FAIL(_Load(c1, portKeyId, src));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyErase(c2, other));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c1, portKeyId, _keyA));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClear(c1, portKeyId));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, src));

    return WH_ERROR_OK;
}

/* If the port can't clear a copy, erase, revoke and Clear report the error,
 * and the copy can't be used anyway. The server marks the key empty, and the
 * key stays in the slot until a load replaces it */
static int _whTest_PortKeyDeleteFails(TestCtx* t)
{
    whClientContext* c     = t->pair[0].client;
    whKeyId          src1  = WH_KEYID_ERASED;
    whKeyId          src2  = WH_KEYID_ERASED;
    whKeyId          src3  = WH_KEYID_ERASED;
    whKeyId          port1 = PORTKEY(MOCK_LOAD_FIRST);
    whKeyId          port2 = PORTKEY(MOCK_LOAD_LAST);

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src1));
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, USAGE_AES_CMAC, _keyB, sizeof(_keyB), &src2));
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, USAGE_AES_CMAC, _keyC, sizeof(_keyC), &src3));
    WH_TEST_RETURN_ON_FAIL(_Load(c, port1, src1));
    WH_TEST_RETURN_ON_FAIL(_Load(c, port2, src2));

    /* Erase. The key is still in the slot, but the server reports it empty */
    _mock.failDelete = 1;
    WH_TEST_ASSERT_RETURN(WC_HW_E == wh_Client_KeyErase(c, src1));
    _mock.failDelete = 0;
    WH_TEST_ASSERT_RETURN(_mock.loaded[WH_KEYID_ID(port1)] != 0);
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryEcb(c, port1, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryCmac(c, port1));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, WH_KEYID_ID(port1), 0, 0, 0));

    /* Revoke */
    _mock.failDelete = 1;
    WH_TEST_ASSERT_RETURN(WC_HW_E == wh_Client_KeyRevoke(c, src2));
    _mock.failDelete = 0;
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryEcb(c, port2, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryCmac(c, port2));

    /* A load replaces the old key */
    WH_TEST_RETURN_ON_FAIL(_Load(c, port1, src3));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c, port1, _keyC));

    /* Clear */
    _mock.failDelete = 1;
    WH_TEST_ASSERT_RETURN(WC_HW_E == wh_Client_PortKeyClear(c, port1));
    _mock.failDelete = 0;
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryEcb(c, port1, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                          wh_Client_PortKeyClear(c, port1));

    /* Load over both slots so they can be cleared. The revoked key can't be
     * evicted */
    WH_TEST_RETURN_ON_FAIL(_Load(c, port1, src3));
    WH_TEST_RETURN_ON_FAIL(_Load(c, port2, src3));
    WH_TEST_RETURN_ON_FAIL(_ClearAll(t));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src3));
    return WH_ERROR_OK;
}

/* If the port fails a load over a loaded key, the slot may hold either key,
 * so the server clears the port key and reports the error */
static int _whTest_PortKeyImportFails(TestCtx* t)
{
    whClientContext* c     = t->pair[0].client;
    whKeyId          src1  = WH_KEYID_ERASED;
    whKeyId          src2  = WH_KEYID_ERASED;
    whKeyId          port1 = PORTKEY(MOCK_LOAD_FIRST);

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src1));
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, WH_NVM_FLAGS_USAGE_DECRYPT, _keyB, sizeof(_keyB), &src2));
    WH_TEST_RETURN_ON_FAIL(_Load(c, port1, src1));

    /* The mock writes the new key into the slot, then fails */
    _mock.failImport = 1;
    WH_TEST_ASSERT_RETURN(WC_HW_E == _Load(c, port1, src2));
    _mock.failImport = 0;
    WH_TEST_ASSERT_RETURN(_mock.loaded[WH_KEYID_ID(port1)] == 0);
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryEcb(c, port1, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryCmac(c, port1));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, WH_KEYID_ID(port1), 0, 0, 0));

    /* The key can be loaded again */
    WH_TEST_RETURN_ON_FAIL(_Load(c, port1, src1));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c, port1, _keyA));

    WH_TEST_RETURN_ON_FAIL(_ClearAll(t));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src1));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src2));
    return WH_ERROR_OK;
}

/* Sources and targets the server or the port refuses */
static int _whTest_PortKeyRefused(TestCtx* t)
{
    whClientContext* c         = t->pair[0].client;
    whServerContext* server    = t->pair[0].server;
    whKeyId          src       = WH_KEYID_ERASED;
    whKeyId          src256    = WH_KEYID_ERASED;
    whKeyId          portKeyId = PORTKEY(MOCK_LOAD_FIRST);
    whNvmMetadata    meta[1];
    int              ret;

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));

    /* Sources: a port key, a missing key, and no key at all */
    WH_TEST_ASSERT_RETURN(WH_ERROR_BADARGS ==
                          _Load(c, portKeyId, PORTKEY(MOCK_FIXED_SLOT)));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                          _Load(c, portKeyId, SRC_MISSING_ID));
    WH_TEST_ASSERT_RETURN(WH_ERROR_BADARGS ==
                          _Load(c, portKeyId, WH_KEYID_ERASED));

    /* The port takes only AES-128 keys */
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, USAGE_AES_CMAC, _key256, sizeof(_key256), &src256));
    WH_TEST_ASSERT_RETURN(BAD_FUNC_ARG == _Load(c, portKeyId, src256));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, MOCK_LOAD_FIRST, 0, 0, 0));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src256));

    /* Targets: ID 0, IDs the port didn't register, and the fixed key */
    WH_TEST_ASSERT_RETURN(WH_ERROR_BADARGS == _Load(c, PORTKEY(0), src));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _Load(c, PORTKEY(1), src));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _Load(c, PORTKEY(5), src));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _Load(c, PORTKEY(9), src));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          _Load(c, PORTKEY(MOCK_FIXED_SLOT), src));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, MOCK_LOAD_FIRST, 0, 0, 0));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c, MOCK_LOAD_LAST, 0, 0, 0));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src));

    /* A trusted key is refused like for every client keystore operation. Only
     * the server can make one */
    memset(meta, 0, sizeof(meta));
    meta->id    = WH_MAKE_KEYID(WH_KEYTYPE_CRYPTO, CLIENT1_ID, SRC_TRUSTED_ID);
    meta->flags = WH_NVM_FLAGS_USAGE_ENCRYPT | WH_NVM_FLAGS_TRUSTED;
    meta->len   = AES_128_KEY_SIZE;
    ret         = WH_SERVER_NVM_LOCK(server);
    if (ret == WH_ERROR_OK) {
        ret = wh_Server_KeystoreCacheKey(server, meta, _keyA);
        (void)WH_SERVER_NVM_UNLOCK(server);
    } /* WH_SERVER_NVM_LOCK() */
    WH_TEST_RETURN_ON_FAIL(ret);
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          _Load(c, portKeyId, SRC_TRUSTED_ID));
    ret = WH_SERVER_NVM_LOCK(server);
    if (ret == WH_ERROR_OK) {
        ret = wh_Server_KeystoreEvictKey(server, meta->id);
        (void)WH_SERVER_NVM_UNLOCK(server);
    } /* WH_SERVER_NVM_LOCK() */
    WH_TEST_RETURN_ON_FAIL(ret);

    return WH_ERROR_OK;
}

/* Clear and ClearAll */
static int _whTest_PortKeyClear(TestCtx* t)
{
    whClientContext* c1    = t->pair[0].client;
    whClientContext* c2    = t->pair[1].client;
    whKeyId          src1  = WH_KEYID_ERASED;
    whKeyId          src2  = WH_KEYID_ERASED;
    whKeyId          port1 = PORTKEY(MOCK_LOAD_FIRST);
    whKeyId          port2 = PORTKEY(MOCK_LOAD_LAST);

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src1));
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c2, USAGE_AES_CMAC, _keyB, sizeof(_keyB), &src2));
    WH_TEST_RETURN_ON_FAIL(_Load(c1, port1, src1));
    WH_TEST_RETURN_ON_FAIL(_Load(c2, port2, src2));

    /* Only the owner can clear a key, nobody can clear the fixed key, and ID 0
     * isn't a key to clear */
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == wh_Client_PortKeyClear(c1, port2));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          wh_Client_PortKeyClear(c1, PORTKEY(MOCK_FIXED_SLOT)));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                          wh_Client_PortKeyClear(c1, PORTKEY(9)));
    WH_TEST_ASSERT_RETURN(WH_ERROR_BADARGS ==
                          wh_Client_PortKeyClearRequest(c1, PORTKEY(0)));

    /* The split request and response. The key is then gone */
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearRequest(c1, port1));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearResponse(c1));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c1, WH_KEYID_ID(port1), 0, 0, 0));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == _TryEcb(c1, port1, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                          wh_Client_PortKeyClear(c1, port1));

    /* ClearAll, here as a split request and response, clears only the
     * caller's keys */
    WH_TEST_RETURN_ON_FAIL(_Load(c1, port1, src1));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearAllRequest(c1));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearAllResponse(c1));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c1, WH_KEYID_ID(port1), 0, 0, 0));
    WH_TEST_RETURN_ON_FAIL(
        _CheckInfo(c1, WH_KEYID_ID(port2), 1, USAGE_AES_CMAC, CLIENT2_ID));
    WH_TEST_RETURN_ON_FAIL(
        _CheckInfo(c1, MOCK_FIXED_SLOT, 1, USAGE_AES_CMAC, WH_KEYUSER_GLOBAL));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c2, port2, _keyB));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearAll(c2));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c1, WH_KEYID_ID(port2), 0, 0, 0));

    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, src1));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c2, src2));
    return WH_ERROR_OK;
}

#ifdef WOLFHSM_CFG_GLOBAL_KEYS
/* A key loaded with the global flag is shared: every client can use it, and
 * clearing it takes the global flag too */
static int _whTest_PortKeyShared(TestCtx* t)
{
    whClientContext* c1  = t->pair[0].client;
    whClientContext* c2  = t->pair[1].client;
    whKeyId          src = WH_KEYID_ERASED;
    whKeyId portKeyId = WH_CLIENT_KEYID_MAKE_GLOBAL(PORTKEY(MOCK_LOAD_FIRST));

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));
    WH_TEST_RETURN_ON_FAIL(_Load(c1, portKeyId, src));
    WH_TEST_RETURN_ON_FAIL(
        _CheckInfo(c2, MOCK_LOAD_FIRST, 1, USAGE_AES_CMAC, WH_KEYUSER_GLOBAL));

    /* Both clients can use it, by either form of the ID */
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c1, portKeyId, _keyA));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c2, portKeyId, _keyA));
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c2, PORTKEY(MOCK_LOAD_FIRST), _keyA));
    WH_TEST_RETURN_ON_FAIL(_TryCmac(c2, portKeyId));

    /* ClearAll and a clear without the global flag leave it */
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearAll(c1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          wh_Client_PortKeyClear(c2, PORTKEY(MOCK_LOAD_FIRST)));
    WH_TEST_RETURN_ON_FAIL(
        _CheckInfo(c1, MOCK_LOAD_FIRST, 1, USAGE_AES_CMAC, WH_KEYUSER_GLOBAL));

    /* Any client can clear it with the global flag */
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClear(c2, portKeyId));
    WH_TEST_RETURN_ON_FAIL(_CheckInfo(c1, MOCK_LOAD_FIRST, 0, 0, 0));

    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, src));
    return WH_ERROR_OK;
}
#endif /* WOLFHSM_CFG_GLOBAL_KEYS */

/* If the port loses a key the server still records, requests fail rather than
 * run in software without the key */
static int _whTest_PortKeyNoFallback(TestCtx* t)
{
    whClientContext* c         = t->pair[0].client;
    whKeyId          src       = WH_KEYID_ERASED;
    whKeyId          portKeyId = PORTKEY(MOCK_LOAD_FIRST);
    int              slot;

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));
    WH_TEST_RETURN_ON_FAIL(_Load(c, portKeyId, src));
    slot = (int)WH_KEYID_ID(portKeyId);

    _mock.loaded[slot] = 0;
    WH_TEST_ASSERT_RETURN(WC_HW_E == _TryEcb(c, portKeyId, 1));
    WH_TEST_ASSERT_RETURN(WC_HW_E == _TryCmac(c, portKeyId));
    _mock.loaded[slot] = 1;
    WH_TEST_RETURN_ON_FAIL(_EcbMatches(c, portKeyId, _keyA));

    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClear(c, portKeyId));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src));
    return WH_ERROR_OK;
}

/* A one-shot CMAC with a software key, in the request or in the keystore, right
 * after one with a port key. Both requests take the same path with nothing
 * in between, so the server's Cmac for the second starts out holding the
 * first's key reference. The mock fails if it gets through */
static int _whTest_PortKeyCmacAfterPort(TestCtx* t)
{
    whClientContext* c   = t->pair[0].client;
    whKeyId          src = WH_KEYID_ERASED;
    Expected         e;
    Cmac             port[1];
    Cmac             sw[1];
    uint8_t          tag[AES_BLOCK_SIZE];
    int              dma;

    WH_TEST_RETURN_ON_FAIL(_SwExpected(_keyA, &e));
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));
    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        /* Key in the request */
        WH_TEST_RETURN_ON_FAIL(_CmacStart(c, port, PORTKEY(MOCK_FIXED_SLOT)));
        WH_TEST_RETURN_ON_FAIL(_CmacStart(c, sw, WH_KEYID_ERASED));
        WH_TEST_RETURN_ON_FAIL(_CmacGenerate(c, port, NULL, dma, tag));
        WH_TEST_RETURN_ON_FAIL(_CmacGenerate(c, sw, _keyA, dma, tag));
        WH_TEST_ASSERT_RETURN(memcmp(tag, e.cmac, AES_BLOCK_SIZE) == 0);
        (void)wc_CmacFree(port);
        (void)wc_CmacFree(sw);

        /* Key in the keystore */
        WH_TEST_RETURN_ON_FAIL(_CmacStart(c, port, PORTKEY(MOCK_FIXED_SLOT)));
        WH_TEST_RETURN_ON_FAIL(_CmacStart(c, sw, src));
        WH_TEST_RETURN_ON_FAIL(_CmacGenerate(c, port, NULL, dma, tag));
        WH_TEST_RETURN_ON_FAIL(_CmacGenerate(c, sw, NULL, dma, tag));
        WH_TEST_ASSERT_RETURN(memcmp(tag, e.cmac, AES_BLOCK_SIZE) == 0);
        (void)wc_CmacFree(port);
        (void)wc_CmacFree(sw);
    }
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c, src));
    return WH_ERROR_OK;
}

#ifdef WOLFHSM_CFG_KEYWRAP
/* Wrapped size of an AES-128 key */
#define TEST_WRAPPED_SZ \
    (WH_KEYWRAP_AES_GCM_HEADER_SIZE + sizeof(whNvmMetadata) + AES_128_KEY_SIZE)

/* Wrap _keyB under kekId, then unwrap it and check the round trip */
static int _WrapRoundTrip(whClientContext* c, whKeyId kekId)
{
    whNvmMetadata meta;
    whNvmMetadata outMeta;
    uint8_t       wrapped[TEST_WRAPPED_SZ];
    uint16_t      wrappedSz = sizeof(wrapped);
    uint8_t       key[AES_128_KEY_SIZE];
    uint16_t      keySz = sizeof(key);
    int           ret;

    memset(&meta, 0, sizeof(meta));
    meta.id    = WH_CLIENT_KEYID_MAKE_WRAPPED_META(c->comm->client_id, 0x30);
    meta.len   = AES_128_KEY_SIZE;
    meta.flags = WH_NVM_FLAGS_USAGE_ENCRYPT;

    ret = wh_Client_KeyWrap(c, WC_CIPHER_AES_GCM, kekId, _keyB, sizeof(_keyB),
                            &meta, wrapped, &wrappedSz);
    if (ret == WH_ERROR_OK) {
        ret = wh_Client_KeyUnwrapAndExport(c, WC_CIPHER_AES_GCM, kekId, wrapped,
                                           wrappedSz, &outMeta, key, &keySz);
    }
    if (ret == WH_ERROR_OK) {
        WH_TEST_ASSERT_RETURN(keySz == sizeof(_keyB));
        WH_TEST_ASSERT_RETURN(memcmp(key, _keyB, sizeof(_keyB)) == 0);
    }
    return ret;
}

/* Port keys as key wrap KEKs. The fixed key is trusted, since no client can
 * set or read it, so it also works for wrap-export and unwrap-and-cache. A
 * client-loaded key is an ordinary KEK, since the client may know its bytes.
 * Either needs WRAP usage, and a WRAP-only key is not a cipher key */
static int _whTest_PortKeyKek(TestCtx* t)
{
    whClientContext* c1        = t->pair[0].client;
    whClientContext* c2        = t->pair[1].client;
    whKeyId          src       = WH_KEYID_ERASED;
    whKeyId          plainSrc  = WH_KEYID_ERASED;
    whKeyId          cachedId  = WH_KEYID_ERASED;
    whKeyId          portKeyId = PORTKEY(MOCK_LOAD_FIRST);
    whNvmMetadata    meta;
    uint8_t          wrapped[TEST_WRAPPED_SZ];
    uint16_t         wrappedSz = sizeof(wrapped);
    uint8_t          data[]    = "port KEK data";
    uint8_t          wrappedData[WH_KEYWRAP_AES_GCM_HEADER_SIZE + sizeof(data)];
    uint32_t         wrappedDataSz = sizeof(wrappedData);
    uint8_t          dataOut[sizeof(data)];
    uint32_t         dataOutSz = sizeof(dataOut);
    int              ops;

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &plainSrc));

    /* The fixed key as a WRAP-only KEK. The engine runs every wrap step with
     * the key in its slot */
    WH_TEST_RETURN_ON_FAIL(
        _Reboot(t, WH_KEYUSER_GLOBAL, WH_NVM_FLAGS_USAGE_WRAP));
    ops = _mock.ops;
    WH_TEST_RETURN_ON_FAIL(_WrapRoundTrip(c2, PORTKEY(MOCK_FIXED_SLOT)));
    WH_TEST_ASSERT_RETURN(_mock.ops == ops + 2);

    /* It is trusted: wrap-export a server-held key, then cache it back */
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyWrapExport(
        c1, WC_CIPHER_AES_GCM, plainSrc, WH_KEYTYPE_CRYPTO,
        PORTKEY(MOCK_FIXED_SLOT), wrapped, &wrappedSz));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyUnwrapAndCache(
        c1, WC_CIPHER_AES_GCM, PORTKEY(MOCK_FIXED_SLOT), wrapped, wrappedSz,
        &cachedId));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, cachedId));

    /* WRAP-only, so not a cipher key */
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                          _TryEcb(c1, PORTKEY(MOCK_FIXED_SLOT), 1));

    /* The usual fixed key has no WRAP usage */
    WH_TEST_RETURN_ON_FAIL(_Reboot(t, WH_KEYUSER_GLOBAL, USAGE_AES_CMAC));
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                          _WrapRoundTrip(c1, PORTKEY(MOCK_FIXED_SLOT)));

    /* A client-loaded WRAP key is an ordinary KEK */
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, WH_NVM_FLAGS_USAGE_WRAP, _keyC, sizeof(_keyC), &src));
    WH_TEST_RETURN_ON_FAIL(_Load(c1, portKeyId, src));
    WH_TEST_RETURN_ON_FAIL(_WrapRoundTrip(c1, portKeyId));
    WH_TEST_RETURN_ON_FAIL(wh_Client_DataWrap(c1, WC_CIPHER_AES_GCM, portKeyId,
                                              data, sizeof(data), wrappedData,
                                              &wrappedDataSz));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_DataUnwrap(c1, WC_CIPHER_AES_GCM, portKeyId, wrappedData,
                             wrappedDataSz, dataOut, &dataOutSz));
    WH_TEST_ASSERT_RETURN((dataOutSz == sizeof(data)) &&
                          (memcmp(dataOut, data, sizeof(data)) == 0));

    /* Not trusted: the client may know its bytes */
    wrappedSz = sizeof(wrapped);
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          wh_Client_KeyWrapExport(c1, WC_CIPHER_AES_GCM,
                                                  plainSrc, WH_KEYTYPE_CRYPTO,
                                                  portKeyId, wrapped,
                                                  &wrappedSz));
    memset(&meta, 0, sizeof(meta));
    meta.id   = WH_CLIENT_KEYID_MAKE_WRAPPED_META(c1->comm->client_id, 0x30);
    meta.len  = AES_128_KEY_SIZE;
    wrappedSz = sizeof(wrapped);
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyWrap(c1, WC_CIPHER_AES_GCM, portKeyId,
                                             _keyB, sizeof(_keyB), &meta,
                                             wrapped, &wrappedSz));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          wh_Client_KeyUnwrapAndCache(c1, WC_CIPHER_AES_GCM,
                                                      portKeyId, wrapped,
                                                      wrappedSz, &cachedId));

    /* WRAP-only, and only for its owner */
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE == _TryEcb(c1, portKeyId, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == _WrapRoundTrip(c2, portKeyId));

    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClear(c1, portKeyId));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, src));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, plainSrc));
    return WH_ERROR_OK;
}
#endif /* WOLFHSM_CFG_KEYWRAP */

/* A fixed key registered for one client: only that client can use it, and no
 * client can set or clear it */
static int _whTest_PortKeyFixedOwner(TestCtx* t)
{
    whClientContext* c1  = t->pair[0].client;
    whClientContext* c2  = t->pair[1].client;
    whKeyId          src = WH_KEYID_ERASED;

    WH_TEST_RETURN_ON_FAIL(_Reboot(t, CLIENT1_ID, USAGE_AES_CMAC));
    WH_TEST_RETURN_ON_FAIL(
        _CheckInfo(c2, MOCK_FIXED_SLOT, 1, USAGE_AES_CMAC, CLIENT1_ID));

    WH_TEST_RETURN_ON_FAIL(
        _CheckModes(c1, PORTKEY(MOCK_FIXED_SLOT), _fixedKey, 0, 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          _TryEcb(c2, PORTKEY(MOCK_FIXED_SLOT), 1));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          _TryCmac(c2, PORTKEY(MOCK_FIXED_SLOT)));

    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          _Load(c1, PORTKEY(MOCK_FIXED_SLOT), src));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          wh_Client_PortKeyClear(c1, PORTKEY(MOCK_FIXED_SLOT)));
    WH_TEST_RETURN_ON_FAIL(wh_Client_PortKeyClearAll(c1));
    WH_TEST_RETURN_ON_FAIL(
        _CheckInfo(c1, MOCK_FIXED_SLOT, 1, USAGE_AES_CMAC, CLIENT1_ID));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, src));

    /* Back to a shared fixed key */
    return _Reboot(t, WH_KEYUSER_GLOBAL, USAGE_AES_CMAC);
}

/* By-value keys: the port exports their bytes, and the server runs every
 * operation with them like a keystore key, so the engine never runs them. The
 * usual checks still come first */
static int _whTest_PortKeyByValue(TestCtx* t)
{
    whClientContext* c1  = t->pair[0].client;
    whClientContext* c2  = t->pair[1].client;
    whKeyId          src = WH_KEYID_ERASED;
    int              dma;
    int              calls;

    /* Shared by both clients, for AES and CMAC */
    WH_TEST_RETURN_ON_FAIL(wh_PortKey_RegisterFixed(
        t->portKey,
        WH_MAKE_KEYID(WH_KEYTYPE_PORT, WH_KEYUSER_GLOBAL, MOCK_BYVALUE_ID),
        USAGE_AES_CMAC, AES_128_KEY_SIZE, WH_PORTKEY_ACCESS_BY_VALUE));
    WH_TEST_RETURN_ON_FAIL(
        _CheckInfo(c2, MOCK_BYVALUE_ID, 1, USAGE_AES_CMAC, WH_KEYUSER_GLOBAL));

    /* Every mode matches software, and the engine runs none of them */
    for (dma = 0; dma < WH_TEST_DMA_MODE_CNT; dma++) {
        WH_TEST_RETURN_ON_FAIL(
            _CheckModes(c1, PORTKEY(MOCK_BYVALUE_ID), _byValueKey, dma, 0));
        WH_TEST_RETURN_ON_FAIL(
            _CheckModes(c2, PORTKEY(MOCK_BYVALUE_ID), _byValueKey, dma, 0));
    }

    /* Clients can't load a key into it or clear it */
    WH_TEST_RETURN_ON_FAIL(
        _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &src));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          _Load(c1, PORTKEY(MOCK_BYVALUE_ID), src));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          wh_Client_PortKeyClear(c1, PORTKEY(MOCK_BYVALUE_ID)));
    WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, src));
    WH_TEST_RETURN_ON_FAIL(
        _EcbMatches(c1, PORTKEY(MOCK_BYVALUE_ID), _byValueKey));

    /* The port's error comes back to the client */
    calls        = _byValueCalls;
    _byValueFail = MOCK_PORT_ERROR;
    WH_TEST_ASSERT_RETURN(MOCK_PORT_ERROR ==
                          _TryEcb(c1, PORTKEY(MOCK_BYVALUE_ID), 1));
    WH_TEST_ASSERT_RETURN(MOCK_PORT_ERROR ==
                          _TryCmac(c1, PORTKEY(MOCK_BYVALUE_ID)));
    _byValueFail = 0;
    WH_TEST_ASSERT_RETURN(_byValueCalls == calls + 2);

    /* A refused request never reaches the port */
    WH_TEST_RETURN_ON_FAIL(wh_PortKey_RegisterFixed(
        t->portKey,
        WH_MAKE_KEYID(WH_KEYTYPE_PORT, CLIENT1_ID, MOCK_BYVALUE_OWNED_ID),
        WH_NVM_FLAGS_USAGE_ENCRYPT, AES_128_KEY_SIZE,
        WH_PORTKEY_ACCESS_BY_VALUE));
    calls = _byValueCalls;
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                          _TryEcb(c1, PORTKEY(MOCK_BYVALUE_OWNED_ID), 0));
    WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                          _TryCmac(c1, PORTKEY(MOCK_BYVALUE_OWNED_ID)));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          _TryEcb(c2, PORTKEY(MOCK_BYVALUE_OWNED_ID), 1));
    WH_TEST_ASSERT_RETURN(_byValueCalls == calls);
    WH_TEST_RETURN_ON_FAIL(_TryEcb(c1, PORTKEY(MOCK_BYVALUE_OWNED_ID), 1));
    WH_TEST_ASSERT_RETURN(_byValueCalls == calls + 1);

#ifdef WOLFHSM_CFG_CRYPTO_AFFINITY
    /* With software affinity a by-value key still runs, but a key used by
     * reference can't */
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_SetCryptoAffinity(c1, WH_CRYPTO_AFFINITY_SW));
    WH_TEST_RETURN_ON_FAIL(
        _EcbMatches(c1, PORTKEY(MOCK_BYVALUE_ID), _byValueKey));
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND ==
                          _TryEcb(c1, PORTKEY(MOCK_FIXED_SLOT), 1));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_SetCryptoAffinity(c1, WH_CRYPTO_AFFINITY_HW));
#endif /* WOLFHSM_CFG_CRYPTO_AFFINITY */

#ifdef WOLFHSM_CFG_KEYWRAP
    {
        whKeyId  plainSrc = WH_KEYID_ERASED;
        whKeyId  cachedId = WH_KEYID_ERASED;
        uint8_t  wrapped[TEST_WRAPPED_SZ];
        uint16_t wrappedSz = sizeof(wrapped);
        int      ops;

        /* A by-value WRAP key is a trusted KEK, run in software too */
        WH_TEST_RETURN_ON_FAIL(wh_PortKey_RegisterFixed(
            t->portKey,
            WH_MAKE_KEYID(WH_KEYTYPE_PORT, WH_KEYUSER_GLOBAL,
                          MOCK_BYVALUE_KEK_ID),
            WH_NVM_FLAGS_USAGE_WRAP, AES_256_KEY_SIZE,
            WH_PORTKEY_ACCESS_BY_VALUE));
        WH_TEST_RETURN_ON_FAIL(
            _Cache(c1, USAGE_AES_CMAC, _keyA, sizeof(_keyA), &plainSrc));
        ops = _mock.ops;
        WH_TEST_RETURN_ON_FAIL(
            _WrapRoundTrip(c2, PORTKEY(MOCK_BYVALUE_KEK_ID)));
        WH_TEST_RETURN_ON_FAIL(wh_Client_KeyWrapExport(
            c1, WC_CIPHER_AES_GCM, plainSrc, WH_KEYTYPE_CRYPTO,
            PORTKEY(MOCK_BYVALUE_KEK_ID), wrapped, &wrappedSz));
        WH_TEST_RETURN_ON_FAIL(wh_Client_KeyUnwrapAndCache(
            c1, WC_CIPHER_AES_GCM, PORTKEY(MOCK_BYVALUE_KEK_ID), wrapped,
            wrappedSz, &cachedId));
        WH_TEST_ASSERT_RETURN(_mock.ops == ops);
        WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, cachedId));
        WH_TEST_RETURN_ON_FAIL(wh_Client_KeyEvict(c1, plainSrc));

        /* WRAP only, so not a cipher key */
        WH_TEST_ASSERT_RETURN(WH_ERROR_USAGE ==
                              _TryEcb(c1, PORTKEY(MOCK_BYVALUE_KEK_ID), 1));
    }
#endif /* WOLFHSM_CFG_KEYWRAP */

    /* Drop the by-value keys */
    return _Reboot(t, WH_KEYUSER_GLOBAL, USAGE_AES_CMAC);
}

int whTest_PortKeyCrypto(void* ctx)
{
    TestCtx* t = &_testCtx;
    int      ret;

    (void)ctx;

    ret = _Setup(t);
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyMap(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyFixed(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyLoadAndUse(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyOwner(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyUsage(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeySource(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyDeleteFails(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyImportFails(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyRefused(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyClear(t);
    }
#ifdef WOLFHSM_CFG_GLOBAL_KEYS
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyShared(t);
    }
#endif
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyNoFallback(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyCmacAfterPort(t);
    }
#ifdef WOLFHSM_CFG_KEYWRAP
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyKek(t);
    }
#endif
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyFixedOwner(t);
    }
    if (ret == WH_ERROR_OK) {
        ret = _whTest_PortKeyByValue(t);
    }

    _Cleanup(t);

    return ret;
}

#endif /* WOLFHSM_CFG_ENABLE_CLIENT && WOLFHSM_CFG_ENABLE_SERVER &&   \
          WOLFHSM_CFG_PORTKEY_LOAD && HAVE_AES_ECB && HAVE_AES_CBC && \
          WOLFSSL_AES_COUNTER && HAVE_AESGCM && WOLFSSL_CMAC &&       \
          WOLFSSL_AES_DIRECT */
