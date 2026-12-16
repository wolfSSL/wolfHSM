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
 * test-refactor/server/wh_test_she_server.c
 *
 * Server-side SHE test suite. Exercises internal server SHE
 * behavior through direct server API calls against the shared
 * server context: the master ECU key metadata fallback and the
 * per-action request-size validation in the SHE handlers.
 */

#include "wolfhsm/wh_settings.h"

#if defined(WOLFHSM_CFG_SHE_EXTENSION) && !defined(WOLFHSM_CFG_NO_CRYPTO)

#include <stdint.h>
#include <string.h>

#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_server.h"
#include "wolfhsm/wh_server_keystore.h"
#include "wolfhsm/wh_server_she.h"
#include "wolfhsm/wh_she_common.h"
#include "wolfhsm/wh_she_crypto.h"
#include "wolfhsm/wh_message.h"
#include "wolfhsm/wh_message_she.h"
#include "wolfhsm/wh_comm.h"

#include "wh_test_common.h"
#include "wh_test_list.h"

/* Values from the wh_server_she.c internal WH_SHE_SB_STATE enum.
 * Mirrored here since the enum is private to that translation unit. */
#define TEST_SHE_SB_STATE_INIT 0
#define TEST_SHE_SB_STATE_SUCCESS 3


/*
 * Reading the master ECU key when it has never been provisioned must
 * succeed and return an all-zero key with correctly populated metadata.
 */
int whTest_SheMasterEcuKeyFallback(whServerContext* server)
{
    int           ret;
    whNvmMetadata outMeta[1]            = {0};
    uint8_t       keyBuf[WH_SHE_KEY_SZ] = {0};
    uint32_t      keySz                 = sizeof(keyBuf);
    uint8_t       zeros[WH_SHE_KEY_SZ]  = {0};
    whKeyId       masterEcuKeyId;

    if (server == NULL) {
        return WH_ERROR_BADARGS;
    }

    masterEcuKeyId =
        WH_SHE_MAKE_KEYID(server->comm->client_id, WH_SHE_MASTER_ECU_KEY_ID);

    /* Fill keyBuf with non-zero to ensure it gets overwritten */
    memset(keyBuf, 0xFF, sizeof(keyBuf));

    ret = wh_Server_KeystoreReadKey(server, masterEcuKeyId, outMeta, keyBuf,
                                    &keySz);

    WH_TEST_ASSERT_RETURN(ret == 0);
    WH_TEST_ASSERT_RETURN(keySz == WH_SHE_KEY_SZ);
    WH_TEST_ASSERT_RETURN(memcmp(keyBuf, zeros, WH_SHE_KEY_SZ) == 0);
    WH_TEST_ASSERT_RETURN(outMeta->len == WH_SHE_KEY_SZ);
    WH_TEST_ASSERT_RETURN(outMeta->id == masterEcuKeyId);

    WH_TEST_PRINT("SHE master ECU key fallback metadata test SUCCESS\n");

    return 0;
}


/*
 * Test that SHE server handlers reject requests with an invalid
 * req_size while still producing an action-specific response packet.
 * Each handler is called directly via wh_Server_HandleSheRequest()
 * with a realistic but incorrectly sized request packet.
 */
int whTest_SheReqSizeChecking(whServerContext* server)
{
    int      ret       = 0;
    uint16_t req_size  = 0;
    uint16_t resp_size = 0;

    /* Buffers for request and response packets */
    uint8_t req_packet[WOLFHSM_CFG_COMM_DATA_LEN];
    uint8_t resp_packet[WOLFHSM_CFG_COMM_DATA_LEN];

    if (server == NULL) {
        return WH_ERROR_BADARGS;
    }

    /* Set client ID for direct handler invocation. */
    server->comm->client_id = 1;

    /*
     * Set SHE state so _ReportInvalidSheState allows requests through.
     * WH_SHE_SET_UID always passes the state gate, but most other handlers
     * require uidSet=1 and sbState=WH_SHE_SB_SUCCESS.
     */
    server->she->uidSet  = 1;
    server->she->sbState = TEST_SHE_SB_STATE_SUCCESS;

    /*
     * Test 1: WH_SHE_SET_UID with truncated request.
     * Populate a valid UID in the packet, but pass req_size one byte short.
     */
    {
        whMessageShe_SetUidRequest* req =
            (whMessageShe_SetUidRequest*)req_packet;
        whMessageShe_SetUidResponse* setUidResp =
            (whMessageShe_SetUidResponse*)resp_packet;
        memset(setUidResp, 0, sizeof(*setUidResp));
        memset(req->uid, 0xAA, WH_SHE_UID_SZ);
        req_size = sizeof(whMessageShe_SetUidRequest) - 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_SET_UID, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*setUidResp));
        WH_TEST_ASSERT_RETURN(setUidResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 2: WH_SHE_SECURE_BOOT_INIT with truncated request.
     * Set a valid bootloader size, but pass req_size one byte short.
     */
    {
        whMessageShe_SecureBootInitRequest* req =
            (whMessageShe_SecureBootInitRequest*)req_packet;
        whMessageShe_SecureBootInitResponse* secureBootInitResp =
            (whMessageShe_SecureBootInitResponse*)resp_packet;
        /* The state gate allows SECURE_BOOT_INIT through regardless of
         * sbState; we are testing the size check which happens first. */
        memset(secureBootInitResp, 0, sizeof(*secureBootInitResp));
        req->sz = 256;
        req_size = sizeof(whMessageShe_SecureBootInitRequest) - 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_SECURE_BOOT_INIT, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*secureBootInitResp));
        WH_TEST_ASSERT_RETURN(secureBootInitResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /* Secure boot failure resets sbState to SB_INIT, restore it */
    server->she->sbState = TEST_SHE_SB_STATE_SUCCESS;

    /*
     * Test 3: WH_SHE_SECURE_BOOT_UPDATE with truncated fixed header.
     * Set a valid chunk size but pass req_size smaller than the header.
     */
    {
        whMessageShe_SecureBootUpdateRequest* req =
            (whMessageShe_SecureBootUpdateRequest*)req_packet;
        whMessageShe_SecureBootUpdateResponse* secureBootUpdateResp =
            (whMessageShe_SecureBootUpdateResponse*)resp_packet;
        memset(secureBootUpdateResp, 0, sizeof(*secureBootUpdateResp));
        req->sz = 64;
        req_size = sizeof(whMessageShe_SecureBootUpdateRequest) - 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_SECURE_BOOT_UPDATE, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*secureBootUpdateResp));
        WH_TEST_ASSERT_RETURN(secureBootUpdateResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /* Secure boot failure resets sbState to SB_INIT, restore it */
    server->she->sbState = TEST_SHE_SB_STATE_SUCCESS;

    /*
     * Test 4: WH_SHE_SECURE_BOOT_FINISH expects no request body.
     * Send a nonzero req_size to trigger the check.
     */
    {
        whMessageShe_SecureBootFinishResponse* secureBootFinishResp =
            (whMessageShe_SecureBootFinishResponse*)resp_packet;
        memset(secureBootFinishResp, 0, sizeof(*secureBootFinishResp));
        req_size = 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_SECURE_BOOT_FINISH, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*secureBootFinishResp));
        WH_TEST_ASSERT_RETURN(secureBootFinishResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /* Secure boot failure resets sbState to SB_INIT, restore it */
    server->she->sbState = TEST_SHE_SB_STATE_SUCCESS;

    /*
     * Test 5: WH_SHE_LOAD_KEY with truncated request.
     * Fill M1/M2/M3 with nonzero data, pass req_size one byte short.
     * _LoadKey maps the malformed request to an action-specific response;
     * verify the request still completes with a response packet instead
     * of failing the transport path.
     */
    {
        whMessageShe_LoadKeyRequest* req =
            (whMessageShe_LoadKeyRequest*)req_packet;
        whMessageShe_LoadKeyResponse* loadKeyResp =
            (whMessageShe_LoadKeyResponse*)resp_packet;
        memset(loadKeyResp, 0, sizeof(*loadKeyResp));
        memset(req->messageOne, 0x11, WH_SHE_M1_SZ);
        memset(req->messageTwo, 0x22, WH_SHE_M2_SZ);
        memset(req->messageThree, 0x33, WH_SHE_M3_SZ);
        req_size = sizeof(whMessageShe_LoadKeyRequest) - 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_LOAD_KEY, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*loadKeyResp));
        WH_TEST_ASSERT_RETURN(loadKeyResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 6: WH_SHE_LOAD_PLAIN_KEY with truncated request.
     * Fill a valid key, pass req_size one byte short.
     */
    {
        whMessageShe_LoadPlainKeyRequest* req =
            (whMessageShe_LoadPlainKeyRequest*)req_packet;
        whMessageShe_LoadPlainKeyResponse* loadPlainKeyResp =
            (whMessageShe_LoadPlainKeyResponse*)resp_packet;
        memset(loadPlainKeyResp, 0, sizeof(*loadPlainKeyResp));
        memset(req->key, 0xBB, WH_SHE_KEY_SZ);
        req_size = sizeof(whMessageShe_LoadPlainKeyRequest) - 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_LOAD_PLAIN_KEY, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*loadPlainKeyResp));
        WH_TEST_ASSERT_RETURN(loadPlainKeyResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 7: WH_SHE_EXPORT_RAM_KEY expects no request body.
     * Send a nonzero req_size to trigger the check.
     */
    {
        whMessageShe_ExportRamKeyResponse* exportRamKeyResp =
            (whMessageShe_ExportRamKeyResponse*)resp_packet;
        memset(exportRamKeyResp, 0, sizeof(*exportRamKeyResp));
        req_size = 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_EXPORT_RAM_KEY, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*exportRamKeyResp));
        WH_TEST_ASSERT_RETURN(exportRamKeyResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 8: WH_SHE_INIT_RND expects no request body.
     * Send a nonzero req_size to trigger the check.
     */
    {
        whMessageShe_InitRngResponse* initRngResp =
            (whMessageShe_InitRngResponse*)resp_packet;
        memset(initRngResp, 0, sizeof(*initRngResp));
        req_size = 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_INIT_RND, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*initRngResp));
        WH_TEST_ASSERT_RETURN(initRngResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 9: WH_SHE_RND expects no request body.
     * Send a nonzero req_size to trigger the check.
     */
    {
        whMessageShe_RndResponse* rndResp =
            (whMessageShe_RndResponse*)resp_packet;
        memset(rndResp, 0, sizeof(*rndResp));
        req_size = 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_RND, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*rndResp));
        WH_TEST_ASSERT_RETURN(rndResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 10: WH_SHE_EXTEND_SEED with truncated request.
     * Fill valid entropy data, pass req_size one byte short.
     */
    {
        whMessageShe_ExtendSeedRequest* req =
            (whMessageShe_ExtendSeedRequest*)req_packet;
        whMessageShe_ExtendSeedResponse* extendSeedResp =
            (whMessageShe_ExtendSeedResponse*)resp_packet;
        memset(extendSeedResp, 0, sizeof(*extendSeedResp));
        memset(req->entropy, 0xCC, WH_SHE_KEY_SZ);
        req_size = sizeof(whMessageShe_ExtendSeedRequest) - 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_EXTEND_SEED, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*extendSeedResp));
        WH_TEST_ASSERT_RETURN(extendSeedResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 11: WH_SHE_ENC_ECB with valid header but truncated payload.
     * Set sz to 16 (one AES block) but only include the header, no data.
     */
    {
        whMessageShe_EncEcbRequest* req =
            (whMessageShe_EncEcbRequest*)req_packet;
        whMessageShe_EncEcbResponse* encEcbResp =
            (whMessageShe_EncEcbResponse*)resp_packet;
        memset(encEcbResp, 0, sizeof(*encEcbResp));
        req->sz    = 16;
        req->keyId = WH_SHE_RAM_KEY_ID;
        req_size = sizeof(whMessageShe_EncEcbRequest);
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_ENC_ECB, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*encEcbResp));
        WH_TEST_ASSERT_RETURN(encEcbResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 12: WH_SHE_ENC_ECB with truncated header.
     * Pass req_size one byte short of the header struct.
     */
    {
        whMessageShe_EncEcbRequest* req =
            (whMessageShe_EncEcbRequest*)req_packet;
        whMessageShe_EncEcbResponse* encEcbResp =
            (whMessageShe_EncEcbResponse*)resp_packet;
        memset(encEcbResp, 0, sizeof(*encEcbResp));
        req->sz    = 16;
        req->keyId = WH_SHE_RAM_KEY_ID;
        req_size = sizeof(whMessageShe_EncEcbRequest) - 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_ENC_ECB, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*encEcbResp));
        WH_TEST_ASSERT_RETURN(encEcbResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 13: WH_SHE_ENC_CBC with valid header but truncated payload.
     * Set sz to 16 (one AES block), fill a valid IV, but only include the
     * header with no cipher data following it.
     */
    {
        whMessageShe_EncCbcRequest* req =
            (whMessageShe_EncCbcRequest*)req_packet;
        whMessageShe_EncCbcResponse* encCbcResp =
            (whMessageShe_EncCbcResponse*)resp_packet;
        memset(encCbcResp, 0, sizeof(*encCbcResp));
        req->sz    = 16;
        req->keyId = WH_SHE_RAM_KEY_ID;
        memset(req->iv, 0xDD, WH_SHE_KEY_SZ);
        req_size = sizeof(whMessageShe_EncCbcRequest);
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_ENC_CBC, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*encCbcResp));
        WH_TEST_ASSERT_RETURN(encCbcResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 14: WH_SHE_DEC_ECB with valid header but truncated payload.
     */
    {
        whMessageShe_DecEcbRequest* req =
            (whMessageShe_DecEcbRequest*)req_packet;
        whMessageShe_DecEcbResponse* decEcbResp =
            (whMessageShe_DecEcbResponse*)resp_packet;
        memset(decEcbResp, 0, sizeof(*decEcbResp));
        req->sz    = 16;
        req->keyId = WH_SHE_RAM_KEY_ID;
        req_size = sizeof(whMessageShe_DecEcbRequest);
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_DEC_ECB, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*decEcbResp));
        WH_TEST_ASSERT_RETURN(decEcbResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 15: WH_SHE_DEC_CBC with valid header but truncated payload.
     */
    {
        whMessageShe_DecCbcRequest* req =
            (whMessageShe_DecCbcRequest*)req_packet;
        whMessageShe_DecCbcResponse* decCbcResp =
            (whMessageShe_DecCbcResponse*)resp_packet;
        memset(decCbcResp, 0, sizeof(*decCbcResp));
        req->sz    = 16;
        req->keyId = WH_SHE_RAM_KEY_ID;
        memset(req->iv, 0xEE, WH_SHE_KEY_SZ);
        req_size = sizeof(whMessageShe_DecCbcRequest);
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_DEC_CBC, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*decCbcResp));
        WH_TEST_ASSERT_RETURN(decCbcResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 16: WH_SHE_GEN_MAC with valid header but truncated payload.
     * Set sz to 16 bytes of message data, but only pass the header.
     */
    {
        whMessageShe_GenMacRequest* req =
            (whMessageShe_GenMacRequest*)req_packet;
        whMessageShe_GenMacResponse* genMacResp =
            (whMessageShe_GenMacResponse*)resp_packet;
        memset(genMacResp, 0, sizeof(*genMacResp));
        req->keyId = WH_SHE_RAM_KEY_ID;
        req->sz    = 16;
        req_size = sizeof(whMessageShe_GenMacRequest);
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_GEN_MAC, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*genMacResp));
        WH_TEST_ASSERT_RETURN(genMacResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 17: WH_SHE_VERIFY_MAC with valid header but truncated payload.
     * Set messageLen=16 and macLen=16 but only pass the header.
     */
    {
        whMessageShe_VerifyMacRequest* req =
            (whMessageShe_VerifyMacRequest*)req_packet;
        whMessageShe_VerifyMacResponse* verifyMacResp =
            (whMessageShe_VerifyMacResponse*)resp_packet;
        memset(verifyMacResp, 0, sizeof(*verifyMacResp));
        req->keyId      = WH_SHE_RAM_KEY_ID;
        req->messageLen = 16;
        req->macLen     = 16;
        req_size = sizeof(whMessageShe_VerifyMacRequest);
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_VERIFY_MAC, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*verifyMacResp));
        WH_TEST_ASSERT_RETURN(verifyMacResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /*
     * Test 18: WH_SHE_GET_ID with truncated request.
     * Populate a valid challenge, but pass req_size one byte short.
     */
    {
        whMessageShe_GetIdRequest* req =
            (whMessageShe_GetIdRequest*)req_packet;
        whMessageShe_GetIdResponse* getIdResp =
            (whMessageShe_GetIdResponse*)resp_packet;
        memset(getIdResp, 0, sizeof(*getIdResp));
        memset(req->challenge, 0xAA, WH_SHE_KEY_SZ);
        req_size = sizeof(whMessageShe_GetIdRequest) - 1;
        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                  WH_SHE_GET_ID, req_size,
                  req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == 0);
        WH_TEST_ASSERT_RETURN(resp_size == sizeof(*getIdResp));
        WH_TEST_ASSERT_RETURN(getIdResp->rc != WH_SHE_ERC_NO_ERROR);
    }

    /* Restore clean SHE context and unbound client ID */
    memset(server->she, 0, sizeof(*server->she));
    server->comm->client_id = 0;

    WH_TEST_PRINT("SHE req_size checking test SUCCESS\n");

    return 0;
}

/* Test that LoadKey rejects oversized NVM objects in auth or target slots. */
int whTest_SheLoadKeyOversizedSlot(whServerContext* server)
{
    int      ret       = 0;
    uint16_t resp_size = 0;
    uint8_t  req_packet[WOLFHSM_CFG_COMM_DATA_LEN];
    uint8_t  resp_packet[WOLFHSM_CFG_COMM_DATA_LEN];

    const uint8_t SLOT_AUTH                = 8;
    const uint8_t SLOT_TARGET              = 9;
    uint8_t       uid[WH_SHE_UID_SZ]       = {0};
    uint8_t       secretKey[WH_SHE_KEY_SZ] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    uint8_t       rawKey[WH_SHE_KEY_SZ] = {
        0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08,
        0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00};
    uint8_t       oversize[WH_SHE_KEY_SZ * 2];
    uint8_t       m4[WH_SHE_M4_SZ];
    uint8_t       m5[WH_SHE_M5_SZ];
    whNvmMetadata meta  = {0};
    whNvmMetadata check = {0};
    uint32_t      count = 0;
    uint32_t      flags = 0;
    whNvmId       ids[3];
    whMessageShe_LoadKeyRequest* req =
        (whMessageShe_LoadKeyRequest*)req_packet;
    whMessageShe_LoadKeyResponse* resp =
        (whMessageShe_LoadKeyResponse*)resp_packet;

    if (server == NULL) {
        return WH_ERROR_BADARGS;
    }

    memset(oversize, 0x5A, sizeof(oversize));

    server->comm->client_id = 1;
    server->she->uidSet     = 1;
    server->she->sbState    = TEST_SHE_SB_STATE_SUCCESS;

    ids[0] = WH_SHE_MAKE_KEYID(server->comm->client_id, WH_SHE_SECRET_KEY_ID);
    ids[1] = WH_SHE_MAKE_KEYID(server->comm->client_id, SLOT_AUTH);
    ids[2] = WH_SHE_MAKE_KEYID(server->comm->client_id, SLOT_TARGET);

    meta.id     = ids[0];
    meta.access = WH_NVM_ACCESS_ANY;
    meta.flags  = WH_NVM_FLAGS_NONE;
    meta.len    = WH_SHE_KEY_SZ;
    wh_She_Meta2Label(0, 0, meta.label);
    WH_TEST_RETURN_ON_FAIL(
        wh_Nvm_AddObject(server->nvm, &meta, WH_SHE_KEY_SZ, secretKey));

    meta.id  = ids[1];
    meta.len = sizeof(oversize);
    WH_TEST_RETURN_ON_FAIL(
        wh_Nvm_AddObject(server->nvm, &meta, sizeof(oversize), oversize));

    meta.id = ids[2];
    wh_She_Meta2Label(0, WH_SHE_FLAG_WRITE_PROTECT, meta.label);
    WH_TEST_RETURN_ON_FAIL(
        wh_Nvm_AddObject(server->nvm, &meta, sizeof(oversize), oversize));

    /* Test oversized auth key slot */
    WH_TEST_RETURN_ON_FAIL(wh_She_GenerateLoadableKey(
        SLOT_AUTH, SLOT_AUTH, 1, 0, uid, rawKey, oversize, req->messageOne,
        req->messageTwo, req->messageThree, m4, m5));
    memset(resp, 0, sizeof(*resp));
    ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                                     WH_SHE_LOAD_KEY, sizeof(*req), req_packet,
                                     &resp_size, resp_packet);
    WH_TEST_ASSERT_RETURN(ret == 0);
    WH_TEST_ASSERT_RETURN(resp_size == sizeof(*resp));
    WH_TEST_ASSERT_RETURN(resp->rc == WH_SHE_ERC_KEY_INVALID);
    WH_TEST_ASSERT_RETURN(wh_Nvm_GetMetadata(server->nvm, ids[1], &check) ==
                          WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(check.len == sizeof(oversize));

    /* Test oversized target key slot */
    WH_TEST_RETURN_ON_FAIL(wh_She_GenerateLoadableKey(
        SLOT_TARGET, WH_SHE_SECRET_KEY_ID, 1, 0, uid, rawKey, secretKey,
        req->messageOne, req->messageTwo, req->messageThree, m4, m5));
    memset(resp, 0, sizeof(*resp));
    ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                                     WH_SHE_LOAD_KEY, sizeof(*req), req_packet,
                                     &resp_size, resp_packet);
    WH_TEST_ASSERT_RETURN(ret == 0);
    WH_TEST_ASSERT_RETURN(resp_size == sizeof(*resp));
    WH_TEST_ASSERT_RETURN(resp->rc == WH_SHE_ERC_KEY_INVALID);
    WH_TEST_ASSERT_RETURN(wh_Nvm_GetMetadata(server->nvm, ids[2], &check) ==
                          WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(check.len == sizeof(oversize));
    wh_She_Label2Meta(check.label, &count, &flags);
    WH_TEST_ASSERT_RETURN((flags & WH_SHE_FLAG_WRITE_PROTECT) != 0);

    /* Cleanup */
    WH_TEST_RETURN_ON_FAIL(wh_Nvm_DestroyObjects(server->nvm, 3, ids));
    memset(server->she, 0, sizeof(*server->she));
    server->comm->client_id = 0;

    WH_TEST_PRINT("SHE LoadKey oversized slot test SUCCESS\n");

    return 0;
}


/* Send one SHE action through the server and return its response rc. */
static int32_t wh_She_SheActionRc(whServerContext* server, uint16_t action,
                                  const void* req_packet, uint16_t req_size,
                                  void* resp_packet)
{
    uint16_t resp_size = 0;
    int      ret;

    *((int32_t*)resp_packet) = WH_SHE_ERC_NO_ERROR;
    ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE, action,
                                     req_size, req_packet, &resp_size,
                                     resp_packet);
    if (ret != 0 || resp_size < sizeof(int32_t)) {
        return WH_SHE_ERC_GENERAL_ERROR;
    }
    return *((const int32_t*)resp_packet);
}


/* Test that the SHE state gate rejects protected commands before the SHE
 * state machine is initialized. */
int whTest_SheStateGate(whServerContext* server)
{
    uint32_t i;
    int32_t  rc;

    /* Buffers for request and response packets */
    uint8_t req_packet[WOLFHSM_CFG_COMM_DATA_LEN];
    uint8_t resp_packet[WOLFHSM_CFG_COMM_DATA_LEN];

    /* Protected actions that must not run before the state machine is up.
     * req_size is the valid size for each, so a deleted gate would let the
     * handler proceed rather than fail on size alone. */
    const struct {
        uint16_t action;
        uint16_t req_size;
    } protectedActions[] = {
        {WH_SHE_LOAD_PLAIN_KEY, sizeof(whMessageShe_LoadPlainKeyRequest)},
        {WH_SHE_INIT_RND, 0},
        {WH_SHE_ENC_ECB, sizeof(whMessageShe_EncEcbRequest)},
    };
    const uint32_t protectedCount =
        sizeof(protectedActions) / sizeof(protectedActions[0]);

    if (server == NULL) {
        return WH_ERROR_BADARGS;
    }

    /* Start from a clean SHE state machine: uidSet=0, sbState=INIT. */
    memset(server->she, 0, sizeof(*server->she));
    memset(req_packet, 0, sizeof(req_packet));

    /*
     * Phase 1: before UID setup. Protected commands must be rejected with
     * WH_SHE_ERC_SEQUENCE_ERROR, while GET_STATUS is allowed (per SHE spec).
     */
    for (i = 0; i < protectedCount; i++) {
        rc = wh_She_SheActionRc(server, protectedActions[i].action, req_packet,
                                protectedActions[i].req_size, resp_packet);
        WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_SEQUENCE_ERROR);
    }
    /* Secure boot itself also needs the UID set first. */
    rc = wh_She_SheActionRc(server, WH_SHE_SECURE_BOOT_INIT, req_packet,
                            sizeof(whMessageShe_SecureBootInitRequest),
                            resp_packet);
    WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_SEQUENCE_ERROR);
    /* GET_STATUS is callable at any time, even before UID setup. */
    rc = wh_She_SheActionRc(server, WH_SHE_GET_STATUS, req_packet, 0,
                            resp_packet);
    WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_NO_ERROR);
    /* Rejected commands left no state behind. */
    WH_TEST_ASSERT_RETURN(server->she->uidSet == 0);
    WH_TEST_ASSERT_RETURN(server->she->rndInited == 0);

    /* SET_UID passes the gate and provisions the UID. */
    {
        whMessageShe_SetUidRequest* uidReq =
            (whMessageShe_SetUidRequest*)req_packet;
        memset(uidReq, 0, sizeof(*uidReq));
        memset(uidReq->uid, 0x5A, WH_SHE_UID_SZ);
        rc = wh_She_SheActionRc(server, WH_SHE_SET_UID, req_packet,
                                sizeof(*uidReq), resp_packet);
        WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_NO_ERROR);
        WH_TEST_ASSERT_RETURN(server->she->uidSet == 1);
    }
    memset(req_packet, 0, sizeof(req_packet));

    /*
     * Phase 2: UID set but secure boot not yet successful. Isolates the
     * secure-boot requirement from the UID check above.
     */
    server->she->sbState = TEST_SHE_SB_STATE_INIT;
    for (i = 0; i < protectedCount; i++) {
        rc = wh_She_SheActionRc(server, protectedActions[i].action, req_packet,
                                protectedActions[i].req_size, resp_packet);
        WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_SEQUENCE_ERROR);
    }
    rc = wh_She_SheActionRc(server, WH_SHE_GET_STATUS, req_packet, 0,
                            resp_packet);
    WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_NO_ERROR);
    WH_TEST_ASSERT_RETURN(server->she->rndInited == 0);

    /*
     * Phase 3: UID set and secure boot successful. The gate must let a
     * protected command reach its handler, proving it does not over-block.
     * Keys are not provisioned here, so INIT_RND still fails inside the
     * handler, but with a key error rather than a gate sequence error.
     */
    server->she->sbState = TEST_SHE_SB_STATE_SUCCESS;
    rc = wh_She_SheActionRc(server, WH_SHE_INIT_RND, req_packet, 0,
                            resp_packet);
    WH_TEST_ASSERT_RETURN(rc != WH_SHE_ERC_SEQUENCE_ERROR);

    /* Restore a clean SHE context so the poked state doesn't leak into the
     * live request loop the server enters next. */
    memset(server->she, 0, sizeof(*server->she));

    WH_TEST_PRINT("SHE state gate test SUCCESS\n");

    return 0;
}

#ifndef WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT
/* Without the test key management APIs the server must refuse the
 * unauthenticated PRE_PROGRAM_KEY and DESTROY_KEY actions. */
int whTest_SheTestKeyMgmtRejected(whServerContext* server)
{
    const uint16_t actions[] = {WH_SHE_PRE_PROGRAM_KEY, WH_SHE_DESTROY_KEY};
    uint8_t        req_packet[WH_SHE_KEY_SZ]  = {0};
    uint8_t        resp_packet[WH_SHE_KEY_SZ] = {0};
    uint16_t       resp_size;
    uint32_t       i;
    int            ret;

    if (server == NULL) {
        return WH_ERROR_BADARGS;
    }
    WH_TEST_ASSERT_RETURN(server->she != NULL);

    /* Pass the state gate so only the dispatch can refuse the actions. */
    server->she->uidSet  = 1;
    server->she->sbState = TEST_SHE_SB_STATE_SUCCESS;

    for (i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) {
        resp_size = 1;

        ret = wh_Server_HandleSheRequest(server, WH_COMM_MAGIC_NATIVE,
                                         actions[i], sizeof(req_packet),
                                         req_packet, &resp_size, resp_packet);
        WH_TEST_ASSERT_RETURN(ret == WH_ERROR_BADARGS);
        WH_TEST_ASSERT_RETURN(resp_size == 0);
    }

    memset(server->she, 0, sizeof(*server->she));

    WH_TEST_PRINT("SHE test key management rejected test SUCCESS\n");

    return 0;
}
#endif /* !WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT */

/* Read the persisted PRNG_SEED, check it moved on from prevSeed, then check
 * the keystore hands back that same value rather than a stale cached copy.
 * Leaves the persisted seed in prevSeed for the next step. */
static int _SheCheckSeedAdvanced(whServerContext* server, whKeyId seedId,
                                 uint8_t* prevSeed)
{
    whNvmMetadata meta[1] = {{0}};
    uint8_t       nvmSeed[WH_SHE_KEY_SZ];
    uint8_t       readSeed[WH_SHE_KEY_SZ];
    uint32_t      readSz = sizeof(readSeed);

    WH_TEST_RETURN_ON_FAIL(
        wh_Nvm_Read(server->nvm, seedId, 0, WH_SHE_KEY_SZ, nvmSeed));
    WH_TEST_ASSERT_RETURN(memcmp(nvmSeed, prevSeed, WH_SHE_KEY_SZ) != 0);

    WH_TEST_RETURN_ON_FAIL(
        wh_Server_KeystoreReadKey(server, seedId, meta, readSeed, &readSz));
    WH_TEST_ASSERT_RETURN(readSz == WH_SHE_KEY_SZ);
    WH_TEST_ASSERT_RETURN(memcmp(readSeed, nvmSeed, WH_SHE_KEY_SZ) == 0);

    memcpy(prevSeed, nvmSeed, WH_SHE_KEY_SZ);
    return 0;
}

/* Drive INIT_RND and two EXTEND_SEEDs on a server whose NVM holds SECRET_KEY
 * and PRNG_SEED for seedId. Each command persists a new seed, and each must
 * drop the cached copy of the old one: otherwise EXTEND_SEED keeps deriving
 * from the pre-INIT seed and two extends with the same entropy persist the
 * same value. Leaves the server with rndInited set. */
static int _ShePrngSeedFlow(whServerContext* server, whKeyId seedId,
                            const uint8_t* initialSeed)
{
    int32_t       rc;
    uint32_t      i;
    uint8_t       prevSeed[WH_SHE_KEY_SZ];
    uint8_t       req_packet[WOLFHSM_CFG_COMM_DATA_LEN];
    uint8_t       resp_packet[WOLFHSM_CFG_COMM_DATA_LEN];
    const uint8_t entropy[WH_SHE_KEY_SZ] = {0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03,
                                            0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
                                            0x45, 0xaf, 0x8e, 0x51};
    whMessageShe_ExtendSeedRequest* extendReq =
        (whMessageShe_ExtendSeedRequest*)req_packet;

    /* Pass the state gate without a full secure boot. */
    server->she->uidSet  = 1;
    server->she->sbState = TEST_SHE_SB_STATE_SUCCESS;

    /* INIT_RND replaces the provisioned seed. */
    memcpy(prevSeed, initialSeed, WH_SHE_KEY_SZ);
    memset(req_packet, 0, sizeof(req_packet));
    rc =
        wh_She_SheActionRc(server, WH_SHE_INIT_RND, req_packet, 0, resp_packet);
    WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_NO_ERROR);
    WH_TEST_RETURN_ON_FAIL(_SheCheckSeedAdvanced(server, seedId, prevSeed));

    /* EXTEND_SEED must build on the seed INIT_RND just persisted, and the
     * second one on the first. */
    for (i = 0; i < 2; i++) {
        memcpy(extendReq->entropy, entropy, sizeof(entropy));
        rc = wh_She_SheActionRc(server, WH_SHE_EXTEND_SEED, req_packet,
                                sizeof(*extendReq), resp_packet);
        WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_NO_ERROR);
        WH_TEST_RETURN_ON_FAIL(_SheCheckSeedAdvanced(server, seedId, prevSeed));
    }

    return 0;
}

/* Server-direct check that INIT_RND and EXTEND_SEED persist the PRNG seed
 * coherently with the key cache. See _ShePrngSeedFlow. Provisions and then
 * removes SECRET_KEY and PRNG_SEED so nothing leaks into later groups. */
int whTest_ShePrngSeedPersistence(whServerContext* server)
{
    int           ret;
    whNvmMetadata meta[1] = {{0}};
    whKeyId       ids[2];

    /* SECRET_KEY and PRNG_SEED from the SHE test vectors */
    uint8_t secretKey[WH_SHE_KEY_SZ] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
                                        0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
                                        0x09, 0xcf, 0x4f, 0x3c};
    uint8_t prngSeed[WH_SHE_KEY_SZ]  = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40,
                                        0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11,
                                        0x73, 0x93, 0x17, 0x2a};

    if (server == NULL) {
        return WH_ERROR_BADARGS;
    }
    if (server->nvm == NULL) {
        return WH_TEST_SKIPPED;
    }

    ids[0] = WH_SHE_MAKE_KEYID(server->comm->client_id, WH_SHE_SECRET_KEY_ID);
    ids[1] = WH_SHE_MAKE_KEYID(server->comm->client_id, WH_SHE_PRNG_SEED_ID);

    /* Provision the two keys INIT_RND reads straight into NVM. */
    meta->len    = WH_SHE_KEY_SZ;
    meta->access = WH_NVM_ACCESS_ANY;
    meta->id     = ids[0];
    WH_TEST_RETURN_ON_FAIL(
        wh_Nvm_AddObject(server->nvm, meta, WH_SHE_KEY_SZ, secretKey));
    meta->id = ids[1];
    WH_TEST_RETURN_ON_FAIL(
        wh_Nvm_AddObject(server->nvm, meta, WH_SHE_KEY_SZ, prngSeed));

    ret = _ShePrngSeedFlow(server, ids[1], prngSeed);

    /* Remove the provisioned keys from cache and NVM, and restore a clean SHE
     * context so the poked state doesn't leak into the live request loop. */
    (void)wh_Server_KeystoreEvictKey(server, ids[0]);
    (void)wh_Server_KeystoreEvictKey(server, ids[1]);
    WH_TEST_RETURN_ON_FAIL(wh_Nvm_DestroyObjects(server->nvm, 2, ids));
    memset(server->she, 0, sizeof(*server->she));

    if (ret == 0) {
        WH_TEST_PRINT("SHE PRNG seed persistence test SUCCESS\n");
    }
    return ret;
}

/* Run each SHE command that saves to NVM (INIT_RND, EXTEND_SEED and LOAD_KEY)
 * more times than the NVM directory has slots. Each save adds a new copy of
 * its object, so this only passes if old copies are reclaimed. Expects
 * SECRET_KEY and PRNG_SEED in NVM. LOAD_KEY targets the given slot. */
static int _SheSaveReclaimFlow(whServerContext* server, uint8_t* secretKey,
                               uint8_t slot)
{
    int32_t  rc;
    uint32_t i;
    uint32_t keySz              = WH_SHE_KEY_SZ;
    uint8_t  uid[WH_SHE_UID_SZ] = {0x01, 0x02, 0x03, 0x04, 0x05,
                                   0x06, 0x07, 0x08, 0x09, 0x0a,
                                   0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    uint8_t  key[WH_SHE_KEY_SZ];
    uint8_t  readKey[WH_SHE_KEY_SZ];
    uint8_t  m4[WH_SHE_M4_SZ];
    uint8_t  m5[WH_SHE_M5_SZ];
    uint8_t  req_packet[WOLFHSM_CFG_COMM_DATA_LEN];
    uint8_t  resp_packet[WOLFHSM_CFG_COMM_DATA_LEN];
    whMessageShe_ExtendSeedRequest* extendReq =
        (whMessageShe_ExtendSeedRequest*)req_packet;
    whMessageShe_LoadKeyRequest* loadReq =
        (whMessageShe_LoadKeyRequest*)req_packet;

    /* Pass the state gate without a full secure boot. LOAD_KEY checks M1
     * against this UID. */
    memcpy(server->she->uid, uid, sizeof(uid));
    server->she->uidSet  = 1;
    server->she->sbState = TEST_SHE_SB_STATE_SUCCESS;

    memset(req_packet, 0, sizeof(req_packet));
    for (i = 0; i < WOLFHSM_CFG_NVM_OBJECT_COUNT + 1; i++) {
        /* INIT_RND runs once per boot. Clear the flag to act as a reboot. */
        server->she->rndInited = 0;
        rc = wh_She_SheActionRc(server, WH_SHE_INIT_RND, req_packet, 0,
                                resp_packet);
        WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_NO_ERROR);
    }

    for (i = 0; i < WOLFHSM_CFG_NVM_OBJECT_COUNT + 1; i++) {
        memset(extendReq->entropy, (uint8_t)i, sizeof(extendReq->entropy));
        rc = wh_She_SheActionRc(server, WH_SHE_EXTEND_SEED, req_packet,
                                sizeof(*extendReq), resp_packet);
        WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_NO_ERROR);
    }

    for (i = 0; i < WOLFHSM_CFG_NVM_OBJECT_COUNT + 1; i++) {
        memset(key, (uint8_t)i, sizeof(key));
        WH_TEST_RETURN_ON_FAIL(wh_She_GenerateLoadableKey(
            slot, WH_SHE_SECRET_KEY_ID, i + 1, 0, uid, key, secretKey,
            loadReq->messageOne, loadReq->messageTwo, loadReq->messageThree, m4,
            m5));
        rc = wh_She_SheActionRc(server, WH_SHE_LOAD_KEY, req_packet,
                                sizeof(*loadReq), resp_packet);
        WH_TEST_ASSERT_RETURN(rc == WH_SHE_ERC_NO_ERROR);
    }

    /* The slot holds the last key loaded */
    WH_TEST_RETURN_ON_FAIL(wh_Server_KeystoreReadKey(
        server, WH_SHE_MAKE_KEYID(server->comm->client_id, slot), NULL, readKey,
        &keySz));
    WH_TEST_ASSERT_RETURN(keySz == WH_SHE_KEY_SZ);
    WH_TEST_ASSERT_RETURN(memcmp(readKey, key, sizeof(key)) == 0);

    return 0;
}

/* Server-direct check that SHE NVM saves reclaim old copies instead of
 * filling the NVM directory. See _SheSaveReclaimFlow. Provisions and then
 * removes SECRET_KEY, PRNG_SEED and the loaded key so nothing leaks into
 * later groups. */
int whTest_SheSaveReclaim(whServerContext* server)
{
    int           ret;
    uint32_t      i;
    whNvmMetadata meta[1]  = {{0}};
    const uint8_t SLOT_KEY = 4; /* KEY_1 */
    whKeyId       ids[3];

    /* SECRET_KEY and PRNG_SEED from the SHE test vectors */
    uint8_t secretKey[WH_SHE_KEY_SZ] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
                                        0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
                                        0x09, 0xcf, 0x4f, 0x3c};
    uint8_t prngSeed[WH_SHE_KEY_SZ]  = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40,
                                        0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11,
                                        0x73, 0x93, 0x17, 0x2a};

    if (server == NULL) {
        return WH_ERROR_BADARGS;
    }
    if (server->nvm == NULL) {
        return WH_TEST_SKIPPED;
    }

    ids[0] = WH_SHE_MAKE_KEYID(server->comm->client_id, WH_SHE_SECRET_KEY_ID);
    ids[1] = WH_SHE_MAKE_KEYID(server->comm->client_id, WH_SHE_PRNG_SEED_ID);
    ids[2] = WH_SHE_MAKE_KEYID(server->comm->client_id, SLOT_KEY);

    /* Provision the two keys INIT_RND reads straight into NVM. */
    meta->len    = WH_SHE_KEY_SZ;
    meta->access = WH_NVM_ACCESS_ANY;
    meta->id     = ids[0];
    WH_TEST_RETURN_ON_FAIL(
        wh_Nvm_AddObject(server->nvm, meta, WH_SHE_KEY_SZ, secretKey));
    meta->id = ids[1];
    WH_TEST_RETURN_ON_FAIL(
        wh_Nvm_AddObject(server->nvm, meta, WH_SHE_KEY_SZ, prngSeed));

    ret = _SheSaveReclaimFlow(server, secretKey, SLOT_KEY);

    /* Remove the keys from cache and NVM, and restore a clean SHE context so
     * the poked state doesn't leak into the live request loop. */
    for (i = 0; i < 3; i++) {
        (void)wh_Server_KeystoreEvictKey(server, ids[i]);
    }
    WH_TEST_RETURN_ON_FAIL(wh_Nvm_DestroyObjects(server->nvm, 3, ids));
    memset(server->she, 0, sizeof(*server->she));

    if (ret == 0) {
        WH_TEST_PRINT("SHE NVM save reclaim test SUCCESS\n");
    }
    return ret;
}

#endif /* WOLFHSM_CFG_SHE_EXTENSION && !WOLFHSM_CFG_NO_CRYPTO */
