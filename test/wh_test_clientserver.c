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
#include <stdint.h>
#include <stdio.h>  /* For printf */
#include <string.h> /* For memset, memcpy */

#include "wolfhsm/wh_settings.h"

#include "wh_test_common.h"
#include "wh_test_clientserver.h"
#include "wh_test_dma.h"
#include "wolfhsm/wh_error.h"

#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_transport_mem.h"

#ifdef WOLFHSM_CFG_ENABLE_SERVER
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_nvm_flash.h"
#include "wolfhsm/wh_flash_ramsim.h"

#include "wolfhsm/wh_server.h"
#endif

#include "wolfhsm/wh_message.h"
#include "wolfhsm/wh_message_comm.h"

#ifdef WOLFHSM_CFG_ENABLE_CLIENT
#include "wolfhsm/wh_client.h"
#if !defined(WOLFHSM_CFG_NO_CRYPTO)
#include "wolfhsm/wh_client_crypto.h"
#endif
#include "wh_test_nvmflags.h"
#endif

#if defined(WOLFHSM_CFG_CERTIFICATE_MANAGER) && !defined(WOLFHSM_CFG_NO_CRYPTO)
#include "wh_test_cert.h"
#endif

#if defined(WOLFHSM_CFG_TEST_POSIX)
#include <pthread.h> /* For pthread_create/cancel/join/_t */
#include <unistd.h>  /* For sleep */

#include "port/posix/posix_transport_shm.h"
#endif

#ifndef TEST_ADMIN_USERNAME
#define TEST_ADMIN_USERNAME "admin"
#endif
#ifndef TEST_ADMIN_PIN
#define TEST_ADMIN_PIN "1234"
#endif

#define BUFFER_SIZE 4096
#define REQ_SIZE 32
#define RESP_SIZE 64
#define REPEAT_COUNT 10
#define ONE_MS 1000
#define FLASH_RAM_SIZE (1024 * 1024) /* 1MB */
#define FLASH_SECTOR_SIZE (128 * 1024) /* 128KB */
#define FLASH_PAGE_SIZE (8) /* 8B */

#ifdef WOLFHSM_CFG_DMA
#define DMA_TEST_MEM_NWORDS 3

typedef struct {
    /* Simulated client memory region */
    uint32_t cliBuf[DMA_TEST_MEM_NWORDS];
    /* Simulated server address in the allow list */
    uint32_t srvBufAllow[DMA_TEST_MEM_NWORDS];
    /* Simulated server mem region not in the allow list */
    uint32_t srvBufDeny[DMA_TEST_MEM_NWORDS];
    /* Simulated "remapped" client address */
    uint32_t srvRemapBufAllow[DMA_TEST_MEM_NWORDS];
} TestMemory;

#define TEST_MEM_CLI_BYTE ((uint8_t)0xAA)
#define TEST_MEM_UNMAPPED_BYTE ((uint8_t)0xBB)
#endif /* WOLFHSM_CFG_DMA */

#ifdef WOLFHSM_CFG_ENABLE_SERVER
/* Pointer to a local server context so a connect callback can access it. Should
 * be set before calling wh_ClientInit() */
static whServerContext* clientServerSequentialTestServerCtx = NULL;

/* Dummy callback that loopback-copies client data */
static int _customServerCb(whServerContext*                 server,
                           const whMessageCustomCb_Request* req,
                           whMessageCustomCb_Response*      resp)
{
    (void)server;

    uint8_t* serverPtr = NULL;
    uint8_t* clientPtr = NULL;
    size_t   copySz    = 0;

    if (req->type == WH_MESSAGE_CUSTOM_CB_TYPE_DMA64) {
        clientPtr = (uint8_t*)((uintptr_t)req->data.dma64.client_addr);
        serverPtr = (uint8_t*)((uintptr_t)req->data.dma64.server_addr);
        resp->data.dma64.client_sz = req->data.dma64.server_sz;
        copySz                     = req->data.dma64.server_sz;
    }
    else if (req->type == WH_MESSAGE_CUSTOM_CB_TYPE_DMA32) {
        clientPtr = (uint8_t*)((uintptr_t)req->data.dma32.client_addr);
        serverPtr = (uint8_t*)((uintptr_t)req->data.dma32.server_addr);
        resp->data.dma32.client_sz = req->data.dma32.server_sz;
        copySz                     = req->data.dma32.server_sz;
    }
    if ((clientPtr != NULL) && (serverPtr != NULL) && (copySz > 0)) {
        memcpy(clientPtr, serverPtr, copySz);
    }

    return req->id;
}

/* Reply type and fill byte used by _customServerOwnTypeCb */
#define TEST_CUSTOMCB_REPLY_TYPE \
    (WH_MESSAGE_CUSTOM_CB_TYPE_USER_DEFINED_START + 1)
#define TEST_CUSTOMCB_REPLY_BYTE ((uint8_t)0x5A)

/* Dummy callback that replies with its own type and a full data buffer */
static int _customServerOwnTypeCb(whServerContext*                 server,
                                  const whMessageCustomCb_Request* req,
                                  whMessageCustomCb_Response*      resp)
{
    (void)server;
    (void)req;

    resp->type = TEST_CUSTOMCB_REPLY_TYPE;
    memset(resp->data.buffer.data, TEST_CUSTOMCB_REPLY_BYTE,
           sizeof(resp->data.buffer.data));

    return 0;
}

/* Dummy callback that returns an error and also writes resp->err, which
 * wolfHSM replaces */
static int _customServerErrCb(whServerContext*                 server,
                              const whMessageCustomCb_Request* req,
                              whMessageCustomCb_Response*      resp)
{
    (void)server;
    (void)req;

    resp->err = WH_ERROR_ACCESS;
    return WH_ERROR_BADARGS;
}
#endif /* WOLFHSM_CFG_ENABLE_SERVER */

#if defined(WOLFHSM_CFG_ENABLE_CLIENT) && defined(WOLFHSM_CFG_ENABLE_SERVER)
/* The loopback pair cannot show a client of the other byte order, so translate
 * a reply directly, as the server does for such a client */
static int _testCustomCbReplyByteOrder(void)
{
    whMessageCustomCb_Response src;
    whMessageCustomCb_Response dst;

    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.type                   = WH_MESSAGE_CUSTOM_CB_TYPE_DMA32;
    src.data.dma32.client_addr = 0x01020304u;
    src.data.dma32.client_sz   = 0x05060708u;
    src.data.dma32.server_addr = 0x090a0b0cu;
    src.data.dma32.server_sz   = 0x0d0e0f10u;

    /* Same byte order: the reply is unchanged */
    WH_TEST_RETURN_ON_FAIL(
        wh_MessageCustomCb_TranslateResponse(WH_COMM_MAGIC_NATIVE, &src, &dst));
    WH_TEST_ASSERT_RETURN(memcmp(&dst, &src, sizeof(src)) == 0);

    /* Other byte order: every DMA field swaps */
    WH_TEST_RETURN_ON_FAIL(
        wh_MessageCustomCb_TranslateResponse(WH_COMM_MAGIC_SWAP, &src, &dst));
    WH_TEST_ASSERT_RETURN(dst.type == 0x01000000u);
    WH_TEST_ASSERT_RETURN(dst.data.dma32.client_addr == 0x04030201u);
    WH_TEST_ASSERT_RETURN(dst.data.dma32.client_sz == 0x08070605u);
    WH_TEST_ASSERT_RETURN(dst.data.dma32.server_addr == 0x0c0b0a09u);
    WH_TEST_ASSERT_RETURN(dst.data.dma32.server_sz == 0x100f0e0du);

    memset(&src, 0, sizeof(src));
    memset(&dst, 0, sizeof(dst));
    src.type                   = WH_MESSAGE_CUSTOM_CB_TYPE_DMA64;
    src.data.dma64.client_addr = 0x0102030405060708ull;
    src.data.dma64.client_sz   = 0x1112131415161718ull;
    src.data.dma64.server_addr = 0x2122232425262728ull;
    src.data.dma64.server_sz   = 0x3132333435363738ull;
    WH_TEST_RETURN_ON_FAIL(
        wh_MessageCustomCb_TranslateResponse(WH_COMM_MAGIC_SWAP, &src, &dst));
    WH_TEST_ASSERT_RETURN(dst.type == 0x02000000u);
    WH_TEST_ASSERT_RETURN(dst.data.dma64.client_addr == 0x0807060504030201ull);
    WH_TEST_ASSERT_RETURN(dst.data.dma64.client_sz == 0x1817161514131211ull);
    WH_TEST_ASSERT_RETURN(dst.data.dma64.server_addr == 0x2827262524232221ull);
    WH_TEST_ASSERT_RETURN(dst.data.dma64.server_sz == 0x3837363534333231ull);

    /* Translating in place gives the same result */
    WH_TEST_RETURN_ON_FAIL(
        wh_MessageCustomCb_TranslateResponse(WH_COMM_MAGIC_SWAP, &src, &src));
    WH_TEST_ASSERT_RETURN(memcmp(&src, &dst, sizeof(src)) == 0);

    return WH_ERROR_OK;
}

/* Helper function to test client server callbacks. Client and server must be
 * already initialized */
static int _testCallbacks(whServerContext* server, whClientContext* client)
{
    size_t                     counter;
    whMessageCustomCb_Request  req   = {0};
    whMessageCustomCb_Response resp  = {0};
    uint16_t                   outId = 0;
    int                        rc    = 0;

    const char input[] = "The answer to the ultimate question of life, the "
                         "universe and everything is 42";
    char       output[sizeof(input)] = {0};

    for (counter = 0; counter < WOLFHSM_CFG_SERVER_CUSTOMCB_COUNT; counter++) {
        req.id = counter;

        /* Check that the callback shows as unregistered */
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_CustomCheckRegisteredRequest(client, req.id));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        rc = wh_Client_CustomCbCheckRegisteredResponse(client, &outId);
        WH_TEST_ASSERT_RETURN(rc == WH_ERROR_NOHANDLER);
        WH_TEST_ASSERT_RETURN(outId == req.id);

        /* Test that calling an unregistered callback returns error */
        WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbRequest(client, &req));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(client, &resp));
        WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_NOHANDLER);

        /* Register a custom callback */
        WH_TEST_RETURN_ON_FAIL(
            wh_Server_RegisterCustomCb(server, counter, _customServerCb));

        /* Check that the callback now shows as registered */
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_CustomCheckRegisteredRequest(client, req.id));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_CustomCbCheckRegisteredResponse(client, &outId));
        WH_TEST_ASSERT_RETURN(outId == req.id);

        /* prepare the rest of the request */
        if (sizeof(uintptr_t) == sizeof(uint64_t)) {
            /* 64-bit host system */
            req.type                   = WH_MESSAGE_CUSTOM_CB_TYPE_DMA64;
            req.data.dma64.server_addr = (uint64_t)((uintptr_t)input);
            req.data.dma64.server_sz   = sizeof(input);
            req.data.dma64.client_addr = (uint64_t)((uintptr_t)output);
            req.data.dma64.client_sz   = 0;
        }
        else if (sizeof(uintptr_t) == sizeof(uint32_t)) {
            /* 32-bit host system */
            req.type                   = WH_MESSAGE_CUSTOM_CB_TYPE_DMA32;
            req.data.dma32.server_addr = (uint32_t)((uintptr_t)&input);
            req.data.dma32.server_sz   = sizeof(input);
            req.data.dma32.client_addr = (uint32_t)((uintptr_t)output);
            req.data.dma32.client_sz   = 0;
        }

        WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbRequest(client, &req));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(client, &resp));
        WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(resp.rc == (int32_t)counter);
        WH_TEST_ASSERT_RETURN(0 == memcmp(output, input, sizeof(input)));

        /* The reply type and the size the callback wrote must come back */
        WH_TEST_ASSERT_RETURN(resp.type == req.type);
        if (req.type == WH_MESSAGE_CUSTOM_CB_TYPE_DMA64) {
            WH_TEST_ASSERT_RETURN(resp.data.dma64.client_sz == sizeof(input));
        }
        else {
            WH_TEST_ASSERT_RETURN(resp.data.dma32.client_sz == sizeof(input));
        }

        memset(output, 0, sizeof(output));
        memset(&req, 0, sizeof(req));
        memset(&resp, 0, sizeof(resp));
    }

    /* A callback can reply with a type other than the request type */
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_RegisterCustomCb(server, 0, _customServerOwnTypeCb));
    req.id   = 0;
    req.type = WH_MESSAGE_CUSTOM_CB_TYPE_DMA32;
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbRequest(client, &req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(client, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(resp.type == TEST_CUSTOMCB_REPLY_TYPE);
    for (counter = 0; counter < sizeof(resp.data.buffer.data); counter++) {
        WH_TEST_ASSERT_RETURN(resp.data.buffer.data[counter] ==
                              TEST_CUSTOMCB_REPLY_BYTE);
    }

    /* The callback's error reaches the client in rc. err is set only by
     * wolfHSM */
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_RegisterCustomCb(server, 0, _customServerErrCb));
    memset(&req, 0, sizeof(req));
    req.id   = 0;
    req.type = WH_MESSAGE_CUSTOM_CB_TYPE_USER_DEFINED_START;
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbRequest(client, &req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(client, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(resp.rc == WH_ERROR_BADARGS);

    /* An ID past the end of the callback table is reported like an ID with no
     * callback */
    req.id = WOLFHSM_CFG_SERVER_CUSTOMCB_COUNT;
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_CustomCheckRegisteredRequest(client, req.id));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    rc = wh_Client_CustomCbCheckRegisteredResponse(client, &outId);
    WH_TEST_ASSERT_RETURN(rc == WH_ERROR_NOHANDLER);
    WH_TEST_ASSERT_RETURN(outId == req.id);
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbRequest(client, &req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(client, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_NOHANDLER);
    WH_TEST_ASSERT_RETURN(resp.id == req.id);

    /* The message header holds only the low 8 bits of the ID. An ID that
     * matches a registered slot only in those bits, or a request whose ID
     * differs from its header, must not run a callback. */
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_RegisterCustomCb(server, 0, _customServerErrCb));
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_RegisterCustomCb(server, 1, _customServerErrCb));
    memset(&req, 0, sizeof(req));
    req.id   = 256; /* same low 8 bits as 0 */
    req.type = WH_MESSAGE_CUSTOM_CB_TYPE_USER_DEFINED_START;
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_CustomCheckRegisteredRequest(client, req.id));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    rc = wh_Client_CustomCbCheckRegisteredResponse(client, &outId);
    WH_TEST_ASSERT_RETURN(rc == WH_ERROR_NOHANDLER);
    WH_TEST_ASSERT_RETURN(outId == req.id);
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbRequest(client, &req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(client, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_NOHANDLER);
    WH_TEST_ASSERT_RETURN(resp.rc == 0);
    WH_TEST_ASSERT_RETURN(resp.id == req.id);
    /* ID 1 sent with header action 0 */
    req.id = 1;
    WH_TEST_RETURN_ON_FAIL(wh_Client_SendRequest(
        client, WH_MESSAGE_GROUP_CUSTOM, 0, (uint16_t)sizeof(req), &req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(client, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_NOHANDLER);
    WH_TEST_ASSERT_RETURN(resp.rc == 0);

    /* A request of the wrong size gets an error reply and the callback does
     * not run. A normal call first leaves non-zero bytes in the server buffer,
     * which must not come back in the reply */
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_RegisterCustomCb(server, 0, _customServerOwnTypeCb));
    req.id = 0;
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbRequest(client, &req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(client, &resp));
    WH_TEST_ASSERT_RETURN(resp.data.buffer.data[0] == TEST_CUSTOMCB_REPLY_BYTE);
    /* Send only the ID and type */
    WH_TEST_RETURN_ON_FAIL(wh_Client_SendRequest(
        client, WH_MESSAGE_GROUP_CUSTOM, 0,
        (uint16_t)(sizeof(req.id) + sizeof(req.type)), &req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(client, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_ABORTED);
    WH_TEST_ASSERT_RETURN(resp.id == 0);
    WH_TEST_ASSERT_RETURN(resp.rc == 0);
    for (counter = 0; counter < sizeof(resp.data.buffer.data); counter++) {
        WH_TEST_ASSERT_RETURN(resp.data.buffer.data[counter] == 0);
    }

    WH_TEST_RETURN_ON_FAIL(_testCustomCbReplyByteOrder());

    return WH_ERROR_OK;
}
#endif /* WOLFHSM_CFG_ENABLE_CLIENT && WOLFHSM_CFG_ENABLE_SERVER */

#if defined(WOLFHSM_CFG_DMA) && defined(WOLFHSM_CFG_ENABLE_SERVER)
static int _customServerDmaCb(struct whServerContext_t* server,
                              uintptr_t clientAddr, void** serverPtr,
                              size_t len, whServerDmaOper oper,
                              whServerDmaFlags flags)
{
    (void)server;
    (void)flags;

    /* remapped "client" address, a.k.a. arbitrary "server" buffer */
    void* srvTmpBuf =
        (void*)(clientAddr + (offsetof(TestMemory, srvRemapBufAllow) -
                              offsetof(TestMemory, cliBuf)));

    /* This DMA callback simulates the remapping of client addresses by simply
     * copying the data between the client address and the "remapped" server
     * address, which is just an arbitrary server buffer */
    switch (oper) {
        case WH_DMA_OPER_CLIENT_READ_PRE:
            /* temp buffer to be used as copy source, so copy in data from
             * client */
            memcpy(srvTmpBuf, (void*)clientAddr, len);
            /* ensure subsequent copies use server temp buf as copy source */
            *serverPtr = srvTmpBuf;
            break;

        case WH_DMA_OPER_CLIENT_WRITE_PRE:
            /* subsequent writes use server temp buf as copy dest */
            *serverPtr = srvTmpBuf;
            break;

        case WH_DMA_OPER_CLIENT_READ_POST:
            /* simulate unmapping of the address by clearing the server temp
             * buffer */
            memset(srvTmpBuf, TEST_MEM_UNMAPPED_BYTE, len);
            break;

        case WH_DMA_OPER_CLIENT_WRITE_POST:
            /* temp buffer was just used as copy dest, so copy data out to
             * client address */
            memcpy((void*)clientAddr, srvTmpBuf, len);
            break;
    }

    return WH_ERROR_OK;
}
#endif /* WOLFHSM_CFG_DMA && WOLFHSM_CFG_ENABLE_SERVER */

#if defined(WOLFHSM_CFG_DMA) && defined(WOLFHSM_CFG_ENABLE_CLIENT) && \
    defined(WOLFHSM_CFG_ENABLE_SERVER)
static int _testDma(whServerContext* server, whClientContext* client)
{
    (void)client;

    int        rc      = 0;
    TestMemory testMem = {0};

    const whServerDmaAddrAllowList allowList = {
        .readList =
            {
                {&testMem.srvBufAllow, sizeof(testMem.srvBufAllow)},
                {&testMem.srvRemapBufAllow, sizeof(testMem.srvRemapBufAllow)},
            },
        .writeList =
            {
                {&testMem.srvBufAllow, sizeof(testMem.srvBufAllow)},
                {&testMem.srvRemapBufAllow, sizeof(testMem.srvRemapBufAllow)},
            },
    };

    /* Register a custom DMA callback */
    WH_TEST_RETURN_ON_FAIL(wh_Server_DmaRegisterCb(server, _customServerDmaCb));

    /* Register our custom allow list */
    WH_TEST_RETURN_ON_FAIL(wh_Server_DmaRegisterAllowList(server, &allowList));

    /* Check allowed operations for addresses in the allowlist */
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK == wh_Server_DmaCheckMemOperAllowed(
                           server, WH_DMA_OPER_CLIENT_READ_PRE,
                           testMem.srvBufAllow, sizeof(testMem.srvBufAllow)));
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Server_DmaCheckMemOperAllowed(server, WH_DMA_OPER_CLIENT_READ_PRE,
                                         testMem.srvRemapBufAllow,
                                         sizeof(testMem.srvRemapBufAllow)));
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK == wh_Server_DmaCheckMemOperAllowed(
                           server, WH_DMA_OPER_CLIENT_WRITE_PRE,
                           testMem.srvBufAllow, sizeof(testMem.srvBufAllow)));
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_OK ==
        wh_Server_DmaCheckMemOperAllowed(server, WH_DMA_OPER_CLIENT_WRITE_PRE,
                                         testMem.srvRemapBufAllow,
                                         sizeof(testMem.srvRemapBufAllow)));

    /* Ensure an address not in the allowlist is denied for all operations */
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          wh_Server_DmaCheckMemOperAllowed(
                              server, WH_DMA_OPER_CLIENT_READ_PRE,
                              testMem.srvBufDeny, sizeof(testMem.srvBufDeny)));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          wh_Server_DmaCheckMemOperAllowed(
                              server, WH_DMA_OPER_CLIENT_WRITE_PRE,
                              testMem.srvBufDeny, sizeof(testMem.srvBufDeny)));

    /* Zero-sized operations should be denied */
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_BADARGS ==
        wh_Server_DmaCheckMemOperAllowed(server, WH_DMA_OPER_CLIENT_READ_PRE,
                                         testMem.srvBufAllow, 0));
    WH_TEST_ASSERT_RETURN(
        WH_ERROR_BADARGS ==
        wh_Server_DmaCheckMemOperAllowed(server, WH_DMA_OPER_CLIENT_WRITE_PRE,
                                         testMem.srvBufAllow, 0));

    /* Set known pattern in client Buffer */
    memset(testMem.cliBuf, TEST_MEM_CLI_BYTE, sizeof(testMem.cliBuf));

    /* Perform a copy from "client mem" to allowed "server mem" */
    WH_TEST_RETURN_ON_FAIL(whServerDma_CopyFromClient(
        server, testMem.srvBufAllow, (uintptr_t)testMem.cliBuf,
        sizeof(testMem.cliBuf), (whServerDmaFlags){0}));

    /* Ensure data was copied */
    WH_TEST_ASSERT_RETURN(0 == memcmp(testMem.cliBuf, testMem.srvBufAllow,
                                      sizeof(testMem.cliBuf)));

    /* custom DMA callback uses the tmp server buffer for input data and
     * should set it to a known pattern on exit */
    uint8_t tmp[sizeof(testMem.srvRemapBufAllow)];
    memset(tmp, TEST_MEM_UNMAPPED_BYTE, sizeof(tmp));
    WH_TEST_ASSERT_RETURN(0 == memcmp(testMem.srvRemapBufAllow, tmp,
                                      sizeof(testMem.srvRemapBufAllow)));

    /* Clear client data */
    memset(testMem.cliBuf, 0, sizeof(testMem.cliBuf));
    memset(testMem.srvRemapBufAllow, 0, sizeof(testMem.srvRemapBufAllow));

    /* Perform a copy from "server mem" to "client mem" */
    WH_TEST_RETURN_ON_FAIL(whServerDma_CopyToClient(
        server, (uintptr_t)testMem.cliBuf, testMem.srvBufAllow,
        sizeof(testMem.srvBufAllow), (whServerDmaFlags){0}));

    /* Ensure data was copied */
    WH_TEST_ASSERT_RETURN(0 == memcmp(testMem.srvBufAllow, testMem.cliBuf,
                                      sizeof(testMem.srvBufAllow)));

    /* Check that zero-sized copies fail, even from allowed addresses */
    WH_TEST_ASSERT_RETURN(WH_ERROR_BADARGS == whServerDma_CopyFromClient(
                                                  server, testMem.srvBufAllow,
                                                  (uintptr_t)testMem.cliBuf, 0,
                                                  (whServerDmaFlags){0}));
    WH_TEST_ASSERT_RETURN(WH_ERROR_BADARGS ==
                          whServerDma_CopyToClient(
                              server, (uintptr_t)testMem.cliBuf,
                              testMem.srvBufAllow, 0, (whServerDmaFlags){0}));

    /* Finally, check that registering a NULL callbacks clears the DMA callback
     * table, and that the copies otherwise work as normal */
    WH_TEST_RETURN_ON_FAIL(wh_Server_DmaRegisterCb(server, NULL));

    /* Use remap buffer as copy src, since client address isn't in allowlist */
    memcpy(testMem.srvRemapBufAllow, testMem.cliBuf, sizeof(testMem.cliBuf));

    WH_TEST_RETURN_ON_FAIL(whServerDma_CopyFromClient(
        server, testMem.srvBufAllow, (uintptr_t)testMem.srvRemapBufAllow,
        sizeof(testMem.cliBuf), (whServerDmaFlags){0}));

    WH_TEST_ASSERT_RETURN(0 == memcmp(testMem.srvRemapBufAllow,
                                      testMem.srvBufAllow,
                                      sizeof(testMem.srvBufAllow)));
    memset(testMem.srvRemapBufAllow, 0, sizeof(testMem.srvRemapBufAllow));

    WH_TEST_RETURN_ON_FAIL(whServerDma_CopyToClient(
        server, (uintptr_t)testMem.srvRemapBufAllow, testMem.srvBufAllow,
        sizeof(testMem.srvRemapBufAllow), (whServerDmaFlags){0}));

    WH_TEST_ASSERT_RETURN(0 == memcmp(testMem.srvBufAllow,
                                      testMem.srvRemapBufAllow,
                                      sizeof(testMem.srvBufAllow)));

    /* Check that out-of-allowlist client addresses are rejected (done after
     * clearing the custom DMA callback to avoid the callback remapping the
     * deny address out of bounds) */
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS == whServerDma_CopyFromClient(
                                                  server, testMem.srvBufAllow,
                                                  (uintptr_t)testMem.srvBufDeny,
                                                  sizeof(testMem.srvBufAllow),
                                                  (whServerDmaFlags){0}));
    WH_TEST_ASSERT_RETURN(WH_ERROR_ACCESS ==
                          whServerDma_CopyToClient(
                              server, (uintptr_t)testMem.srvBufDeny,
                              testMem.srvBufAllow,
                              sizeof(testMem.srvBufAllow),
                              (whServerDmaFlags){0}));

    /* Unregister the allow list: it points at this function's stack-local
     * testMem, which is about to go out of scope. */
    WH_TEST_RETURN_ON_FAIL(wh_Server_DmaRegisterAllowList(server, NULL));

    return rc;
}

/*
 * Drive the keystore/NVM *Dma client APIs end-to-end through the shared
 * bounce-pool translating DMA callback (see test/wh_test_dma.c). The server can
 * only touch the pool, so any API that forgets to translate is rejected; the
 * single-thread pump makes the old KeyCacheDma use-after-free deterministic.
 * On failure control jumps to cleanup so the callbacks are always unregistered.
 */
#define BOUNCE_TEST_NVM_ID 0x42

/* Local fail/assert helpers that unwind to cleanup instead of returning. */
#define BOUNCE_FAIL(expr)                          \
    do {                                           \
        if ((rc = (expr)) != WH_ERROR_OK) {        \
            goto cleanup;                          \
        }                                          \
    } while (0)
#define BOUNCE_ASSERT(cond)                        \
    do {                                           \
        if (!(cond)) {                             \
            WH_ERROR_PRINT("bounce assert failed: %s (line %d)\n", #cond, \
                           __LINE__);              \
            rc = WH_ERROR_ABORTED;                 \
            goto cleanup;                          \
        }                                          \
    } while (0)

static int _testClientDmaBounce(whServerContext* server, whClientContext* client)
{
    int     rc        = WH_ERROR_OK;
    int32_t server_rc = 0;

    /* key material to cache + export back */
    uint8_t  keyIn[32];
    WH_DMA_ALIGNED uint8_t keyOut[WH_DMA_PAD_SIZE(32)];
    uint8_t  labelIn[WH_NVM_LABEL_LEN];
    uint8_t  labelOut[WH_NVM_LABEL_LEN];
    uint16_t keyIdIn  = (uint16_t)WH_KEYID_ERASED;
    uint16_t keyIdOut = 0;
    uint16_t keyOutSz = sizeof(keyOut);

    /* NVM object to add (server reads) and read back (server writes) */
    whNvmMetadata meta    = {0};
    const char*   dataIn  = "bounce-pool-payload";
    whNvmSize     dataLen = (whNvmSize)strlen(dataIn);
    WH_DMA_ALIGNED uint8_t dataOut[WH_DMA_PAD_SIZE(64)];

    WH_TEST_PRINT(
        "Testing client *Dma APIs through a translating DMA callback...\n");

    whTestDma_BounceReset();
    memset(keyIn, 0x5A, sizeof(keyIn));
    memset(labelIn, 0, sizeof(labelIn));
    (void)snprintf((char*)labelIn, sizeof(labelIn), "bounce-key");

    meta.id     = BOUNCE_TEST_NVM_ID;
    meta.access = WH_NVM_ACCESS_ANY;
    meta.flags  = WH_NVM_FLAGS_NONE;
    meta.len    = dataLen;
    (void)snprintf((char*)meta.label, sizeof(meta.label), "bounce-obj");

    /* From here on the server can only touch the bounce pool: the server
     * callback rejects any address the client failed to translate. */
    BOUNCE_FAIL(wh_Client_DmaRegisterCb(client, whTestDma_BounceClientCb));
    BOUNCE_FAIL(wh_Server_DmaRegisterCb(server, whTestDma_BounceServerCb));

    /* --- NvmAddObjectDma: server READS metadata + data --- */
    BOUNCE_FAIL(wh_Client_NvmAddObjectDmaRequest(client, &meta, dataLen,
                                                 (const uint8_t*)dataIn));
    BOUNCE_FAIL(wh_Server_HandleRequestMessage(server));
    BOUNCE_FAIL(wh_Client_NvmAddObjectDmaResponse(client, &server_rc));
    BOUNCE_ASSERT(server_rc == WH_ERROR_OK);
    BOUNCE_ASSERT(whTestDma_BounceOutstanding() == 0);

    /* --- NvmReadDma: server WRITES the object's data back --- */
    memset(dataOut, 0, sizeof(dataOut));
    BOUNCE_FAIL(wh_Client_NvmReadDmaRequest(client, meta.id, 0, dataLen,
                                            dataOut));
    BOUNCE_FAIL(wh_Server_HandleRequestMessage(server));
    BOUNCE_FAIL(wh_Client_NvmReadDmaResponse(client, &server_rc));
    BOUNCE_ASSERT(server_rc == WH_ERROR_OK);
    BOUNCE_ASSERT(0 == memcmp(dataIn, dataOut, dataLen));
    BOUNCE_ASSERT(whTestDma_BounceOutstanding() == 0);

    /* --- NvmAddObjectDma metadata-only (data == NULL): the data slot is not
     * populated here. Poison it first; a Request that fails to clear it makes
     * the Response POST a stale mapping (a stray POST), caught below. --- */
    client->dma.asyncCtx.nvmAdd.data.xformedAddr = (uintptr_t)0xBADC0DE;
    client->dma.asyncCtx.nvmAdd.data.clientAddr  = (uintptr_t)0xBADC0DE;
    client->dma.asyncCtx.nvmAdd.data.sz          = 1; /* would trigger a POST */
    client->dma.asyncCtx.nvmAdd.data.postOper    = WH_DMA_OPER_CLIENT_READ_POST;
    {
        whNvmMetadata metaOnly = {0};
        whNvmId       moId     = (whNvmId)(BOUNCE_TEST_NVM_ID + 1);

        metaOnly.id     = moId;
        metaOnly.access = WH_NVM_ACCESS_ANY;
        metaOnly.flags  = WH_NVM_FLAGS_NONE;
        metaOnly.len    = 0;
        (void)snprintf((char*)metaOnly.label, sizeof(metaOnly.label),
                       "bounce-meta");

        BOUNCE_FAIL(
            wh_Client_NvmAddObjectDmaRequest(client, &metaOnly, 0, NULL));
        BOUNCE_FAIL(wh_Server_HandleRequestMessage(server));
        BOUNCE_FAIL(wh_Client_NvmAddObjectDmaResponse(client, &server_rc));
        BOUNCE_ASSERT(server_rc == WH_ERROR_OK);
        BOUNCE_ASSERT(whTestDma_BounceOutstanding() == 0);
        BOUNCE_ASSERT(whTestDma_BounceStrayPosts() == 0);

        BOUNCE_FAIL(wh_Client_NvmDestroyObjectsRequest(client, 1, &moId));
        BOUNCE_FAIL(wh_Server_HandleRequestMessage(server));
        BOUNCE_FAIL(wh_Client_NvmDestroyObjectsResponse(client, &server_rc));
        BOUNCE_ASSERT(server_rc == WH_ERROR_OK);
    }

    /* --- Leak recovery on a PRE failure: a Request that fails after acquiring
     * a mapping must release it. Inject an alloc failure and assert nothing is
     * left outstanding. No request is sent (PRE fails first), so the comm stays
     * idle for the cases below. --- */
    whTestDma_BounceSetAllocBudget(0); /* first PRE fails: nothing acquired */
    BOUNCE_ASSERT(wh_Client_NvmReadDmaRequest(client, meta.id, 0, dataLen,
                                              dataOut) != WH_ERROR_OK);
    BOUNCE_ASSERT(whTestDma_BounceOutstanding() == 0);

    whTestDma_BounceSetAllocBudget(1); /* meta PRE ok, data PRE fails */
    BOUNCE_ASSERT(wh_Client_NvmAddObjectDmaRequest(
                      client, &meta, dataLen, (const uint8_t*)dataIn) !=
                  WH_ERROR_OK);
    BOUNCE_ASSERT(whTestDma_BounceOutstanding() == 0); /* meta slot released */
    whTestDma_BounceSetAllocBudget(-1);                /* restore unlimited */
    BOUNCE_ASSERT(whTestDma_BounceStrayPosts() == 0);

    /* --- KeyCacheDma (server READS) then KeyExportDma (server WRITES): the
     * use-after-free guard. If KeyCacheDma POSTs inside the Request (the old
     * bug), the key slot is poisoned before the server reads it, the server
     * caches poison, and the exported key mismatches keyIn below. --- */
    BOUNCE_FAIL(wh_Client_KeyCacheDmaRequest(client, 0, labelIn, sizeof(labelIn),
                                             keyIn, sizeof(keyIn), keyIdIn));
    BOUNCE_FAIL(wh_Server_HandleRequestMessage(server));
    BOUNCE_FAIL(wh_Client_KeyCacheDmaResponse(client, &keyIdOut));
    BOUNCE_ASSERT(whTestDma_BounceOutstanding() == 0);

    memset(keyOut, 0, sizeof(keyOut));
    memset(labelOut, 0, sizeof(labelOut));
    BOUNCE_FAIL(wh_Client_KeyExportDmaRequest(client, keyIdOut, keyOut,
                                              sizeof(keyOut)));
    BOUNCE_FAIL(wh_Server_HandleRequestMessage(server));
    BOUNCE_FAIL(wh_Client_KeyExportDmaResponse(client, labelOut,
                                               sizeof(labelOut), &keyOutSz));
    BOUNCE_ASSERT(keyOutSz == sizeof(keyIn));
    BOUNCE_ASSERT(0 == memcmp(keyIn, keyOut, sizeof(keyIn)));
    BOUNCE_ASSERT(0 == memcmp(labelIn, labelOut, sizeof(labelIn)));
    BOUNCE_ASSERT(whTestDma_BounceOutstanding() == 0);

    /* --- Teeth check: with the client callback removed, the raw client pointer
     * is outside the pool, so the server callback must reject it. --- */
    BOUNCE_FAIL(wh_Client_DmaRegisterCb(client, NULL));
    memset(dataOut, 0, sizeof(dataOut));
    BOUNCE_FAIL(wh_Client_NvmReadDmaRequest(client, meta.id, 0, dataLen,
                                            dataOut));
    BOUNCE_FAIL(wh_Server_HandleRequestMessage(server));
    BOUNCE_FAIL(wh_Client_NvmReadDmaResponse(client, &server_rc));
    BOUNCE_ASSERT(server_rc != WH_ERROR_OK);

    /* Remove the test object (normal-path teardown). */
    BOUNCE_FAIL(wh_Client_DmaRegisterCb(client, whTestDma_BounceClientCb));
    BOUNCE_FAIL(wh_Client_NvmDestroyObjectsRequest(client, 1, &meta.id));
    BOUNCE_FAIL(wh_Server_HandleRequestMessage(server));
    BOUNCE_FAIL(wh_Client_NvmDestroyObjectsResponse(client, &server_rc));
    BOUNCE_ASSERT(server_rc == WH_ERROR_OK);

    /* No mapping was leaked and no stray/double POST occurred across the run. */
    BOUNCE_ASSERT(whTestDma_BounceOutstanding() == 0);
    BOUNCE_ASSERT(whTestDma_BounceStrayPosts() == 0);

    WH_TEST_PRINT("Client *Dma translating-callback tests PASSED\n");

cleanup:
    /* Always unregister both callbacks so a failure cannot leak the pool-only
     * enforcement into later tests (both accept NULL). The test object is
     * removed on the normal path only; on failure the suite aborts and the next
     * harness instance uses fresh NVM, so we avoid more transport traffic over
     * a possibly half-processed request. */
    (void)wh_Client_DmaRegisterCb(client, NULL);
    (void)wh_Server_DmaRegisterCb(server, NULL);
    return rc;
}

#undef BOUNCE_FAIL
#undef BOUNCE_ASSERT
#endif /* WOLFHSM_CFG_DMA && WOLFHSM_CFG_ENABLE_CLIENT && \
          WOLFHSM_CFG_ENABLE_SERVER */

#ifdef WOLFHSM_CFG_ENABLE_CLIENT
static int _testClientCounter(whClientContext* client)
{
    const whNvmId  counterId              = 1;
    const uint32_t MAX_COUNTER_VAL        = 0xFFFFFFFF;
    const size_t   NUM_COUNTER_INCREMENTS = 2 * WOLFHSM_CFG_NVM_OBJECT_COUNT;
    size_t         i                      = 0;
    int            rc                     = 0;
    uint32_t       counter;
    int32_t        server_rc;
    uint32_t       avail_size;
    uint32_t       reclaim_size;
    whNvmId        avail_objects;
    whNvmId        reclaim_objects;
    whNvmId        baseAvailObjects;

    WH_TEST_PRINT("Testing NVM counters...\n");

    /* Capture the available-object baseline before creating any counters.
     * When the server is configured with an NVM-backed auth manager it stores
     * user records as NVM objects, so an "empty" NVM is not necessarily
     * WOLFHSM_CFG_NVM_OBJECT_COUNT objects. */
    WH_TEST_RETURN_ON_FAIL(rc = wh_Client_NvmGetAvailable(
                               client, &server_rc, &avail_size, &avail_objects,
                               &reclaim_size, &reclaim_objects));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    baseAvailObjects = avail_objects;

    WH_TEST_RETURN_ON_FAIL(wh_Client_CounterReset(client, counterId, &counter));
    WH_TEST_ASSERT_RETURN(counter == 0);

    /* Verify incrementation logic, ensuring we increment past the number of
     * available NVM objects ensuring we aren't leaking objects  */
    for (i = 0; i < NUM_COUNTER_INCREMENTS; i++) {
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_CounterIncrement(client, counterId, &counter));
        WH_TEST_ASSERT_RETURN(counter == i + 1);

        WH_TEST_RETURN_ON_FAIL(
            wh_Client_CounterRead(client, counterId, &counter));
        WH_TEST_ASSERT_RETURN(counter == i + 1);
    }

    WH_TEST_RETURN_ON_FAIL(wh_Client_CounterReset(client, counterId, &counter));
    WH_TEST_ASSERT_RETURN(counter == 0);

    /* test saturation */
    counter = MAX_COUNTER_VAL;
    WH_TEST_RETURN_ON_FAIL(wh_Client_CounterInit(client, counterId, &counter));
    WH_TEST_ASSERT_RETURN(counter == MAX_COUNTER_VAL);

    WH_TEST_RETURN_ON_FAIL(
        wh_Client_CounterIncrement(client, counterId, &counter));
    WH_TEST_ASSERT_RETURN(counter == MAX_COUNTER_VAL);

    WH_TEST_RETURN_ON_FAIL(
        wh_Client_CounterIncrement(client, counterId, &counter));
    WH_TEST_ASSERT_RETURN(counter == MAX_COUNTER_VAL);

    WH_TEST_RETURN_ON_FAIL(wh_Client_CounterRead(client, counterId, &counter));
    WH_TEST_ASSERT_RETURN(counter == MAX_COUNTER_VAL);

    WH_TEST_RETURN_ON_FAIL(wh_Client_CounterReset(client, counterId, &counter));
    WH_TEST_ASSERT_RETURN(counter == 0);


    WH_TEST_RETURN_ON_FAIL(wh_Client_CounterDestroy(client, counterId));

    /* verify reset and destroy work and don't leak slots */
    for (i = 1; i < NUM_COUNTER_INCREMENTS; i++) {
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_CounterReset(client, (whNvmId)i, &counter));
        WH_TEST_ASSERT_RETURN(counter == 0);

        WH_TEST_RETURN_ON_FAIL(wh_Client_CounterDestroy(client, (whNvmId)i));

        /* ensure we fail to read destroyed counter*/
        WH_TEST_ASSERT_RETURN(
            WH_ERROR_NOTFOUND ==
            wh_Client_CounterRead(client, (whNvmId)i, &counter));
    }

    /* Ensure NVM is back to the pre-test baseline */
    WH_TEST_RETURN_ON_FAIL(rc = wh_Client_NvmGetAvailable(
                               client, &server_rc, &avail_size, &avail_objects,
                               &reclaim_size, &reclaim_objects));
    WH_TEST_DEBUG_PRINT(
        "Client NvmGetAvailable:%d, server_rc:%d, avail_size:%d "
        "avail_objects:%d, reclaim_size:%d reclaim_objects:%d\n",
        rc, (int)server_rc, (int)avail_size, (int)avail_objects,
        (int)reclaim_size, (int)reclaim_objects);
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(avail_objects == baseAvailObjects);

    return WH_ERROR_OK;
}
#endif /* WOLFHSM_CFG_ENABLE_CLIENT */

#if defined(WOLFHSM_CFG_ENABLE_CLIENT) && defined(WOLFHSM_CFG_ENABLE_SERVER)
static int _clientServerSequentialTestConnectCb(void*           context,
                                                whCommConnected connected)
{
    (void)context;

    if (clientServerSequentialTestServerCtx == NULL) {
        WH_ERROR_PRINT("Client connect callback server context is NULL\n");
        WH_TEST_ASSERT_RETURN(0);
    }

    /* Set server connect flag. In a "real" system, this should signal the
     * server via out-of-band mechanism. The server app is responsible for
     * receiving this signal and calling wh_Server_SetConnected() */
    return wh_Server_SetConnected(clientServerSequentialTestServerCtx,
                                  connected);
}

/* Drive one INIT cycle on an already-initialized client/server pair to verify
 * the server enforces the [0, WH_CLIENT_ID_MAX] bound on client_id (so values
 * that would be silently truncated by the 4-bit USER field of whKeyId — e.g.
 * 16 aliasing the USER=0 global namespace, 17 aliasing client 1 — are
 * rejected at INIT instead of breaking per-client key isolation). Mutates
 * client->comm->client_id; caller is responsible for restoring it.
 *
 * Note: boundary coverage is limited to [0, 255] because
 * client->comm->client_id is uint8_t; values above 255 are truncated by the
 * host-side comm field before reaching the wire. */
static int _testInitClientIdBoundary(whClientContext* client,
                                     whServerContext* server,
                                     uint32_t client_id, int expect_ok)
{
    uint32_t resp_client_id = 0;
    uint32_t resp_server_id = 0;
    int      rc;
    uint8_t  prior_server_client_id = server->comm->client_id;

    client->comm->client_id = (uint8_t)client_id;

    WH_TEST_RETURN_ON_FAIL(wh_Client_CommInitRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    rc = wh_Client_CommInitResponse(client, &resp_client_id, &resp_server_id);

    if (expect_ok) {
        WH_TEST_ASSERT_RETURN(rc == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(resp_client_id == client_id);
    }
    else {
        /* Server returns BADARGS with size=0; client decodes that as ABORTED.
         */
        WH_TEST_ASSERT_RETURN(rc == WH_ERROR_ABORTED);
        /* Rejection must not corrupt server-side identity: a regression that
         * moved the assignment in _wh_Server_HandleCommRequest above the
         * bound check would still produce ABORTED on the wire but would
         * leave server->comm->client_id holding the rejected value. */
        WH_TEST_ASSERT_RETURN(server->comm->client_id ==
                              prior_server_client_id);
    }
    return WH_ERROR_OK;
}

static int _testOutOfBoundsNvmReads(whClientContext* client,
                                    whServerContext* server, whNvmId id)
{
    uint8_t       buffer[WOLFHSM_CFG_COMM_DATA_LEN];
    whNvmMetadata meta;
    whNvmSize     off, len;
    int32_t       server_rc;

    /* Get object metadata */
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetMetadataRequest(client, id));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetMetadataResponse(
        client, &server_rc, &meta.id, &meta.access, &meta.flags, &meta.len,
        sizeof(meta.label), meta.label));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

    /* Try to read len + 1 bytes, should clamp to len */
    off = 0;
    len = meta.len + 1;
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmReadRequest(client, id, off, len));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_NvmReadResponse(client, &server_rc, &len, buffer));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(len == meta.len);

    /* Try to read len bytes starting at 1 should clamp to len - 1 */
    off = 1;
    len = meta.len;
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmReadRequest(client, id, off, len));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_NvmReadResponse(client, &server_rc, &len, buffer));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(len == meta.len - 1);

    /* Try to read starting at len - 1 len bytes, should clamp to 1 */
    off = meta.len - 1;
    len = meta.len;
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmReadRequest(client, id, off, len));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_NvmReadResponse(client, &server_rc, &len, buffer));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(len == 1);

    /* Try to read starting at len, should fail */
    off = meta.len;
    len = 0;
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmReadRequest(client, id, off, len));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_NvmReadResponse(client, &server_rc, &len, buffer));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_BADARGS);

    /* Test with large offset (UINT16_MAX), should fail since offset >=
     * meta.len. Regression test for integer overflow safety in the
     * offset+len check */
    off = UINT16_MAX;
    len = 1;
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmReadRequest(client, id, off, len));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_NvmReadResponse(client, &server_rc, &len, buffer));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_BADARGS);

    /* Test clamping with offset at midpoint and len exceeding remaining object
     * size. Verifies the overflow-safe comparison (len > meta.len - offset)
     * correctly clamps when offset + len would exceed meta.len */
    off = meta.len / 2;
    len = meta.len;
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmReadRequest(client, id, off, len));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_NvmReadResponse(client, &server_rc, &len, buffer));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(len == meta.len - meta.len / 2);

    return WH_ERROR_OK;
}

int whTest_ClientServerSequential(whTestNvmBackendType nvmType)
{
    int ret = 0;

    /* Transport memory configuration */
    uint8_t              req[BUFFER_SIZE];
    uint8_t              resp[BUFFER_SIZE];
    whTransportMemConfig tmcf[1] = {{
        .req       = (whTransportMemCsr*)req,
        .req_size  = sizeof(req),
        .resp      = (whTransportMemCsr*)resp,
        .resp_size = sizeof(resp),
    }};

    /* Client configuration/contexts */
    whTransportClientCb         tccb[1]    = {WH_TRANSPORT_MEM_CLIENT_CB};
    whTransportMemClientContext tmcc[1]    = {0};
    whCommClientConfig          cc_conf[1] = {{
                 .transport_cb      = tccb,
                 .transport_context = (void*)tmcc,
                 .transport_config  = (void*)tmcf,
                 .client_id         = WH_TEST_DEFAULT_CLIENT_ID,
                 .connect_cb        = _clientServerSequentialTestConnectCb,
    }};

    whClientContext client[1] = {0};

    whClientConfig c_conf[1] = {{
        .comm = cc_conf,
    }};

    /* Server configuration/contexts */
    whTransportServerCb         tscb[1]    = {WH_TRANSPORT_MEM_SERVER_CB};
    whTransportMemServerContext tmsc[1]    = {0};
    whCommServerConfig          cs_conf[1] = {{
                 .transport_cb      = tscb,
                 .transport_context = (void*)tmsc,
                 .transport_config  = (void*)tmcf,
                 .server_id         = 124,
    }};

    /* RamSim Flash state and configuration */
    uint8_t memory[FLASH_RAM_SIZE] = {0};
    whFlashRamsimCtx fc[1]      = {0};
    whFlashRamsimCfg fc_conf[1] = {{
        .size       = FLASH_RAM_SIZE,    /* 1MB  Flash */
        .sectorSize = FLASH_SECTOR_SIZE, /* 128KB  Sector Size */
        .pageSize   = FLASH_PAGE_SIZE,   /* 8B   Page Size */
        .erasedByte = ~(uint8_t)0,
        .memory     = memory,
    }};
    const whFlashCb  fcb[1]     = {WH_FLASH_RAMSIM_CB};

    whTestNvmBackendUnion nvm_setup;
    whNvmConfig           n_conf[1] = {0};
    whNvmContext nvm[1]    = {{0}};

    WH_TEST_RETURN_ON_FAIL(
        whTest_NvmCfgBackend(nvmType, &nvm_setup, n_conf, fc_conf, fc, fcb));

#ifndef WOLFHSM_CFG_NO_CRYPTO
    whServerCryptoContext crypto[1] = {0};
#endif

    whServerConfig s_conf[1] = {{
        .comm_config = cs_conf,
        .nvm         = nvm,
#ifndef WOLFHSM_CFG_NO_CRYPTO
        .crypto = crypto,
#endif
    }};
    whServerContext server[1] = {0};

    whCommConnected server_connected = WH_COMM_DISCONNECTED;

    /* Expose the server context to our client connect callback */
    clientServerSequentialTestServerCtx = server;

#ifndef WOLFHSM_CFG_NO_CRYPTO
    WH_TEST_RETURN_ON_FAIL(wolfCrypt_Init());
    WH_TEST_RETURN_ON_FAIL(wc_InitRng_ex(crypto->rng, NULL, INVALID_DEVID));
#endif
    WH_TEST_RETURN_ON_FAIL(wh_Nvm_Init(nvm, n_conf));

    /* Server API should return NOTREADY until the server is connected */
    WH_TEST_RETURN_ON_FAIL(wh_Server_GetConnected(server, &server_connected));
    WH_TEST_ASSERT_RETURN(WH_COMM_DISCONNECTED == server_connected);
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTREADY ==
                          wh_Server_HandleRequestMessage(server));


    /* Init client and server contexts. NOTE: in this test the server MUST be
    initialized before the client, as the client init function triggers the
    server "connect" via the connect callback, and this will be overwritten (set
    to zero) on server init */
    WH_TEST_RETURN_ON_FAIL(wh_Server_Init(server, s_conf));
    WH_TEST_RETURN_ON_FAIL(wh_Client_Init(client, c_conf));

    /* Ensure server is now "connected" */
    WH_TEST_RETURN_ON_FAIL(wh_Server_GetConnected(server, &server_connected));
    WH_TEST_ASSERT_RETURN(WH_COMM_CONNECTED == server_connected);

    int      counter                  = 1;
    WH_DMA_ALIGNED char
             recv_buffer[WH_DMA_PAD_SIZE(WOLFHSM_CFG_COMM_DATA_LEN)] = {0};
    char     send_buffer[WOLFHSM_CFG_COMM_DATA_LEN] = {0};
    uint16_t send_len                 = 0;
    uint16_t recv_len                 = 0;

    int32_t  server_rc       = 0;
    uint32_t client_id       = 0;
    uint32_t server_id       = 0;
    uint32_t avail_size      = 0;
    uint32_t reclaim_size    = 0;
    whNvmId  avail_objects   = 0;
    whNvmId  reclaim_objects = 0;

    /* Ensure null terminated */
    uint8_t version[WH_INFO_VERSION_LEN + 1] = {0};
    uint8_t build[WH_INFO_VERSION_LEN + 1] = {0};
    uint32_t cfg_comm_data_len = 0;
    uint32_t cfg_nvm_object_count = 0;
    uint32_t cfg_server_keycache_count = 0;
    uint32_t cfg_server_keycache_bufsize = 0;
    uint32_t cfg_server_keycache_bigcount = 0;
    uint32_t cfg_server_keycache_bigbufsize = 0;
    uint32_t cfg_server_customcb_count = 0;
    uint32_t cfg_server_dmaaddr_count = 0;
    uint32_t debug_state = 0;
    uint32_t boot_state = 0;
    uint32_t lifecycle_state = 0;
    uint32_t nvm_state = 0;

    /* Check that the server side is ready to recv */
    WH_TEST_ASSERT_RETURN(WH_ERROR_NOTREADY ==
                          wh_Server_HandleRequestMessage(server));

    /* Send the comm init message so server can obtain client ID */
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommInitRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommInitResponse(client, &client_id, &server_id));
    WH_TEST_ASSERT_RETURN(client_id == client->comm->client_id);

    /* Verify INIT rejects out-of-range client_id values that would otherwise
     * be silently truncated by the 4-bit USER field of whKeyId. */
    WH_TEST_RETURN_ON_FAIL(_testInitClientIdBoundary(client, server, 16, 0));
    WH_TEST_RETURN_ON_FAIL(_testInitClientIdBoundary(client, server, 17, 0));
    WH_TEST_RETURN_ON_FAIL(_testInitClientIdBoundary(client, server, 32, 0));
    WH_TEST_RETURN_ON_FAIL(_testInitClientIdBoundary(client, server, 255, 0));
    /* client_id 0 is reserved and rejected */
    WH_TEST_RETURN_ON_FAIL(_testInitClientIdBoundary(client, server, 0, 0));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, WH_CLIENT_ID_MAX, 1));
    /* Restore default client_id so the rest of the sequential test runs with
     * the expected per-client identity on both ends. */
    WH_TEST_RETURN_ON_FAIL(_testInitClientIdBoundary(
        client, server, WH_TEST_DEFAULT_CLIENT_ID, 1));

    /* Send the comm info message */
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommInfoRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommInfoResponse(client,
            version,
            build,
            &cfg_comm_data_len,
            &cfg_nvm_object_count,
            &cfg_server_keycache_count,
            &cfg_server_keycache_bufsize,
            &cfg_server_keycache_bigcount,
            &cfg_server_keycache_bigbufsize,
            &cfg_server_customcb_count,
            &cfg_server_dmaaddr_count,
            &debug_state,
            &boot_state,
            &lifecycle_state,
            &nvm_state));
    WH_TEST_DEBUG_PRINT("Server Info: \n - Version:%s\n - Build:%s\n", version, build);
    WH_TEST_DEBUG_PRINT(" - cfg_comm_data_len:%u\n", (unsigned int)cfg_comm_data_len);
    WH_TEST_DEBUG_PRINT(" - cfg_nvm_object_count:%u\n", (unsigned int)cfg_nvm_object_count);
    WH_TEST_DEBUG_PRINT(" - cfg_server_keycache_count:%u\n",
           (unsigned int)cfg_server_keycache_count);
    WH_TEST_DEBUG_PRINT(" - cfg_server_keycache_bufsize:%u\n",
           (unsigned int)cfg_server_keycache_bufsize);
    WH_TEST_DEBUG_PRINT(" - cfg_server_keycache_bigcount:%u\n",
           (unsigned int)cfg_server_keycache_bigcount);
    WH_TEST_DEBUG_PRINT(" - cfg_server_keycache_bigbufsize:%u\n",
           (unsigned int)cfg_server_keycache_bigbufsize);
    WH_TEST_DEBUG_PRINT(" - cfg_server_customcb_count:%u\n",
           (unsigned int)cfg_server_customcb_count);
    WH_TEST_DEBUG_PRINT(" - cfg_server_dmaaddr_count:%u\n",
           (unsigned int)cfg_server_dmaaddr_count);
    WH_TEST_DEBUG_PRINT(" - debug_state:%u\n", (unsigned int)debug_state);
    WH_TEST_DEBUG_PRINT(" - boot_state:%u\n", (unsigned int)boot_state);
    WH_TEST_DEBUG_PRINT(" - lifecycle_state:%u\n", (unsigned int)lifecycle_state);
    WH_TEST_DEBUG_PRINT(" - nvm_state:%u\n", (unsigned int)nvm_state);

    for (counter = 0; counter < REPEAT_COUNT; counter++) {

        /* Prepare echo test */
        send_len =
            snprintf(send_buffer, sizeof(send_buffer), "Request:%u", counter);
        (void)snprintf(recv_buffer, sizeof(recv_buffer), "NOTHING RECEIVED");
        recv_len = 0;

        WH_TEST_RETURN_ON_FAIL(
            wh_Client_EchoRequest(client, send_len, send_buffer));
        WH_TEST_DEBUG_PRINT("Client EchoRequest:%d, len:%d, %.*s\n", ret,
                            send_len, send_len, send_buffer);

        if (counter == 0) {
            WH_TEST_ASSERT_RETURN(
                WH_ERROR_NOTREADY ==
                wh_Client_EchoResponse(client, &recv_len, recv_buffer));
        }

        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));

        WH_TEST_DEBUG_PRINT("Server HandleRequestMessage:%d\n", ret);

        WH_TEST_RETURN_ON_FAIL(
            wh_Client_EchoResponse(client, &recv_len, recv_buffer));

        WH_TEST_DEBUG_PRINT(
            "Client EchoResponse:%d, len:%d, %.*s, expected:%.*s\n", ret,
            recv_len, recv_len, recv_buffer, send_len, send_buffer);
        WH_TEST_ASSERT_RETURN(recv_len == send_len);
        WH_TEST_ASSERT_RETURN(strncmp(recv_buffer, send_buffer, recv_len) == 0);
    }

    /* Perform NVM tests */
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmInitRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_NvmInitResponse(client, &server_rc, &client_id, &server_id));

    WH_TEST_DEBUG_PRINT(
        "Client NvmInitResponse:%d, server_rc:%d, clientid:%d serverid:%d\n",
        ret, (int)server_rc, (int)client_id, (int)server_id);
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);


    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableResponse(
        client, &server_rc, &avail_size, &avail_objects, &reclaim_size,
        &reclaim_objects));
    WH_TEST_DEBUG_PRINT(
        "Client NvmGetAvailableResponse:%d, server_rc:%d avail_size:%d "
        "avail_objects:%d, reclaim_size:%d reclaim_objects:%d\n",
        ret, (int)server_rc, (int)avail_size, (int)avail_objects,
        (int)reclaim_size, (int)reclaim_objects);
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(avail_objects == WOLFHSM_CFG_NVM_OBJECT_COUNT);


    for (counter = 0; counter < 5; counter++) {
        whNvmId     id                          = counter + 20;
        whNvmAccess access                      = WH_NVM_ACCESS_ANY;
        whNvmFlags  flags                       = WH_NVM_FLAGS_NONE;
        whNvmSize   label_len                   = 0;
        char        label[WH_NVM_LABEL_LEN]     = {0};
        whNvmSize   len                         = 0;

        whNvmId     gid                         = 0;
        whNvmAccess gaccess                     = 0;
        whNvmFlags  gflags                      = 0;
        char        glabel[WH_NVM_LABEL_LEN]    = {0};
        whNvmSize   glen                        = 0;
        whNvmSize   rlen                        = 0;

        whNvmId lastAvailObjects = 0;

        label_len = snprintf(label, sizeof(label), "Label:%d", id);
        len = snprintf(send_buffer, sizeof(send_buffer), "Data:%d Counter:%d",
                       id, counter);

        WH_TEST_DEBUG_PRINT(
            "Client NvmAddObjectRequest:%d, id:%u, access:0x%x, flags:0x%x, "
            "len:%u label:%s\nData:%s\n",
            ret, id, access, flags, len, label, send_buffer);

        lastAvailObjects = avail_objects;

        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmAddObjectRequest(
            client, id, access, flags, label_len, (uint8_t*)label, len,
            (uint8_t*)send_buffer));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_NvmAddObjectResponse(client, &server_rc));
        WH_TEST_DEBUG_PRINT("Client NvmAddObjectResponse:%d, server_rc:%d\n",
                            ret, (int)server_rc);
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableRequest(client));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableResponse(
            client, &server_rc, &avail_size, &avail_objects, &reclaim_size,
            &reclaim_objects));
        WH_TEST_DEBUG_PRINT(
            "Client NvmGetAvailableResponse:%d, server_rc:%d, avail_size:%d "
            "avail_objects:%d, reclaim_size:%d reclaim_objects:%d\n",
            ret, (int)server_rc, (int)avail_size, (int)avail_objects,
            (int)reclaim_size, (int)reclaim_objects);

        /* Check that available objects decreased by one */
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(lastAvailObjects - 1 == avail_objects);

        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetMetadataRequest(client, id));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetMetadataResponse(
            client, &server_rc, &gid, &gaccess, &gflags, &glen, sizeof(glabel),
            (uint8_t*)glabel));
        WH_TEST_DEBUG_PRINT(
            "Client NvmGetMetadataResponse:%d, id:%u, access:0x%x, "
            "flags:0x%x, len:%u label:%s\n",
            ret, gid, gaccess, gflags, glen, glabel);

        /* Ensure metadata matches that of the object we just wrote */
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(gid == id);

        memset(recv_buffer, 0, sizeof(recv_buffer));
        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmReadRequest(client, id, 0, glen));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmReadResponse(
            client, &server_rc, &rlen, (uint8_t*)recv_buffer));
        WH_TEST_DEBUG_PRINT(
            "Client NvmReadResponse:%d, server_rc:%d id:%u, len:%u data:%s\n",
            ret, (int)server_rc, (unsigned int)gid, (unsigned int)rlen,
            recv_buffer);

        /* Ensure data and size of response object matches that of the written
         * object */
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(rlen == len);
        WH_TEST_ASSERT_RETURN(0 == memcmp(send_buffer, recv_buffer, len));
    }

    /* Perform out-of-bounds read tests on first object written */
    WH_TEST_RETURN_ON_FAIL(_testOutOfBoundsNvmReads(client, server, 20));

    whNvmAccess list_access = WH_NVM_ACCESS_ANY;
    whNvmFlags  list_flags  = WH_NVM_FLAGS_NONE;
    whNvmId     list_id     = 0;
    whNvmId     list_count  = 0;
    do {
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_NvmListRequest(client, list_access, list_flags, list_id));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmListResponse(
            client, &server_rc, &list_count, &list_id));
        WH_TEST_DEBUG_PRINT(
            "Client NvmListResponse:%d, server_rc:%d count:%u id:%u\n", ret,
            (int)server_rc, (unsigned int)list_count, (unsigned int)list_id);

        if (list_count > 0) {
            /* ensure list_id contains ID of object written, and list_count
             * shows remaining items in list */
            WH_TEST_ASSERT_RETURN(list_id == 20 + (5 - list_count));

            WH_TEST_RETURN_ON_FAIL(
                wh_Client_NvmDestroyObjectsRequest(client, 1, &list_id));
            WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
            WH_TEST_RETURN_ON_FAIL(
                wh_Client_NvmDestroyObjectsResponse(client, &server_rc));
            WH_TEST_DEBUG_PRINT(
                "Client NvmDestroyObjectsResponse:%d, server_rc:%d for "
                "id:%u with count:%u\n",
                ret, (int)server_rc, (unsigned int)list_id,
                (unsigned int)list_count);
            WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

            /* Ensure object was destroyed and no longer exists */
            WH_TEST_RETURN_ON_FAIL(
                wh_Client_NvmGetMetadataRequest(client, list_id));
            WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
            WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetMetadataResponse(
                client, &server_rc, NULL, NULL, NULL, NULL, 0, NULL));
            WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == server_rc);

            WH_TEST_DEBUG_PRINT(
                "Client NvmListResponse:%d, server_rc:%d count:%u id:%u\n", ret,
                (int)server_rc, (unsigned int)list_count,
                (unsigned int)list_id);

            list_id = 0;
        }
    } while (list_count > 0);


    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableResponse(
        client, &server_rc, &avail_size, &avail_objects, &reclaim_size,
        &reclaim_objects));
    WH_TEST_ASSERT_RETURN(avail_objects == WOLFHSM_CFG_NVM_OBJECT_COUNT);

#ifdef WOLFHSM_CFG_DMA
    /* Same writeback test, but with DMA */
    for (counter = 0; counter < 5; counter++) {
        whNvmMetadata meta = {
            .id     = counter + 40,
            .access = WH_NVM_ACCESS_ANY,
            .flags  = WH_NVM_FLAGS_NONE,
            .len    = 0,
            .label  = {0},
        };
        whNvmSize len = 0;

        whNvmId     gid                         = 0;
        whNvmAccess gaccess                     = 0;
        whNvmFlags  gflags                      = 0;
        char        glabel[WH_NVM_LABEL_LEN]    = {0};
        whNvmSize   glen                        = 0;

        whNvmId lastAvailObjects = 0;

        snprintf((char*)(meta.label), sizeof(meta.label), "Label:%d", meta.id);
        len = snprintf(send_buffer, sizeof(send_buffer), "Data:%d Counter:%d",
                       meta.id, counter);

        WH_TEST_DEBUG_PRINT(
            "Client NvmAddObjectDmaRequest:%d, id:%u, access:0x%x, "
            "flags:0x%x, len:%u label:%s\nData:%s\n",
            ret, meta.id, meta.access, meta.flags, len, meta.label,
            send_buffer);

        lastAvailObjects = avail_objects;

        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmAddObjectDmaRequest(
            client, &meta, len, (uint8_t*)send_buffer));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_NvmAddObjectDmaResponse(client, &server_rc));
        WH_TEST_DEBUG_PRINT(
            "Client NvmAddObjectDmaResponse:%d, server_rc:%d, meta.len:%u\n",
            ret, (int)server_rc, (unsigned int)meta.len);
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableRequest(client));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableResponse(
            client, &server_rc, &avail_size, &avail_objects, &reclaim_size,
            &reclaim_objects));
        WH_TEST_DEBUG_PRINT(
            "Client NvmGetAvailableResponse:%d, server_rc:%d, avail_size:%d "
            "avail_objects:%d, reclaim_size:%d reclaim_objects:%d\n",
            ret, (int)server_rc, (int)avail_size, (int)avail_objects,
            (int)reclaim_size, (int)reclaim_objects);
        WH_TEST_ASSERT_RETURN(lastAvailObjects - 1 == avail_objects);

        WH_TEST_RETURN_ON_FAIL(
            wh_Client_NvmGetMetadataRequest(client, meta.id));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetMetadataResponse(
            client, &server_rc, &gid, &gaccess, &gflags, &glen, sizeof(glabel),
            (uint8_t*)glabel));
        WH_TEST_DEBUG_PRINT(
            "Client NvmGetMetadataResponse:%d, id:%u, access:0x%x, "
            "flags:0x%x, len:%u label:%s\n",
            ret, gid, gaccess, gflags, glen, glabel);

        /* Ensure metadata matches that of the object we just wrote */
        WH_TEST_ASSERT_RETURN(gid == meta.id);


        memset(recv_buffer, 0, sizeof(recv_buffer));
        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmReadDmaRequest(
            client, meta.id, 0, glen, (uint8_t*)recv_buffer));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_NvmReadDmaResponse(client, &server_rc));
        WH_TEST_DEBUG_PRINT(
            "Client NvmReadDmaResponse:%d, server_rc:%d id:%u, len:%u "
            "data:%s\n",
            ret, (int)server_rc, (unsigned int)gid, (unsigned int)glen,
            recv_buffer);

        /* Ensure data and size of response object matches that of the written
         * object */
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(glen == len);
        WH_TEST_ASSERT_RETURN(0 == memcmp(send_buffer, recv_buffer, len));
    }

    do {
        WH_TEST_RETURN_ON_FAIL(
            wh_Client_NvmListRequest(client, list_access, list_flags, list_id));
        WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
        WH_TEST_RETURN_ON_FAIL(wh_Client_NvmListResponse(
            client, &server_rc, &list_count, &list_id));
        WH_TEST_DEBUG_PRINT(
            "Client NvmListResponse:%d, server_rc:%d count:%u id:%u\n", ret,
            (int)server_rc, (unsigned int)list_count, (unsigned int)list_id);
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

        if (list_count > 0) {
            /* ensure list_id contains ID of object written, and list_count
             * shows remaining items in list */
            WH_TEST_ASSERT_RETURN(list_id == 40 + (5 - list_count));

            WH_TEST_RETURN_ON_FAIL(
                wh_Client_NvmDestroyObjectsRequest(client, 1, &list_id));
            WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
            WH_TEST_RETURN_ON_FAIL(
                wh_Client_NvmDestroyObjectsResponse(client, &server_rc));
            WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

            WH_TEST_DEBUG_PRINT(
                "Client NvmDestroyObjectsResponse:%d, server_rc:%d for "
                "id:%u with count:%u\n",
                ret, (int)server_rc, (unsigned int)list_id,
                (unsigned int)list_count);

            /* Ensure object was destroyed and no longer exists */
            WH_TEST_RETURN_ON_FAIL(
                wh_Client_NvmGetMetadataRequest(client, list_id));
            WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
            WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetMetadataResponse(
                client, &server_rc, NULL, NULL, NULL, NULL, 0, NULL));
            WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == server_rc);

            list_id = 0;
        }
    } while (list_count > 0);


    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmCleanupRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmCleanupResponse(client, &server_rc));
    WH_TEST_DEBUG_PRINT("Client NvmCleanupResponse:%d, server_rc:%d\n", ret,
                        (int)server_rc);
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailableResponse(
        client, &server_rc, &avail_size, &avail_objects, &reclaim_size,
        &reclaim_objects));
    WH_TEST_DEBUG_PRINT(
        "Client NvmGetAvailableResponse:%d, server_rc:%d, avail_size:%d "
        "avail_objects:%d, reclaim_size:%d reclaim_objects:%d\n",
        ret, (int)server_rc, (int)avail_size, (int)avail_objects,
        (int)reclaim_size, (int)reclaim_objects);
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(avail_objects == WOLFHSM_CFG_NVM_OBJECT_COUNT);

#endif /* WOLFHSM_CFG_DMA */

    /* Test custom registered callbacks */
    WH_TEST_RETURN_ON_FAIL(_testCallbacks(server, client));

#ifdef WOLFHSM_CFG_DMA
    /* Test DMA callbacks and address allowlisting */
    WH_TEST_RETURN_ON_FAIL(_testDma(server, client));

    /* Drive the client *Dma APIs through a translating callback so a missing
     * translation is caught on POSIX, not just on cross-domain hardware. */
    WH_TEST_RETURN_ON_FAIL(_testClientDmaBounce(server, client));
#endif /* WOLFHSM_CFG_DMA */

    /* Check that we are still connected */
    WH_TEST_RETURN_ON_FAIL(wh_Server_GetConnected(server, &server_connected));
    WH_TEST_ASSERT_RETURN(server_connected == WH_COMM_CONNECTED);

    /* Disconnect the server */
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommCloseRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommCloseResponse(client));

    /* Ensure we show as disconnected */
    WH_TEST_RETURN_ON_FAIL(wh_Server_GetConnected(server, &server_connected));
    WH_TEST_ASSERT_RETURN(server_connected == WH_COMM_DISCONNECTED);

    /* Clean up the contexts */
    WH_TEST_RETURN_ON_FAIL(wh_Server_Cleanup(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_Cleanup(client));

    wh_Nvm_Cleanup(nvm);
#ifndef WOLFHSM_CFG_NO_CRYPTO
    wc_FreeRng(crypto->rng);
    wolfCrypt_Cleanup();
#endif

    return ret;
}

/* COMM INIT callback state for the client ID binding test */
typedef struct {
    int     calls;
    int     refuseRc;      /* returned for any ID other than allowClientId */
    uint8_t allowClientId; /* only ID accepted, 0 accepts any */
    uint8_t lastClientId;
} whTestCommInitCbState;

static int _testCommInitCb(whServerContext* server, uint8_t clientId, void* arg)
{
    whTestCommInitCbState* state = (whTestCommInitCbState*)arg;

    if ((server == NULL) || (state == NULL)) {
        return WH_ERROR_BADARGS;
    }
    state->calls++;
    state->lastClientId = clientId;
    if ((state->allowClientId != 0) && (clientId != state->allowClientId)) {
        return state->refuseRc;
    }
    return WH_ERROR_OK;
}

/* Start a connected client and server on the memory transport */
static int _testClientIdPairInit(whClientContext* client,
                                 whClientConfig*  c_conf,
                                 whServerContext* server,
                                 whServerConfig*  s_conf)
{
    WH_TEST_RETURN_ON_FAIL(wh_Server_Init(server, s_conf));
    WH_TEST_RETURN_ON_FAIL(wh_Server_SetConnected(server, WH_COMM_CONNECTED));
    WH_TEST_RETURN_ON_FAIL(wh_Client_Init(client, c_conf));
    return WH_ERROR_OK;
}

static int _testClientIdPairCleanup(whClientContext* client,
                                    whServerContext* server)
{
    WH_TEST_RETURN_ON_FAIL(wh_Server_Cleanup(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_Cleanup(client));
    return WH_ERROR_OK;
}

/* End the session with COMM CLOSE, then start a new one on the same server
 * context */
static int _testClientIdReconnect(whClientContext* client,
                                  whServerContext* server)
{
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommCloseRequest(client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommCloseResponse(client));
    WH_TEST_ASSERT_RETURN(server->comm->client_id == 0);
    WH_TEST_RETURN_ON_FAIL(wh_Server_SetConnected(server, WH_COMM_CONNECTED));
    return WH_ERROR_OK;
}

/* Server-side client ID binding: a client ID assigned to the channel in the
 * server comm config, and the server COMM INIT callback */
static int _testClientServerClientIdBinding(void)
{
    const uint8_t assignedId = WH_TEST_DEFAULT_CLIENT_ID + 1;
    const uint8_t otherId    = WH_TEST_DEFAULT_CLIENT_ID + 2;

    /* Transport memory configuration */
    uint8_t              req[BUFFER_SIZE];
    uint8_t              resp[BUFFER_SIZE];
    whTransportMemConfig tmcf[1] = {{
        .req       = (whTransportMemCsr*)req,
        .req_size  = sizeof(req),
        .resp      = (whTransportMemCsr*)resp,
        .resp_size = sizeof(resp),
    }};

    /* Client configuration/contexts */
    whTransportClientCb         tccb[1]    = {WH_TRANSPORT_MEM_CLIENT_CB};
    whTransportMemClientContext tmcc[1]    = {0};
    whCommClientConfig          cc_conf[1] = {{
                 .transport_cb      = tccb,
                 .transport_context = (void*)tmcc,
                 .transport_config  = (void*)tmcf,
                 .client_id         = WH_TEST_DEFAULT_CLIENT_ID,
    }};
    whClientConfig              c_conf[1]  = {{
                      .comm = cc_conf,
    }};
    whClientContext             client[1]  = {0};

    /* Server configuration/contexts. COMM INIT needs no NVM or crypto. */
    whTransportServerCb         tscb[1]    = {WH_TRANSPORT_MEM_SERVER_CB};
    whTransportMemServerContext tmsc[1]    = {0};
    whCommServerConfig          cs_conf[1] = {{
                 .transport_cb      = tscb,
                 .transport_context = (void*)tmsc,
                 .transport_config  = (void*)tmcf,
                 .server_id         = 124,
    }};
    whServerConfig              s_conf[1]  = {{
                      .comm_config = cs_conf,
    }};
    whServerContext             server[1]  = {0};

    whTestCommInitCbState cbState;

    WH_TEST_PRINT("Testing client/server: server-assigned client ID...\n");

    /* An assigned ID that no client can bind is a config error */
    cs_conf->client_id = WH_CLIENT_ID_MAX + 1;
    WH_TEST_ASSERT_RETURN(WH_ERROR_BADARGS == wh_Server_Init(server, s_conf));

    /* The largest client ID is a valid assignment */
    cs_conf->client_id = WH_CLIENT_ID_MAX;
    WH_TEST_RETURN_ON_FAIL(
        _testClientIdPairInit(client, c_conf, server, s_conf));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, WH_CLIENT_ID_MAX, 1));
    WH_TEST_RETURN_ON_FAIL(_testClientIdPairCleanup(client, server));

    /* Assigned ID: only that ID can bind, including later in the session */
    cs_conf->client_id = assignedId;
    WH_TEST_RETURN_ON_FAIL(
        _testClientIdPairInit(client, c_conf, server, s_conf));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, otherId, 0));
    /* Still unbound */
    WH_TEST_ASSERT_RETURN(server->comm->client_id == 0);
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, assignedId, 1));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, otherId, 0));
    WH_TEST_ASSERT_RETURN(server->comm->client_id == assignedId);
    /* The range check still applies */
    WH_TEST_RETURN_ON_FAIL(_testInitClientIdBoundary(client, server, 0, 0));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, assignedId, 1));
    /* The assigned ID still applies after a reconnect */
    WH_TEST_RETURN_ON_FAIL(_testClientIdReconnect(client, server));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, otherId, 0));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, assignedId, 1));
    WH_TEST_RETURN_ON_FAIL(_testClientIdPairCleanup(client, server));

    WH_TEST_PRINT("Testing client/server: COMM INIT callback...\n");

    /* Callback only: the callback decides which ID can bind */
    memset(&cbState, 0, sizeof(cbState));
    cbState.allowClientId = assignedId;
    cbState.refuseRc      = WH_ERROR_ACCESS;
    cs_conf->client_id    = 0;
    s_conf->commInitCb    = _testCommInitCb;
    s_conf->commInitCbArg = &cbState;
    WH_TEST_RETURN_ON_FAIL(
        _testClientIdPairInit(client, c_conf, server, s_conf));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, assignedId, 1));
    WH_TEST_ASSERT_RETURN(cbState.calls == 1);
    WH_TEST_ASSERT_RETURN(cbState.lastClientId == assignedId);
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, otherId, 0));
    WH_TEST_ASSERT_RETURN(cbState.calls == 2);
    WH_TEST_ASSERT_RETURN(cbState.lastClientId == otherId);
    WH_TEST_ASSERT_RETURN(server->comm->client_id == assignedId);
    /* Out of range IDs are refused before the callback runs */
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, WH_CLIENT_ID_MAX + 1, 0));
    WH_TEST_ASSERT_RETURN(cbState.calls == 2);
    /* The callback still runs after a reconnect */
    WH_TEST_RETURN_ON_FAIL(_testClientIdReconnect(client, server));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, otherId, 0));
    WH_TEST_ASSERT_RETURN(cbState.calls == 3);
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, assignedId, 1));
    WH_TEST_ASSERT_RETURN(cbState.calls == 4);
    /* Any value other than WH_ERROR_OK refuses, including a positive one */
    cbState.refuseRc = 1;
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, otherId, 0));
    WH_TEST_ASSERT_RETURN(cbState.calls == 5);
    WH_TEST_RETURN_ON_FAIL(_testClientIdPairCleanup(client, server));

    /* Assigned ID and callback: the assigned ID is checked first, and the
     * callback can still refuse the assigned ID */
    memset(&cbState, 0, sizeof(cbState));
    cbState.allowClientId = otherId;
    cbState.refuseRc      = WH_ERROR_ACCESS;
    cs_conf->client_id    = assignedId;
    WH_TEST_RETURN_ON_FAIL(
        _testClientIdPairInit(client, c_conf, server, s_conf));
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, otherId, 0));
    WH_TEST_ASSERT_RETURN(cbState.calls == 0);
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, assignedId, 0));
    WH_TEST_ASSERT_RETURN(cbState.calls == 1);
    cbState.allowClientId = assignedId;
    WH_TEST_RETURN_ON_FAIL(
        _testInitClientIdBoundary(client, server, assignedId, 1));
    WH_TEST_ASSERT_RETURN(cbState.calls == 2);
    WH_TEST_RETURN_ON_FAIL(_testClientIdPairCleanup(client, server));

    return WH_ERROR_OK;
}
#endif /* WOLFHSM_CFG_ENABLE_CLIENT && WOLFHSM_CFG_ENABLE_SERVER */

#ifdef WOLFHSM_CFG_ENABLE_CLIENT
int whTest_ClientServerClientConfig(whClientConfig* clientCfg)
{
    int ret = 0;
    whClientContext client[1] = {0};

    WH_TEST_RETURN_ON_FAIL(wh_Client_Init(client, clientCfg));

    int counter = 1;
    WH_DMA_ALIGNED char
             recv_buffer[WH_DMA_PAD_SIZE(WOLFHSM_CFG_COMM_DATA_LEN)] = {0};
    char send_buffer[WOLFHSM_CFG_COMM_DATA_LEN] = {0};
    uint16_t send_len = 0;
    uint16_t recv_len = 0;

    int32_t server_rc = 0;
    uint32_t client_id = 0;
    uint32_t server_id = 0;
    uint32_t avail_size = 0;
    uint32_t reclaim_size = 0;
    whNvmId avail_objects = 0;
    whNvmId reclaim_objects = 0;
    /* Baseline count of available NVM objects before this test writes any.
     * When the server is configured with an NVM-backed auth manager it stores
     * user records as NVM objects, so the empty baseline is not necessarily
     * WOLFHSM_CFG_NVM_OBJECT_COUNT. Capture it and assert the client's NVM
     * operations return to this baseline rather than to the absolute maximum. */
    whNvmId baseAvailObjects = 0;

    /* Init client/server comms */
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommInit(client, &client_id, &server_id));
    WH_TEST_ASSERT_RETURN(client_id == client->comm->client_id);

#ifdef WOLFHSM_CFG_ENABLE_AUTHENTICATION
    /* Attempt to log in as an admin user for the rest of the tests */
    WH_TEST_RETURN_ON_FAIL(wh_Client_AuthLogin(
        client, WH_AUTH_METHOD_PIN, TEST_ADMIN_USERNAME, TEST_ADMIN_PIN,
        strlen(TEST_ADMIN_PIN), &server_rc, NULL));
#endif /* WOLFHSM_CFG_ENABLE_AUTHENTICATION */

    for (counter = 0; counter < REPEAT_COUNT; counter++) {

        /* Prepare echo test */
        send_len =
            snprintf(send_buffer, sizeof(send_buffer), "Request:%u", counter);
        (void)snprintf(recv_buffer, sizeof(recv_buffer), "NOTHING RECEIVED");
        recv_len = 0;

        WH_TEST_RETURN_ON_FAIL(ret = wh_Client_Echo(client, send_len, send_buffer, &recv_len, recv_buffer));

        WH_TEST_PRINT("Client Echo:%d, len:%d, %.*s, expected:%.*s\n", ret,
                      recv_len, recv_len, recv_buffer, send_len, send_buffer);

        WH_TEST_ASSERT_RETURN( recv_len == send_len);
        WH_TEST_ASSERT_RETURN( strncmp(recv_buffer, send_buffer, recv_len) == 0);
    }

    /* Perform NVM tests */

    WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmInit(client, &server_rc, &client_id, &server_id));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

    WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmGetAvailable(
        client, &server_rc, &avail_size, &avail_objects, &reclaim_size,
        &reclaim_objects));

    WH_TEST_PRINT("Client NvmGetAvailable:%d, server_rc:%d avail_size:%d "
                  "avail_objects:%d, reclaim_size:%d reclaim_objects:%d\n",
                  ret, (int)server_rc, (int)avail_size, (int)avail_objects,
                  (int)reclaim_size, (int)reclaim_objects);
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(avail_objects <= WOLFHSM_CFG_NVM_OBJECT_COUNT);
    /* Record the empty baseline (may be reduced by NVM-backed auth records) */
    baseAvailObjects = avail_objects;

    /* Reset NVM state after flag tests */
    WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmCleanup(client, &server_rc));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_RETURN_ON_FAIL(
        ret = wh_Client_NvmInit(client, &server_rc, &client_id, &server_id));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmGetAvailable(
                               client, &server_rc, &avail_size, &avail_objects,
                               &reclaim_size, &reclaim_objects));
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(avail_objects == baseAvailObjects);


    for (counter = 0; counter < 5; counter++) {
        whNvmId     id                          = counter + 20;
        whNvmAccess access                      = WH_NVM_ACCESS_ANY;
        whNvmFlags  flags                       = WH_NVM_FLAGS_NONE;
        whNvmSize   label_len                   = 0;
        char        label[WH_NVM_LABEL_LEN]     = {0};
        whNvmSize   len                         = 0;

        whNvmId     gid                         = 0;
        whNvmAccess gaccess                     = 0;
        whNvmFlags  gflags                      = 0;
        char        glabel[WH_NVM_LABEL_LEN]    = {0};
        whNvmSize   glen                        = 0;
        whNvmSize   rlen                        = 0;

        whNvmId lastAvailObjects = 0;

        label_len = snprintf(label, sizeof(label), "Label:%d", id);
        len = snprintf(send_buffer, sizeof(send_buffer), "Data:%d Counter:%d",
                       id, counter);

        lastAvailObjects = avail_objects;

        WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmAddObject(
            client, id, access, flags, label_len, (uint8_t*)label, len,
            (uint8_t*)send_buffer, &server_rc));

        WH_TEST_PRINT("Client NvmAddObject:%d, server_rc:%d\n", ret,
                      (int)server_rc);
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

        WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmGetAvailable(
            client, &server_rc, &avail_size, &avail_objects, &reclaim_size,
            &reclaim_objects));

        WH_TEST_PRINT("Client NvmGetAvailable:%d, server_rc:%d, avail_size:%d "
                      "avail_objects:%d, reclaim_size:%d reclaim_objects:%d\n",
                      ret, (int)server_rc, (int)avail_size, (int)avail_objects,
                      (int)reclaim_size, (int)reclaim_objects);

        /* Check that available objects decreased by one */
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(lastAvailObjects - 1 == avail_objects);

        WH_TEST_RETURN_ON_FAIL(
            ret = wh_Client_NvmGetMetadata(client, id, &server_rc, &gid,
                                           &gaccess, &gflags, &glen,
                                           sizeof(glabel), (uint8_t*)glabel));

        WH_TEST_PRINT("Client NvmGetMetadata:%d, id:%u, access:0x%x, "
                      "flags:0x%x, len:%u label:%s\n",
                      ret, gid, gaccess, gflags, glen, glabel);

        /* Ensure metadata matches that of the object we just wrote */
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(gid == id);

        memset(recv_buffer, 0, sizeof(recv_buffer));
        WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmRead(client, id, 0, glen,
                                                       &server_rc, &rlen,
                                                       (uint8_t*)recv_buffer));

        WH_TEST_PRINT("Client NvmRead:%d, server_rc:%d id:%u, len:%u data:%s\n",
                      ret, (int)server_rc, (unsigned int)gid,
                      (unsigned int)rlen, recv_buffer);

        /* Ensure data and size of response object matches that of the written
         * object */
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(rlen == len);
        WH_TEST_ASSERT_RETURN(0 == memcmp(send_buffer, recv_buffer, len));
    }

    whNvmAccess list_access = WH_NVM_ACCESS_ANY;
    whNvmFlags  list_flags  = WH_NVM_FLAGS_NONE;
    whNvmId     list_id     = 0;
    whNvmId     list_count  = 0;
    whNvmId     testIds[5];
    int         testFound   = 0;
    int         destroyIdx;

    /* Enumerate every object currently in NVM. When the server is configured
     * with an NVM-backed auth manager it also stores user records as NVM
     * objects (at high reserved IDs), so the list is not guaranteed to hold
     * only the 5 objects this test wrote. Collect the IDs this test owns
     * (20..24) and leave any other objects (e.g. auth records) untouched so
     * the available-object count returns to the captured baseline. Reusing
     * list_id as both the cursor input and result advances through the list. */
    do {
        WH_TEST_RETURN_ON_FAIL(
            ret = wh_Client_NvmList(client, list_access, list_flags, list_id,
                                    &server_rc, &list_count, &list_id));
        WH_TEST_PRINT("Client NvmList:%d, server_rc:%d count:%u id:%u\n", ret,
                      (int)server_rc, (unsigned int)list_count,
                      (unsigned int)list_id);
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

        if ((list_count > 0) && (list_id >= 20) && (list_id <= 24)) {
            WH_TEST_ASSERT_RETURN(testFound < 5);
            testIds[testFound++] = list_id;
        }
    } while (list_count > 0);

    /* This test wrote exactly 5 objects with IDs 20..24 */
    WH_TEST_ASSERT_RETURN(testFound == 5);

    for (destroyIdx = 0; destroyIdx < testFound; destroyIdx++) {
        whNvmId destroyId = testIds[destroyIdx];

        WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmDestroyObjects(
                                   client, 1, &destroyId, &server_rc));
        WH_TEST_PRINT("Client NvmDestroyObjects:%d, server_rc:%d for id:%u\n",
                      ret, (int)server_rc, (unsigned int)destroyId);
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

        /* Ensure object was destroyed and no longer exists */
        WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmGetMetadata(
                                   client, destroyId, &server_rc, NULL, NULL,
                                   NULL, NULL, 0, NULL));
        WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == server_rc);

        WH_TEST_PRINT("Client NvmGetMetadata:%d, server_rc:%d id:%u\n", ret,
                      (int)server_rc, (unsigned int)destroyId);
    }


    WH_TEST_RETURN_ON_FAIL(wh_Client_NvmGetAvailable(
        client, &server_rc, &avail_size, &avail_objects, &reclaim_size,
        &reclaim_objects));
    WH_TEST_ASSERT_RETURN(avail_objects == baseAvailObjects);

#ifdef WOLFHSM_CFG_DMA
    /* Same writeback test, but with DMA */
    for (counter = 0; counter < 5; counter++) {
        whNvmMetadata meta = {
            .id     = counter + 40,
            .access = WH_NVM_ACCESS_ANY,
            .flags  = WH_NVM_FLAGS_NONE,
            .len    = 0,
            .label  = {0},
        };
        whNvmSize len = 0;

        whNvmId     gid                         = 0;
        whNvmAccess gaccess                     = 0;
        whNvmFlags  gflags                      = 0;
        char        glabel[WH_NVM_LABEL_LEN]    = {0};
        whNvmSize   glen                        = 0;

        whNvmId lastAvailObjects = 0;

        snprintf((char*)(meta.label), sizeof(meta.label), "Label:%d", meta.id);
        len = snprintf(send_buffer, sizeof(send_buffer), "Data:%d Counter:%d",
                       meta.id, counter);

        lastAvailObjects = avail_objects;

        WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmAddObjectDma(client, &meta, len, (uint8_t*)send_buffer, &server_rc));

        WH_TEST_PRINT("Client NvmAddObjectDma:%d, server_rc:%d, meta.len:%u\n",
                      ret, (int)server_rc, meta.len);
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

        WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmGetAvailable(client, &server_rc, &avail_size, &avail_objects, &reclaim_size, &reclaim_objects));

        WH_TEST_PRINT("Client NvmGetAvailable:%d, server_rc:%d, avail_size:%d "
                      "avail_objects:%d, reclaim_size:%d reclaim_objects:%d\n",
                      ret, (int)server_rc, (int)avail_size, (int)avail_objects,
                      (int)reclaim_size, (int)reclaim_objects);
        WH_TEST_ASSERT_RETURN(lastAvailObjects - 1 == avail_objects);

        WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmGetMetadata(client, meta.id, &server_rc, &gid, &gaccess, &gflags, &glen, sizeof(glabel), (uint8_t*)glabel));

        WH_TEST_PRINT("Client NvmGetMetadata:%d, id:%u, access:0x%x, "
                      "flags:0x%x, len:%u label:%s\n",
                      ret, (unsigned int)gid, (unsigned int)gaccess,
                      (unsigned int)gflags, (unsigned int)glen, glabel);

        /* Ensure metadata matches that of the object we just wrote */
        WH_TEST_ASSERT_RETURN(gid == meta.id);


        memset(recv_buffer, 0, sizeof(recv_buffer));
        WH_TEST_RETURN_ON_FAIL(
            ret = wh_Client_NvmReadDma(client, meta.id, 0, glen,
                                       (uint8_t*)recv_buffer, &server_rc));
        WH_TEST_PRINT("Client NvmReadDma:%d, server_rc:%d id:%u, len:%u "
                      "data:%s\n",
                      ret, (int)server_rc, (unsigned int)gid,
                      (unsigned int)glen, recv_buffer);

        /* Ensure data and size of response object matches that of the written
         * object */
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(glen == len);
        WH_TEST_ASSERT_RETURN(0 == memcmp(send_buffer, recv_buffer, len));
    }

    do {
        WH_TEST_RETURN_ON_FAIL(
            ret = wh_Client_NvmList(client, list_access, list_flags, list_id,
                                    &server_rc, &list_count, &list_id));
        WH_TEST_PRINT("Client NvmList:%d, server_rc:%d count:%u id:%u\n", ret,
                      (int)server_rc, (unsigned int)list_count,
                      (unsigned int)list_id);
        WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

        if (list_count > 0) {
            /* ensure list_id contains ID of object written, and list_count
             * shows remaining items in list */
            WH_TEST_ASSERT_RETURN(list_id == 40 + (5 - list_count));

            WH_TEST_RETURN_ON_FAIL(
                ret = wh_Client_NvmDestroyObjects(client, 1, &list_id, &server_rc));

            WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

            WH_TEST_PRINT("Client NvmDestroyObjects:%d, server_rc:%d for "
                          "id:%u with count:%u\n",
                          ret, (int)server_rc, (unsigned int)list_id,
                          (unsigned int)list_count);

            /* Ensure object was destroyed and no longer exists */
            WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmGetMetadata(client, list_id, &server_rc, NULL, NULL, NULL, NULL, 0, NULL));
            WH_TEST_ASSERT_RETURN(WH_ERROR_NOTFOUND == server_rc);

            list_id = 0;
        }
    } while (list_count > 0);


    WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmCleanup(client, &server_rc));
    WH_TEST_PRINT("Client NvmCleanup:%d, server_rc:%d\n", ret, (int)server_rc);
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);

    /* Ensure NVM tests didn't leak objects */
    WH_TEST_RETURN_ON_FAIL(ret = wh_Client_NvmGetAvailable(
                               client, &server_rc, &avail_size, &avail_objects,
                               &reclaim_size, &reclaim_objects));
    WH_TEST_PRINT("Client NvmGetAvailable:%d, server_rc:%d, avail_size:%d "
                  "avail_objects:%d, reclaim_size:%d reclaim_objects:%d\n",
                  ret, (int)server_rc, (int)avail_size, (int)avail_objects,
                  (int)reclaim_size, (int)reclaim_objects);
    WH_TEST_ASSERT_RETURN(server_rc == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(avail_objects == baseAvailObjects);

#endif /* WOLFHSM_CFG_DMA */

    /* Test client counter API */
    WH_TEST_RETURN_ON_FAIL(_testClientCounter(client));

#if defined(WOLFHSM_CFG_CERTIFICATE_MANAGER) && !defined(WOLFHSM_CFG_NO_CRYPTO)

#if !defined(WOLFHSM_CFG_TEST_CLIENT_LARGE_DATA_DMA_ONLY)
    /* Test certificate API using non-DMA messages */
    WH_TEST_RETURN_ON_FAIL(whTest_CertClient(client));

#if defined(WOLFHSM_CFG_CERTIFICATE_MANAGER_ACERT)
    /* Test attribute certificate API */
    WH_TEST_RETURN_ON_FAIL(whTest_CertClientAcert(client));
#endif /* WOLFHSM_CFG_CERTIFICATE_MANAGER_ACERT */

#endif /* !WOLFHSM_CFG_TEST_CLIENT_LARGE_DATA_DMA_ONLY */

#if defined(WOLFHSM_CFG_DMA)
    /* Test certificate API using DMA messages */
    WH_TEST_RETURN_ON_FAIL(
        whTest_CertClientDma_ClientServerTestInternal(client));

#if defined(WOLFHSM_CFG_CERTIFICATE_MANAGER_ACERT)
    /* Test attribute certificate API using DMA messages */
    WH_TEST_RETURN_ON_FAIL(
        whTest_CertClientAcertDma_ClientServerTestInternal(client));
#endif /* WOLFHSM_CFG_CERTIFICATE_MANAGER_ACERT */

#endif /* WOLFHSM_CFG_DMA */

#endif /* WOLFHSM_CFG_CERTIFICATE_MANAGER && !WOLFHSM_CFG_NO_CRYPTO */

    /* Test NVM flag enforcement, thest last as it may create non-destroyable
     * artifacts */
    WH_TEST_RETURN_ON_FAIL(ret = whTest_NvmFlags(client));

    WH_TEST_RETURN_ON_FAIL(wh_Client_CommClose(client));
    WH_TEST_RETURN_ON_FAIL(wh_Client_Cleanup(client));

    return ret;
}
#endif /* WOLFHSM_CFG_ENABLE_CLIENT */

#ifdef WOLFHSM_CFG_ENABLE_SERVER
int whTest_ServerCfgLoop(whServerConfig* serverCfg)
{
    whServerContext server[1] = {0};
    whCommConnected am_connected = WH_COMM_CONNECTED;
    int ret = 0;

    WH_TEST_RETURN_ON_FAIL(wh_Server_Init(server, serverCfg));
    WH_TEST_RETURN_ON_FAIL(wh_Server_SetConnected(server, am_connected));

    while(am_connected == WH_COMM_CONNECTED) {
        ret = wh_Server_HandleRequestMessage(server);
        if ((ret != WH_ERROR_NOTREADY) &&
                (ret != WH_ERROR_OK)) {
            WH_ERROR_PRINT("[server] Failed to wh_Server_HandleRequestMessage ret=%d\n", ret);
            break;
        }
        wh_Server_GetConnected(server, &am_connected);
    }

    if ((ret == 0) || (ret == WH_ERROR_NOTREADY)){
        ret = 0;
        WH_TEST_RETURN_ON_FAIL(wh_Server_Cleanup(server));
    } else {
        ret = wh_Server_Cleanup(server);
    }

    return ret;
}
#endif /* WOLFHSM_CFG_ENABLE_SERVER */

#if defined(WOLFHSM_CFG_TEST_POSIX) && defined(WOLFHSM_CFG_ENABLE_CLIENT) && \
    !defined(WOLFHSM_CFG_TEST_CLIENT_ONLY)
static void* _whClientTask(void *cf)
{
    WH_TEST_ASSERT(0 == whTest_ClientServerClientConfig(cf));
    return NULL;
}
#endif /* WOLFHSM_CFG_TEST_POSIX && WOLFHSM_CFG_ENABLE_CLIENT */

#if defined(WOLFHSM_CFG_TEST_POSIX) && defined(WOLFHSM_CFG_ENABLE_SERVER)
static void* _whServerTask(void* cf)
{
    WH_TEST_ASSERT(0 == whTest_ServerCfgLoop(cf));
    return NULL;
}
#endif /* WOLFHSM_CFG_TEST_POSIX && WOLFHSM_CFG_ENABLE_SERVER */

#if defined(WOLFHSM_CFG_TEST_POSIX) && defined(WOLFHSM_CFG_ENABLE_CLIENT) && \
    defined(WOLFHSM_CFG_ENABLE_SERVER)
static void _whClientServerThreadTest(whClientConfig* c_conf,
                                whServerConfig* s_conf)
{
    pthread_t cthread = {0};
    pthread_t sthread = {0};

    void* retval;
    int rc = 0;

    rc = pthread_create(&sthread, NULL, _whServerTask, s_conf);
    if (rc == 0) {
        rc = pthread_create(&cthread, NULL, _whClientTask, c_conf);
        if (rc == 0) {
            /* All good. Block on joining */
            (void)pthread_join(cthread, &retval);
            (void)pthread_cancel(sthread);
        } else {
            /* Cancel the server thread */
            (void)pthread_cancel(sthread);
        }
    }
}

static int wh_ClientServer_MemThreadTest(whTestNvmBackendType nvmType)
{
    int     ret              = WH_ERROR_OK;
    uint8_t req[BUFFER_SIZE] = {0};
    uint8_t resp[BUFFER_SIZE] = {0};

    whTransportMemConfig tmcf[1] = {{
        .req       = (whTransportMemCsr*)req,
        .req_size  = sizeof(req),
        .resp      = (whTransportMemCsr*)resp,
        .resp_size = sizeof(resp),
    }};
    /* Client configuration/contexts */
    whTransportClientCb         tccb[1]   = {WH_TRANSPORT_MEM_CLIENT_CB};
    whTransportMemClientContext tmcc[1]   = {0};
    whCommClientConfig          cc_conf[1] = {{
                 .transport_cb      = tccb,
                 .transport_context = (void*)tmcc,
                 .transport_config  = (void*)tmcf,
                 .client_id         = WH_TEST_DEFAULT_CLIENT_ID,
    }};
#ifdef WOLFHSM_CFG_DMA
    /* Route every *Dma op (NVM + cert) through the bounce-pool callback so a
     * missing translation is rejected (see test/wh_test_dma.c). */
    whClientDmaConfig clientDmaConfig = {
        .cb = whTestDma_BounceClientCb,
    };
#endif
    whClientConfig c_conf[1] = {{
       .comm = cc_conf,
#ifdef WOLFHSM_CFG_DMA
       .dmaConfig = &clientDmaConfig,
#endif
    }};
    /* Server configuration/contexts */
    whTransportServerCb         tscb[1]   = {WH_TRANSPORT_MEM_SERVER_CB};
    whTransportMemServerContext tmsc[1]   = {0};
    whCommServerConfig          cs_conf[1] = {{
                 .transport_cb      = tscb,
                 .transport_context = (void*)tmsc,
                 .transport_config  = (void*)tmcf,
                 .server_id         = 124,
    }};
#ifdef WOLFHSM_CFG_DMA
    /* Server rejects any untranslated client pointer (out of the pool). */
    whServerDmaConfig serverDmaConfig = {
        .cb = whTestDma_BounceServerCb,
    };
#endif

    /* RamSim Flash state and configuration */
    uint8_t memory[FLASH_RAM_SIZE] = {0};
    whFlashRamsimCtx fc[1] = {0};
    whFlashRamsimCfg fc_conf[1] = {{
        .size       = FLASH_RAM_SIZE,
        .sectorSize = FLASH_RAM_SIZE/2,
        .pageSize   = 8,
        .erasedByte = (uint8_t)0,
        .memory     = memory,
    }};
    const whFlashCb  fcb[1]          = {WH_FLASH_RAMSIM_CB};

    whTestNvmBackendUnion nvm_setup;
    whNvmConfig           n_conf[1] = {0};
    whNvmContext          nvm[1]    = {{0}};

    WH_TEST_RETURN_ON_FAIL(
        whTest_NvmCfgBackend(nvmType, &nvm_setup, n_conf, fc_conf, fc, fcb));

#ifndef WOLFHSM_CFG_NO_CRYPTO
    /* Crypto context */
    whServerCryptoContext crypto[1] = {0};
#endif


    whServerConfig s_conf[1] = {{
        .comm_config = cs_conf,
        .nvm         = nvm,
#ifndef WOLFHSM_CFG_NO_CRYPTO
        .crypto = crypto,
        .devId  = INVALID_DEVID,
#endif
#ifdef WOLFHSM_CFG_DMA
        .dmaConfig = &serverDmaConfig,
#endif
    }};

    WH_TEST_RETURN_ON_FAIL(wh_Nvm_Init(nvm, n_conf));

#ifdef WOLFHSM_CFG_DMA
    whTestDma_BounceReset();
#endif

#ifndef WOLFHSM_CFG_NO_CRYPTO
    WH_TEST_RETURN_ON_FAIL(wolfCrypt_Init());
    WH_TEST_RETURN_ON_FAIL(wc_InitRng_ex(crypto->rng, NULL, INVALID_DEVID));
#endif
    _whClientServerThreadTest(c_conf, s_conf);

#ifdef WOLFHSM_CFG_DMA
    /* No mapping may be outstanding and no POST may have hit a stale slot. */
    if (whTestDma_BounceOutstanding() != 0) {
        WH_ERROR_PRINT("wh_test bounce: %d DMA mapping(s) leaked across the "
                       "clientserver suite\n",
                       whTestDma_BounceOutstanding());
        ret = WH_ERROR_ABORTED;
    }
    if (whTestDma_BounceStrayPosts() != 0) {
        WH_ERROR_PRINT("wh_test bounce: %d stray/double DMA POST(s) across the "
                       "clientserver suite\n",
                       whTestDma_BounceStrayPosts());
        ret = WH_ERROR_ABORTED;
    }
#endif

    wh_Nvm_Cleanup(nvm);

#ifndef WOLFHSM_CFG_NO_CRYPTO
    wc_FreeRng(crypto->rng);
    wolfCrypt_Cleanup();
#endif

    return ret;
}


static int wh_ClientServer_PosixMemMapThreadTest(whTestNvmBackendType nvmType)
{
    int                     ret     = WH_ERROR_OK;
    posixTransportShmConfig tmcf[1] = {{
        .name       = "/wh_test_clientserver_shm",
        .req_size   = BUFFER_SIZE,
        .resp_size  = BUFFER_SIZE,
    }};

    /* Client configuration/contexts */
    whTransportClientCb            tccb[1]    = {POSIX_TRANSPORT_SHM_CLIENT_CB};
    posixTransportShmClientContext tmcc[1]    = {0};
    whCommClientConfig             cc_conf[1] = {{
                    .transport_cb      = tccb,
                    .transport_context = (void*)tmcc,
                    .transport_config  = (void*)tmcf,
                    .client_id         = WH_TEST_DEFAULT_CLIENT_ID,
    }};
#ifdef WOLFHSM_CFG_DMA
    /* Route every *Dma op (NVM + cert) through the bounce-pool callback so a
     * missing translation is rejected (see test/wh_test_dma.c). */
    whClientDmaConfig clientDmaConfig = {
        .cb = whTestDma_BounceClientCb,
    };
#endif
    whClientConfig                 c_conf[1]  = {{
                         .comm = cc_conf,
#ifdef WOLFHSM_CFG_DMA
                         .dmaConfig = &clientDmaConfig,
#endif
    }};
    /* Server configuration/contexts */
    whTransportServerCb            tscb[1]    = {POSIX_TRANSPORT_SHM_SERVER_CB};
    posixTransportShmServerContext tmsc[1]    = {0};
    whCommServerConfig             cs_conf[1] = {{
                    .transport_cb      = tscb,
                    .transport_context = (void*)tmsc,
                    .transport_config  = (void*)tmcf,
                    .server_id         = 124,
    }};
#ifdef WOLFHSM_CFG_DMA
    /* Server rejects any untranslated client pointer (out of the pool). */
    whServerDmaConfig serverDmaConfig = {
        .cb = whTestDma_BounceServerCb,
    };
#endif

    /* RamSim Flash state and configuration */
    uint8_t memory[FLASH_RAM_SIZE] = {0};
    whFlashRamsimCtx fc[1]      = {0};
    whFlashRamsimCfg fc_conf[1] = {{
        .size       = FLASH_RAM_SIZE,
        .sectorSize = FLASH_RAM_SIZE / 2,
        .pageSize   = 8,
        .erasedByte = (uint8_t)0,
        .memory     = memory,
    }};
    const whFlashCb  fcb[1]     = {WH_FLASH_RAMSIM_CB};

    whTestNvmBackendUnion nvm_setup;
    whNvmConfig           n_conf[1] = {0};
    whNvmContext nvm[1] = {{0}};

    WH_TEST_RETURN_ON_FAIL(
        whTest_NvmCfgBackend(nvmType, &nvm_setup, n_conf, fc_conf, fc, fcb));

#ifndef WOLFHSM_CFG_NO_CRYPTO
    /* Crypto context */
    whServerCryptoContext crypto[1] = {0};
#endif

    whServerConfig s_conf[1] = {{
        .comm_config = cs_conf,
        .nvm         = nvm,
#ifndef WOLFHSM_CFG_NO_CRYPTO
        .crypto = crypto,
#endif
#ifdef WOLFHSM_CFG_DMA
        .dmaConfig = &serverDmaConfig,
#endif
    }};
#ifdef WOLFHSM_CFG_ENABLE_AUTHENTICATION
    s_conf->auth = NULL; /* For non authenticated tests set auth context to NULL
                          * which avoids authentication checks. */
#endif                   /* WOLFHSM_CFG_ENABLE_AUTHENTICATION */

    WH_TEST_RETURN_ON_FAIL(wh_Nvm_Init(nvm, n_conf));

#ifdef WOLFHSM_CFG_DMA
    whTestDma_BounceReset();
#endif

#ifndef WOLFHSM_CFG_NO_CRYPTO
    WH_TEST_RETURN_ON_FAIL(wolfCrypt_Init());
    WH_TEST_RETURN_ON_FAIL(wc_InitRng_ex(crypto->rng, NULL, INVALID_DEVID));
#endif
    _whClientServerThreadTest(c_conf, s_conf);

#ifdef WOLFHSM_CFG_DMA
    /* No mapping may be outstanding and no POST may have hit a stale slot. */
    if (whTestDma_BounceOutstanding() != 0) {
        WH_ERROR_PRINT("wh_test bounce: %d DMA mapping(s) leaked across the "
                       "clientserver suite\n",
                       whTestDma_BounceOutstanding());
        ret = WH_ERROR_ABORTED;
    }
    if (whTestDma_BounceStrayPosts() != 0) {
        WH_ERROR_PRINT("wh_test bounce: %d stray/double DMA POST(s) across the "
                       "clientserver suite\n",
                       whTestDma_BounceStrayPosts());
        ret = WH_ERROR_ABORTED;
    }
#endif

    wh_Nvm_Cleanup(nvm);

#ifndef WOLFHSM_CFG_NO_CRYPTO
    wc_FreeRng(crypto->rng);
    wolfCrypt_Cleanup();
#endif

    return ret;
}
#endif /* WOLFHSM_CFG_TEST_POSIX && WOLFHSM_CFG_ENABLE_CLIENT && \
          WOLFHSM_CFG_ENABLE_SERVER */

#if defined(WOLFHSM_CFG_ENABLE_CLIENT) && defined(WOLFHSM_CFG_ENABLE_SERVER)
int whTest_ClientServer(void)
{
    WH_TEST_PRINT("Testing client/server sequential: mem...\n");
    WH_TEST_ASSERT(0 == whTest_ClientServerSequential(WH_NVM_TEST_BACKEND_FLASH));

    WH_TEST_ASSERT(0 == _testClientServerClientIdBinding());

#if defined(WOLFHSM_CFG_SERVER_NVM_FLASH_LOG)
    WH_TEST_PRINT("Testing client/server sequential: mem + flash log...\n");
    WH_TEST_ASSERT(0 ==
                   whTest_ClientServerSequential(WH_NVM_TEST_BACKEND_FLASH_LOG));
#endif /* defined(WOLFHSM_CFG_SERVER_NVM_FLASH_LOG) */

#if defined(WOLFHSM_CFG_TEST_POSIX)
    WH_TEST_PRINT("Testing client/server: (pthread) mem...\n");
    WH_TEST_ASSERT(0 == wh_ClientServer_MemThreadTest(WH_NVM_TEST_BACKEND_FLASH));

    WH_TEST_PRINT("Testing client/server: (pthread) POSIX shared memory ...\n");
    WH_TEST_ASSERT(
        0 == wh_ClientServer_PosixMemMapThreadTest(WH_NVM_TEST_BACKEND_FLASH));

#if defined(WOLFHSM_CFG_SERVER_NVM_FLASH_LOG)
    WH_TEST_PRINT("Testing client/server: (pthread) mem + flash log...\n");
    WH_TEST_ASSERT(0 ==
                   wh_ClientServer_MemThreadTest(WH_NVM_TEST_BACKEND_FLASH_LOG));

    WH_TEST_PRINT("Testing client/server: (pthread) POSIX shared memory + flash "
           "log...\n");
    WH_TEST_ASSERT(
        0 == wh_ClientServer_PosixMemMapThreadTest(WH_NVM_TEST_BACKEND_FLASH_LOG));
#endif /* defined(WOLFHSM_CFG_SERVER_NVM_FLASH_LOG) */

#endif /* defined(WOLFHSM_CFG_TEST_POSIX) */

    return 0;
}
#endif /* WOLFHSM_CFG_ENABLE_CLIENT && WOLFHSM_CFG_ENABLE_SERVER */
