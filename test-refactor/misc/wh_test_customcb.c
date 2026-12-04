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
 * test-refactor/misc/wh_test_customcb.c
 *
 * Server custom callbacks: registration, the registered check, the request
 * and reply round trip, the errors wolfHSM reports in err, and replies to a
 * client of the other byte order.
 */

#include "wolfhsm/wh_settings.h"

#if defined(WOLFHSM_CFG_ENABLE_CLIENT) && defined(WOLFHSM_CFG_ENABLE_SERVER)

#include <stdint.h>
#include <string.h>

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_message.h"
#include "wolfhsm/wh_message_customcb.h"
#include "wolfhsm/wh_transport_mem.h"
#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_server.h"

#include "wh_test_common.h"
#include "wh_test_list.h"

enum {
    BUFFER_SIZE = sizeof(whTransportMemCsr) + sizeof(whCommHeader) +
                  WOLFHSM_CFG_COMM_DATA_LEN,
};

/* Reply type and fill byte used by _ownTypeCb */
#define TEST_REPLY_TYPE (WH_MESSAGE_CUSTOM_CB_TYPE_USER_DEFINED_START + 1)
#define TEST_REPLY_BYTE ((uint8_t)0x5A)

/* Own client/server pair on the mem transport, since the test registers its
 * own server callbacks. Custom callbacks need no NVM or crypto. */
typedef struct {
    whServerContext server[1];
    whClientContext client[1];
    /* Transport */
    uint8_t                     reqBuf[BUFFER_SIZE];
    uint8_t                     respBuf[BUFFER_SIZE];
    whTransportMemConfig        tmcf[1];
    whTransportServerCb         tscb[1];
    whTransportMemServerContext tmsc[1];
    whCommServerConfig          cs_conf[1];
    whTransportClientCb         tccb[1];
    whTransportMemClientContext tmcc[1];
    whCommClientConfig          cc_conf[1];
    whClientConfig              c_conf[1];
    whServerConfig              s_conf[1];
} TestCtx;

/* Static to keep the misc group's stack footprint small */
static TestCtx _testCtx;

/* Copies the request's server buffer to its client buffer and reports the
 * copied size. Does not set the reply type. */
static int _loopbackCb(whServerContext*                 server,
                       const whMessageCustomCb_Request* req,
                       whMessageCustomCb_Response*      resp)
{
    uint8_t* serverPtr = NULL;
    uint8_t* clientPtr = NULL;
    size_t   copySz    = 0;

    (void)server;

    if (req->type == WH_MESSAGE_CUSTOM_CB_TYPE_DMA64) {
        clientPtr = (uint8_t*)((uintptr_t)req->data.dma64.client_addr);
        serverPtr = (uint8_t*)((uintptr_t)req->data.dma64.server_addr);
        resp->data.dma64.client_sz = req->data.dma64.server_sz;
        copySz                     = (size_t)req->data.dma64.server_sz;
    }
    else if (req->type == WH_MESSAGE_CUSTOM_CB_TYPE_DMA32) {
        clientPtr = (uint8_t*)((uintptr_t)req->data.dma32.client_addr);
        serverPtr = (uint8_t*)((uintptr_t)req->data.dma32.server_addr);
        resp->data.dma32.client_sz = req->data.dma32.server_sz;
        copySz                     = (size_t)req->data.dma32.server_sz;
    }
    if ((clientPtr != NULL) && (serverPtr != NULL) && (copySz > 0)) {
        memcpy(clientPtr, serverPtr, copySz);
    }

    return (int)req->id;
}

/* Replies with its own type and a full data buffer */
static int _ownTypeCb(whServerContext*                 server,
                      const whMessageCustomCb_Request* req,
                      whMessageCustomCb_Response*      resp)
{
    (void)server;
    (void)req;

    resp->type = TEST_REPLY_TYPE;
    memset(resp->data.buffer.data, TEST_REPLY_BYTE,
           sizeof(resp->data.buffer.data));

    return 0;
}

/* Returns an error and also writes resp->err, which wolfHSM replaces */
static int _errCb(whServerContext* server, const whMessageCustomCb_Request* req,
                  whMessageCustomCb_Response* resp)
{
    (void)server;
    (void)req;

    resp->err = WH_ERROR_ACCESS;
    return WH_ERROR_BADARGS;
}

static int _SetupClientServer(TestCtx* t)
{
    uint32_t client_id = 0;
    uint32_t server_id = 0;

    memset(t, 0, sizeof(*t));

    /* Transport */
    t->tmcf[0] = (whTransportMemConfig){
        .req       = (whTransportMemCsr*)t->reqBuf,
        .req_size  = sizeof(t->reqBuf),
        .resp      = (whTransportMemCsr*)t->respBuf,
        .resp_size = sizeof(t->respBuf),
    };
    t->tscb[0]    = (whTransportServerCb)WH_TRANSPORT_MEM_SERVER_CB;
    t->cs_conf[0] = (whCommServerConfig){
        .transport_cb      = t->tscb,
        .transport_context = (void*)t->tmsc,
        .transport_config  = (void*)t->tmcf,
        .server_id         = 124,
    };
    t->tccb[0]    = (whTransportClientCb)WH_TRANSPORT_MEM_CLIENT_CB;
    t->cc_conf[0] = (whCommClientConfig){
        .transport_cb      = t->tccb,
        .transport_context = (void*)t->tmcc,
        .transport_config  = (void*)t->tmcf,
        .client_id         = WH_TEST_DEFAULT_CLIENT_ID,
    };
    t->c_conf[0] = (whClientConfig){
        .comm = t->cc_conf,
    };
    t->s_conf[0] = (whServerConfig){
        .comm_config = t->cs_conf,
    };

    WH_TEST_RETURN_ON_FAIL(wh_Server_Init(t->server, t->s_conf));
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_SetConnected(t->server, WH_COMM_CONNECTED));
    WH_TEST_RETURN_ON_FAIL(wh_Client_Init(t->client, t->c_conf));

    /* Comm init so the server learns the client id */
    WH_TEST_RETURN_ON_FAIL(wh_Client_CommInitRequest(t->client));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(t->server));
    WH_TEST_RETURN_ON_FAIL(
        wh_Client_CommInitResponse(t->client, &client_id, &server_id));
    WH_TEST_ASSERT_RETURN(client_id == t->client->comm->client_id);

    return WH_ERROR_OK;
}

static void _CleanupClientServer(TestCtx* t)
{
    (void)wh_Client_Cleanup(t->client);
    (void)wh_Server_Cleanup(t->server);
}

/* Send one custom callback request and read the reply */
static int _Call(TestCtx* t, const whMessageCustomCb_Request* req,
                 whMessageCustomCb_Response* resp)
{
    memset(resp, 0, sizeof(*resp));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbRequest(t->client, req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(t->server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(t->client, resp));
    return WH_ERROR_OK;
}

/* Ask the server if a callback is registered and check the answer */
static int _CheckRegistered(TestCtx* t, uint32_t id, int expectErr)
{
    uint16_t outId = 0;
    int      rc    = 0;

    WH_TEST_RETURN_ON_FAIL(
        wh_Client_CustomCheckRegisteredRequest(t->client, id));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(t->server));
    rc = wh_Client_CustomCbCheckRegisteredResponse(t->client, &outId);
    WH_TEST_ASSERT_RETURN(rc == expectErr);
    WH_TEST_ASSERT_RETURN(outId == id);
    return WH_ERROR_OK;
}

/* Register a callback on every ID and call each one */
static int _whTest_CustomCbLoopback(TestCtx* t)
{
    whMessageCustomCb_Request  req;
    whMessageCustomCb_Response resp;
    uint32_t                   id;

    const char input[] = "The answer to the ultimate question of life, the "
                         "universe and everything is 42";
    char       output[sizeof(input)];

    for (id = 0; id < WOLFHSM_CFG_SERVER_CUSTOMCB_COUNT; id++) {
        memset(output, 0, sizeof(output));
        memset(&req, 0, sizeof(req));
        req.id = id;

        /* The buffers are passed by address, in the host pointer size */
        if (sizeof(uintptr_t) == sizeof(uint64_t)) {
            req.type                   = WH_MESSAGE_CUSTOM_CB_TYPE_DMA64;
            req.data.dma64.server_addr = (uint64_t)((uintptr_t)input);
            req.data.dma64.server_sz   = sizeof(input);
            req.data.dma64.client_addr = (uint64_t)((uintptr_t)output);
        }
        else {
            req.type                   = WH_MESSAGE_CUSTOM_CB_TYPE_DMA32;
            req.data.dma32.server_addr = (uint32_t)((uintptr_t)input);
            req.data.dma32.server_sz   = sizeof(input);
            req.data.dma32.client_addr = (uint32_t)((uintptr_t)output);
        }

        /* Nothing is registered yet */
        WH_TEST_RETURN_ON_FAIL(_CheckRegistered(t, id, WH_ERROR_NOHANDLER));
        WH_TEST_RETURN_ON_FAIL(_Call(t, &req, &resp));
        WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_NOHANDLER);
        WH_TEST_ASSERT_RETURN(output[0] == 0);

        WH_TEST_RETURN_ON_FAIL(
            wh_Server_RegisterCustomCb(t->server, (uint16_t)id, _loopbackCb));
        WH_TEST_RETURN_ON_FAIL(_CheckRegistered(t, id, WH_ERROR_OK));

        WH_TEST_RETURN_ON_FAIL(_Call(t, &req, &resp));
        WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_OK);
        WH_TEST_ASSERT_RETURN(resp.rc == (int32_t)id);
        WH_TEST_ASSERT_RETURN(0 == memcmp(output, input, sizeof(input)));

        /* The reply type and the size the callback wrote must come back */
        WH_TEST_ASSERT_RETURN(resp.type == req.type);
        if (req.type == WH_MESSAGE_CUSTOM_CB_TYPE_DMA64) {
            WH_TEST_ASSERT_RETURN(resp.data.dma64.client_sz == sizeof(input));
        }
        else {
            WH_TEST_ASSERT_RETURN(resp.data.dma32.client_sz == sizeof(input));
        }
    }

    return WH_ERROR_OK;
}

/* A callback can reply with a type other than the request type */
static int _whTest_CustomCbOwnReplyType(TestCtx* t)
{
    whMessageCustomCb_Request  req;
    whMessageCustomCb_Response resp;
    size_t                     i;

    WH_TEST_RETURN_ON_FAIL(
        wh_Server_RegisterCustomCb(t->server, 0, _ownTypeCb));

    memset(&req, 0, sizeof(req));
    req.id   = 0;
    req.type = WH_MESSAGE_CUSTOM_CB_TYPE_DMA32;

    WH_TEST_RETURN_ON_FAIL(_Call(t, &req, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(resp.type == TEST_REPLY_TYPE);
    for (i = 0; i < sizeof(resp.data.buffer.data); i++) {
        WH_TEST_ASSERT_RETURN(resp.data.buffer.data[i] == TEST_REPLY_BYTE);
    }

    return WH_ERROR_OK;
}

/* The callback's error reaches the client in rc. err is set only by wolfHSM */
static int _whTest_CustomCbCallbackError(TestCtx* t)
{
    whMessageCustomCb_Request  req;
    whMessageCustomCb_Response resp;

    WH_TEST_RETURN_ON_FAIL(wh_Server_RegisterCustomCb(t->server, 0, _errCb));

    memset(&req, 0, sizeof(req));
    req.id   = 0;
    req.type = WH_MESSAGE_CUSTOM_CB_TYPE_USER_DEFINED_START;

    WH_TEST_RETURN_ON_FAIL(_Call(t, &req, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_OK);
    WH_TEST_ASSERT_RETURN(resp.rc == WH_ERROR_BADARGS);

    return WH_ERROR_OK;
}

/* An ID past the end of the callback table is reported like an ID with no
 * callback */
static int _whTest_CustomCbIdOutOfRange(TestCtx* t)
{
    whMessageCustomCb_Request  req;
    whMessageCustomCb_Response resp;

    memset(&req, 0, sizeof(req));
    req.id   = WOLFHSM_CFG_SERVER_CUSTOMCB_COUNT;
    req.type = WH_MESSAGE_CUSTOM_CB_TYPE_USER_DEFINED_START;

    WH_TEST_RETURN_ON_FAIL(_CheckRegistered(t, req.id, WH_ERROR_NOHANDLER));
    WH_TEST_RETURN_ON_FAIL(_Call(t, &req, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_NOHANDLER);
    WH_TEST_ASSERT_RETURN(resp.id == req.id);

    return WH_ERROR_OK;
}

/* The message header holds only the low 8 bits of the ID. An ID that matches a
 * registered slot only in those bits, or a request whose ID differs from its
 * header, must not run a callback */
static int _whTest_CustomCbIdMismatch(TestCtx* t)
{
    whMessageCustomCb_Request  req;
    whMessageCustomCb_Response resp;

    /* _errCb would set rc if it ran */
    WH_TEST_RETURN_ON_FAIL(wh_Server_RegisterCustomCb(t->server, 0, _errCb));
    WH_TEST_RETURN_ON_FAIL(wh_Server_RegisterCustomCb(t->server, 1, _errCb));

    memset(&req, 0, sizeof(req));
    req.id   = 256; /* same low 8 bits as 0 */
    req.type = WH_MESSAGE_CUSTOM_CB_TYPE_USER_DEFINED_START;
    WH_TEST_RETURN_ON_FAIL(_CheckRegistered(t, req.id, WH_ERROR_NOHANDLER));
    WH_TEST_RETURN_ON_FAIL(_Call(t, &req, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_NOHANDLER);
    WH_TEST_ASSERT_RETURN(resp.rc == 0);
    WH_TEST_ASSERT_RETURN(resp.id == req.id);

    /* ID 1 sent with header action 0 */
    req.id = 1;
    memset(&resp, 0, sizeof(resp));
    WH_TEST_RETURN_ON_FAIL(wh_Client_SendRequest(
        t->client, WH_MESSAGE_GROUP_CUSTOM, 0, (uint16_t)sizeof(req), &req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(t->server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(t->client, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_NOHANDLER);
    WH_TEST_ASSERT_RETURN(resp.rc == 0);

    return WH_ERROR_OK;
}

/* A request of the wrong size gets an error reply and the callback does not
 * run. The reply must not carry old bytes from the server buffer */
static int _whTest_CustomCbMalformed(TestCtx* t)
{
    whMessageCustomCb_Request  req;
    whMessageCustomCb_Response resp;
    size_t                     i;

    /* A normal call first, to leave non-zero bytes in the server buffer */
    WH_TEST_RETURN_ON_FAIL(
        wh_Server_RegisterCustomCb(t->server, 0, _ownTypeCb));
    memset(&req, 0, sizeof(req));
    req.id   = 0;
    req.type = WH_MESSAGE_CUSTOM_CB_TYPE_USER_DEFINED_START;
    WH_TEST_RETURN_ON_FAIL(_Call(t, &req, &resp));
    WH_TEST_ASSERT_RETURN(resp.data.buffer.data[0] == TEST_REPLY_BYTE);

    /* Send only the ID and type */
    WH_TEST_RETURN_ON_FAIL(wh_Client_SendRequest(
        t->client, WH_MESSAGE_GROUP_CUSTOM, 0,
        (uint16_t)(sizeof(req.id) + sizeof(req.type)), &req));
    WH_TEST_RETURN_ON_FAIL(wh_Server_HandleRequestMessage(t->server));
    WH_TEST_RETURN_ON_FAIL(wh_Client_CustomCbResponse(t->client, &resp));
    WH_TEST_ASSERT_RETURN(resp.err == WH_ERROR_ABORTED);
    WH_TEST_ASSERT_RETURN(resp.id == 0);
    WH_TEST_ASSERT_RETURN(resp.rc == 0);
    for (i = 0; i < sizeof(resp.data.buffer.data); i++) {
        WH_TEST_ASSERT_RETURN(resp.data.buffer.data[i] == 0);
    }

    return WH_ERROR_OK;
}

/* The loopback pair cannot show a client of the other byte order, so translate
 * a reply directly, as the server does for such a client. */
static int _whTest_CustomCbReplyByteOrder(void)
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

static int _whTest_CustomCbAll(TestCtx* t)
{
    WH_TEST_RETURN_ON_FAIL(_whTest_CustomCbLoopback(t));
    WH_TEST_RETURN_ON_FAIL(_whTest_CustomCbOwnReplyType(t));
    WH_TEST_RETURN_ON_FAIL(_whTest_CustomCbCallbackError(t));
    WH_TEST_RETURN_ON_FAIL(_whTest_CustomCbIdOutOfRange(t));
    WH_TEST_RETURN_ON_FAIL(_whTest_CustomCbIdMismatch(t));
    WH_TEST_RETURN_ON_FAIL(_whTest_CustomCbMalformed(t));
    WH_TEST_RETURN_ON_FAIL(_whTest_CustomCbReplyByteOrder());
    return WH_ERROR_OK;
}

int whTest_CustomCb(void* ctx)
{
    int      ret;
    TestCtx* t = &_testCtx;

    (void)ctx;

    WH_TEST_PRINT("Testing server custom callbacks...\n");

    WH_TEST_RETURN_ON_FAIL(_SetupClientServer(t));

    ret = _whTest_CustomCbAll(t);

    _CleanupClientServer(t);

    return ret;
}

#endif /* WOLFHSM_CFG_ENABLE_CLIENT && WOLFHSM_CFG_ENABLE_SERVER */
