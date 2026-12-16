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
 * wolfhsm/wh_server.h
 *
*
 */

#ifndef WOLFHSM_WH_SERVER_H_
#define WOLFHSM_WH_SERVER_H_

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* Forward declaration of the server structure so its elements can reference
 * itself  (e.g. server argument to custom callback) */
typedef struct whServerContext_t whServerContext;

#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_keycache.h"
#include "wolfhsm/wh_server_cert_cache.h"
#include "wolfhsm/wh_nvm.h"
#ifdef WOLFHSM_CFG_ENABLE_AUTHENTICATION
#include "wolfhsm/wh_auth.h"
#endif /* WOLFHSM_CFG_ENABLE_AUTHENTICATION */
#ifdef WOLFHSM_CFG_PORTKEY
#include "wolfhsm/wh_portkey.h"
#endif /* WOLFHSM_CFG_PORTKEY */
#include "wolfhsm/wh_message_customcb.h"
#include "wolfhsm/wh_log.h"
#ifdef WOLFHSM_CFG_DMA
#include "wolfhsm/wh_dma.h"
#endif /* WOLFHSM_CFG_DMA */

#ifndef WOLFHSM_CFG_NO_CRYPTO
#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/random.h"
#include "wolfssl/wolfcrypt/rsa.h"
#include "wolfssl/wolfcrypt/ecc.h"
#include "wolfssl/wolfcrypt/curve25519.h"
#include "wolfssl/wolfcrypt/cryptocb.h"
#include "wolfssl/wolfcrypt/sha256.h"
#endif /* !WOLFHSM_CFG_NO_CRYPTO */

#ifdef WOLFHSM_CFG_SHE_EXTENSION
#include "wolfhsm/wh_she_common.h"
#include "wolfhsm/wh_server_she.h"
#endif


#ifndef WOLFHSM_CFG_NO_CRYPTO

typedef struct whServerCryptoContext {
#ifndef WC_NO_RNG
    WC_RNG rng[1];
#else
    /* Placeholder to prevent empty struct in C90 */
    uint8_t WH_PAD[1];
#endif
} whServerCryptoContext;


#endif /* !WOLFHSM_CFG_NO_CRYPTO */

/** Server custom callback */

/* Type definition for a custom server callback  */
typedef int (*whServerCustomCb)(
    whServerContext* server,              /* points to dispatching server ctx */
    const whMessageCustomCb_Request* req, /* request from client to callback */
    whMessageCustomCb_Response*      resp /* response from callback to client */
);


/** Server DMA address translation and validation */
#ifdef WOLFHSM_CFG_DMA

/* Maintain existing naming for common DMA types */
typedef whDmaAddrAllowList whServerDmaAddrAllowList;
typedef whDmaOper          whServerDmaOper;
typedef whDmaFlags         whServerDmaFlags;
typedef whDmaAddr          whServerDmaAddr;
typedef whDmaAddrList      whServerDmaAddrList;
#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
typedef whDmaCopyOper whServerDmaCopyOper;
#endif /* WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY */

/* DMA callbacks invoked internally by wolfHSM before and after every client
 * memory operation. */
typedef int (*whServerDmaClientMemCb)(struct whServerContext_t* server,
                                      uintptr_t clientAddr, void** serverPtr,
                                      size_t len, whServerDmaOper oper,
                                      whServerDmaFlags flags);

#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
/* DMA callback invoked to copy from the client */
typedef int (*whServerDmaMemCopyCb)(struct whServerContext_t* server,
                                      uintptr_t clientAddr, uintptr_t serverPtr,
                                      size_t len, whServerDmaCopyOper oper,
                                      whServerDmaFlags flags);
#endif /* WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY */

/* Server DMA configuration struct for initializing a server. Production
 * servers must set dmaAddrAllowList, see wh_Server_DmaRegisterAllowList() */
typedef struct {
    whServerDmaClientMemCb          cb;               /* DMA callback */
#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
    whServerDmaMemCopyCb            memCopyCb;       /* DMA memory copy callback */
#endif /* WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY */
    const whServerDmaAddrAllowList* dmaAddrAllowList; /* NULL allows any */
} whServerDmaConfig;

typedef struct {
    whServerDmaClientMemCb          cb;               /* DMA callback */
#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
    whServerDmaMemCopyCb            memCopyCb;       /* DMA memory copy callback */
#endif /* WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY */
    const whServerDmaAddrAllowList* dmaAddrAllowList; /* allowed addresses */
} whServerDmaContext;
#endif /* WOLFHSM_CFG_DMA */

/** Server COMM INIT callback */

/* Called on every COMM INIT after the server's own client ID checks, so the
 * server application can add its own rules, such as matching the ID to the
 * authenticated transport peer. If the channel has an assigned client ID, the
 * callback only sees requests for that ID. arg is whServerConfig.commInitCbArg.
 * Return WH_ERROR_OK to accept clientId. Any other value refuses the COMM INIT.
 */
typedef int (*whServerCommInitCb)(whServerContext* server, uint8_t clientId,
                                  void* arg);

/** Server config and context */

typedef struct whServerConfig_t {
    whCommServerConfig* comm_config;
    whNvmContext*       nvm; /* optional; NULL = no NVM backing */
#ifdef WOLFHSM_CFG_ENABLE_AUTHENTICATION
    whAuthContext* auth;
#endif /* WOLFHSM_CFG_ENABLE_AUTHENTICATION */
#ifdef WOLFHSM_CFG_PORTKEY
    whPortKeyContext* portKey; /* optional; NULL = no port keys */
#endif                         /* WOLFHSM_CFG_PORTKEY */

#ifndef WOLFHSM_CFG_NO_CRYPTO
    whServerCryptoContext* crypto;
#ifdef WOLFHSM_CFG_SHE_EXTENSION
    whServerSheContext* she;
    whServerSheConfig*  sheConfig; /* optional; NULL = in-context UID storage */
#endif /* WOLFHSM_CFG_SHE_EXTENSION */
#if defined WOLF_CRYPTO_CB
    int devId;
#endif /* WOLF_CRYPTO_CB */
#endif /* !WOLFHSM_CFG_NO_CRYPTO */
#ifdef WOLFHSM_CFG_DMA
    whServerDmaConfig* dmaConfig;
#endif /* WOLFHSM_CFG_DMA */
#ifdef WOLFHSM_CFG_LOGGING
    whLogConfig* logConfig;
#endif /* WOLFHSM_CFG_LOGGING */
#if defined(WOLFHSM_CFG_CERTIFICATE_MANAGER) && !defined(WOLFHSM_CFG_NO_CRYPTO)
    whServerCertConfig* certConfig; /* optional; NULL = no verify callback */
#endif /* WOLFHSM_CFG_CERTIFICATE_MANAGER && !WOLFHSM_CFG_NO_CRYPTO */
    whServerCommInitCb commInitCb;    /* optional, NULL for no extra checks */
    void*              commInitCbArg; /* passed to commInitCb */
} whServerConfig;


/* Context structure to maintain the state of an HSM server */
struct whServerContext_t {
    whNvmContext* nvm;
#ifdef WOLFHSM_CFG_ENABLE_AUTHENTICATION
    whAuthContext* auth;
#endif /* WOLFHSM_CFG_ENABLE_AUTHENTICATION */
#ifdef WOLFHSM_CFG_PORTKEY
    whPortKeyContext* portKey;
#endif /* WOLFHSM_CFG_PORTKEY */
    whCommServer  comm[1];
    whServerCommInitCb commInitCb;
    void*              commInitCbArg;
#ifndef WOLFHSM_CFG_NO_CRYPTO
    whServerCryptoContext* crypto;
    int                    devId;
    whKeyCacheContext      localCache; /* Unified cache structure */
#ifdef WOLFHSM_CFG_SHE_EXTENSION
    whServerSheContext* she;
#endif
#endif /* !WOLFHSM_CFG_NO_CRYPTO */
    whServerCustomCb   customHandlerTable[WOLFHSM_CFG_SERVER_CUSTOMCB_COUNT];
#ifdef WOLFHSM_CFG_DMA
    whServerDmaContext dma;
#endif /* WOLFHSM_CFG_DMA */
    int connected;
#ifdef WOLFHSM_CFG_LOGGING
    whLogContext log;
#endif /* WOLFHSM_CFG_LOGGING */
#if defined(WOLFHSM_CFG_CERTIFICATE_MANAGER) && !defined(WOLFHSM_CFG_NO_CRYPTO)
    whServerCertContext cert; /* verify callback + verify cache */
#endif /* WOLFHSM_CFG_CERTIFICATE_MANAGER && !WOLFHSM_CFG_NO_CRYPTO */
};


/** Public server context functions */

/* Initialize the comms and crypto cache components.
 * Note: Crypto components must be initialized prior to Server Init. NVM, if
 * provided, must also be initialized first; NVM is optional (see below).
 */

/**
 * @brief Initializes the server context with the provided configuration.
 *
 * This function must be called before any other server functions are used on
 * the supplied context. If a Crypto component is configured it MUST be
 * initialized before calling this function.
 *
 * The NVM component is OPTIONAL: config->nvm may be NULL. With no NVM backing
 * the server still runs and crypto works through the key cache when keys are
 * primed (cached directly or via wrapped keys). Keystore lookups that miss the
 * cache return WH_ERROR_NOTFOUND (as if the key were absent from NVM), and
 * operations that inherently require persistence (the NVM request API,
 * certificate-chain verification against stored roots, counters, key commit,
 * SHE key/seed persistence, image-signature loading) fail at runtime rather
 * than crashing. If config->nvm is provided, behavior is unchanged.
 *
 * @param[in] server Pointer to the server context.
 * @param[in] config Pointer to the server configuration.
 * @return int Returns 0 on success, WH_ERROR_BADARGS if the arguments are
 * invalid, or WH_ERROR_ABORTED if initialization fails.
 */
int wh_Server_Init(whServerContext* server, whServerConfig* config);

/**
 * @brief Sets the connection state of the server.
 *
 * The connection state indicates whether the server is ready to handle incoming
 * requests. This function should be invoked when the underlying transport is
 * ready for use.
 *
 * @param[in] server Pointer to the server context.
 * @param[in] connected The connection state to set.
 * @return int Returns 0 on success, or WH_ERROR_BADARGS if the arguments are
 * invalid.
 */
int wh_Server_SetConnected(whServerContext* server, whCommConnected connected);

/**
 * @brief Sets a callback function that should be invoked by the underlying
 * transport after it is initialized
 *
 * The connection state indicates whether the server is ready to handle incoming
 * requests. This function should be invoked when the underlying transport
 * is ready for use.
 *
 * @param[in] s Pointer to the server context.
 * @param[in] connected The connection state to set.
 * @return int Returns 0 on success.
 */
int wh_Server_SetConnectedCb(void* s, whCommConnected connected);

/**
 * @brief Gets the connection state of the server.
 *
 * @param[in] server Pointer to the server context.
 * @param[out] out_connected Pointer to store the connection state.
 * @return int Returns 0 on success, or WH_ERROR_BADARGS if the arguments are
 * invalid.
 */
int wh_Server_GetConnected(whServerContext* server,
                           whCommConnected* out_connected);

/**
 * @brief Handles incoming request messages and dispatches them to the
 * appropriate handlers.
 *
 * This function processes incoming request messages from the communication
 * server in a non-blocking fashion. It determines the message group and action,
 * and dispatches the request to the appropriate handler. The function also
 * sends a response back to the client.
 *
 * @param[in] server Pointer to the server context.
 * @return int Returns 0 on success, WH_ERROR_BADARGS if the arguments are
 * invalid, WH_ERROR_NOTREADY if the server is not connected or no data is
 * available, or a negative error code on failure.
 */
int wh_Server_HandleRequestMessage(whServerContext* server);

/**
 * @brief Cleans up the server context and associated resources.
 *
 * This function releases any resources associated with the server context,
 * including communication server resources. It resets the server context
 * to its initial state.
 *
 * @param[in] server Pointer to the server context.
 * @return int Returns WH_ERROR_OK on success, or WH_ERROR_BADARGS if the
 * arguments are invalid.
 */
int wh_Server_Cleanup(whServerContext* server);

/** Server custom callback functions */

/**
 * @brief Registers a custom callback handler for a specific action.
 *
 * This function allows the server to register a custom callback handler
 * for a specific action ID. The callback will be invoked when a request
 * with the corresponding action ID is received.
 *
 * @param[in] server Pointer to the server context.
 * @param[in] actionId The action ID for which the callback is being registered.
 * @param[in] cb The custom callback handler to register.
 * @return int Returns WH_ERROR_OK on success, or WH_ERROR_BADARGS if the
 * arguments are invalid.
 */
int wh_Server_RegisterCustomCb(whServerContext* server, uint16_t action,
                               whServerCustomCb handler);

/**
 * @brief Handles incoming custom callback requests.
 *
 * This function processes incoming custom callback requests by invoking
 * the registered custom callback handler for the specified action. It
 * translates the request and response messages and sends the appropriate
 * response back to the client.
 *
 * @param[in] server Pointer to the server context.
 * @param[in] magic The magic number for the request.
 * @param[in] action The action ID of the request.
 * @param[in] seq The sequence number of the request.
 * @param[in] req_size The size of the request packet.
 * @param[in] req_packet Pointer to the request packet data.
 * @param[out] out_resp_size Pointer to store the size of the response packet.
 * @param[out] resp_packet Pointer to store the response packet data.
 * @return int Returns WH_ERROR_OK when the reply is ready, even if its err
 * field reports an error, WH_ERROR_BADARGS if the arguments are invalid, or a
 * negative error code on failure.
 */
int wh_Server_HandleCustomCbRequest(whServerContext* server, uint16_t magic,
                                    uint16_t action, uint16_t seq,
                                    uint16_t req_size, const void* req_packet,
                                    uint16_t* out_resp_size, void* resp_packet);

/** Server DMA functions */
#ifdef WOLFHSM_CFG_DMA

/**
 * @brief Registers a custom client DMA callback
 *
 * This function allows the server to register a custom callback handler
 * for processing client memory operations. The callback will be invoked during
 * DMA operations to transform client addresses, manipulate caches, etc.
 * Without a callback, client addresses are used as server pointers unchanged.
 *
 * @param[in] server Pointer to the server context.
 * @param[in] cb The custom DMA callback handler to register.
 * @return int Returns WH_ERROR_OK on success, or WH_ERROR_BADARGS if the
 * arguments are invalid.
 */
int wh_Server_DmaRegisterCb(struct whServerContext_t* server,
                            whServerDmaClientMemCb    cb);


#ifdef WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY
/**
 * @brief Registers a custom memory copy callback for DMA operations.
 * This function allows the server to register a callback that will be invoked
 * during DMA memory copy operations. The callback overrides the use of
 * memcpy when copying to and from client memory. This is useful if standard
 * memcpy cannot be used to copy data back and forth between the client, even
 * after client addresses are transformed through the standard DMA callbacks
 * (e.g. if client memory can only be accessed through a hardware FIFO or
 * register interface).
 *
 * Only whServerDma_CopyFromClient() and whServerDma_CopyToClient() use it;
 * other DMA handlers access client memory through the DMA callback's pointer.
 * @param[in] server Pointer to the server context.
 * @param[in] cb The custom memory copy callback handler to register.
 * @return int Returns WH_ERROR_OK on success, or WH_ERROR_BADARGS if the
 * arguments are invalid.
 */
int wh_Server_DmaRegisterMemCopyCb(whServerContext*     server,
                                   whServerDmaMemCopyCb cb);
#endif /* WOLFHSM_CFG_DMA_CUSTOM_CLIENT_COPY */

/**
 * @brief Registers the allowable client read/write addresses for DMA.
 *
 * This function allows the server to register a list of allowable client
 * addresses for DMA read and write operations. The server will check
 * these addresses during DMA operations to ensure they are within the
 * allowed range for the client
 *
 * Production servers must register an allowlist. Without one, the server
 * uses any address the DMA callback does not reject, so a client can read
 * and write all server memory.
 *
 * Zero-sized entries are skipped, so a list whose entries are all
 * zero-sized rejects every address. Passing NULL removes the check and
 * allows every address.
 *
 * @param[in] server Pointer to the server context.
 * @param[in] allowlist Pointer to the list of allowable client addresses.
 * @return int Returns WH_ERROR_OK on success, or WH_ERROR_BADARGS if the
 * arguments are invalid.
 */
int wh_Server_DmaRegisterAllowList(struct whServerContext_t*       server,
                                   const whServerDmaAddrAllowList* allowlist);

/**
 * @brief Checks if a DMA memory operation is allowed based on the server's
 * allowlist.
 *
 * This function verifies whether a specified DMA memory operation is permitted
 * by checking the operation type and the address range against the server's
 * registered allowlist. If no allowlist is registered, the operation is
 * allowed.
 *
 * @param[in] server Pointer to the server context.
 * @param[in] oper The DMA operation type (e.g., read or write).
 * @param[in] addr The address to be checked.
 * @param[in] size The size of the memory operation.
 * @return int Returns WH_ERROR_OK if the operation is allowed, WH_ERROR_BADARGS
 * if the arguments are invalid, or WH_ERROR_ACCESS if the operation is not
 * allowed.
 */
int wh_Server_DmaCheckMemOperAllowed(const struct whServerContext_t* server,
                                     whServerDmaOper oper, void* addr,
                                     size_t size);

/**
 * @brief Processes a client address for DMA operations, using the native
 * pointer size of the system
 *
 * This function transforms a client address for DMA operations. It performs
 * user-supplied address transformations, cache manipulations, and checks the
 * transformed address against the server's allowlist if registered.
 *
 * @param[in] server Pointer to the server context.
 * @param[in] clientAddr The client address to be processed.
 * @param[out] serverPtr Pointer to store the transformed server address.
 * @param[in] len The length of the memory operation.
 * @param[in] oper The DMA operation type (e.g., read or write).
 * @param[in] flags Flags for the DMA operation.
 * @return int Returns WH_ERROR_OK on success, WH_ERROR_BADARGS if the arguments
 * are invalid, or a negative error code on failure.
 */
int wh_Server_DmaProcessClientAddress(struct whServerContext_t* server,
                                      uintptr_t clientAddr, void** serverPtr,
                                      size_t len, whServerDmaOper oper,
                                      whServerDmaFlags flags);

/**
 * @brief Copies data from a client address to a server address using the
 * native pointer size of the system.
 *
 * This function performs a DMA read operation, copying data from a client
 * address to a server address. It processes the client address, checks the
 * server address against the allowlist, and performs the actual memory copy.
 *
 * @param[in] server Pointer to the server context.
 * @param[out] serverPtr Pointer to the server memory where data will be copied.
 * @param[in] clientAddr The client address from which data will be copied.
 * @param[in] len The length of the data to be copied.
 * @param[in] flags Flags for the DMA operation.
 * @return int Returns WH_ERROR_OK on success, WH_ERROR_BADARGS if the arguments
 * are invalid, or a negative error code on failure.
 */
int whServerDma_CopyFromClient(struct whServerContext_t* server,
                               void* serverPtr, uintptr_t clientAddr,
                               size_t len, whServerDmaFlags flags);

/**
 * @brief Copies data from a server address to a client address using the
 * native pointer size of the system.
 *
 * This function performs a DMA write operation, copying data from a server
 * address to a client address. It processes the client
 * address, checks the server address against the allowlist, and performs the
 * actual memory copy.
 *
 * @param[in] server Pointer to the server context.
 * @param[in] clientAddr The client address to which data will be copied.
 * @param[in] serverPtr Pointer to the server memory from which data will be
 * copied.
 * @param[in] len The length of the data to be copied.
 * @param[in] flags Flags for the DMA operation.
 * @return int Returns WH_ERROR_OK on success, WH_ERROR_BADARGS if the arguments
 * are invalid, or a negative error code on failure.
 */
int whServerDma_CopyToClient(struct whServerContext_t* server,
                             uintptr_t clientAddr, void* serverPtr, size_t len,
                             whServerDmaFlags flags);
#endif /* WOLFHSM_CFG_DMA */

/** Server NVM Locking API for handler-level thread safety */
#ifdef WOLFHSM_CFG_THREADSAFE
int wh_Server_NvmLock(whServerContext* server);
int wh_Server_NvmUnlock(whServerContext* server);
#define WH_SERVER_NVM_LOCK(server) wh_Server_NvmLock(server)
#define WH_SERVER_NVM_UNLOCK(server) wh_Server_NvmUnlock(server)
#else
#define WH_SERVER_NVM_LOCK(server) (WH_ERROR_OK)
#define WH_SERVER_NVM_UNLOCK(server) (WH_ERROR_OK)
#endif

#endif /* !WOLFHSM_WH_SERVER_H_ */
