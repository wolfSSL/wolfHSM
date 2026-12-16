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
#ifndef WH_TEST_COMMON_H_
#define WH_TEST_COMMON_H_

#include "wolfhsm/wh_settings.h"

#include <stdio.h>
#if !defined(WOLFHSM_CFG_TEST_ASSERT_FUNC)
#include <assert.h>
#endif

#include <wolfhsm/wh_nvm.h>
#include <wolfhsm/wh_flash_ramsim.h>
#include <wolfhsm/wh_nvm_flash.h>
#include <wolfhsm/wh_nvm_flash_log.h>

#define WH_TEST_FAIL (-1)
#define WH_TEST_SUCCESS (0)
#define WH_TEST_SKIP (1)
#define WH_TEST_DEFAULT_CLIENT_ID (1)

/* Test-specific print macro that always prints (replacement for printf in tests)
 * This internally uses WOLFHSM_CFG_PRINTF for consistency */
#define WH_TEST_PRINT WOLFHSM_CFG_PRINTF

/* Test-specific debug print with function and line info
 * This internally uses WOLFHSM_CFG_PRINTF for consistency */
#ifdef WOLFHSM_CFG_DEBUG_VERBOSE
#if !defined(__CCRH__)
#define WH_TEST_DEBUG_PRINT(fmt, ...) \
    WOLFHSM_CFG_PRINTF("[%s:%d]: " fmt, __func__, __LINE__, ##__VA_ARGS__)
#else
#define WH_TEST_DEBUG_PRINT(...) WH_TEST_DEBUG_PRINT2(__VA_ARGS__, "")
#define WH_TEST_DEBUG_PRINT2(fmt, ...) \
    WOLFHSM_CFG_PRINTF("[%s:%d]: " fmt, __func__, __LINE__, ##__VA_ARGS__)
#endif
#else
#define WH_TEST_DEBUG_PRINT(...) \
    do {                    \
    } while (0)
#endif

/* Helper macro to print a message, prefixed by ERROR, along with caller source
 * file info */
#if !defined(__CCRH__)
#define WH_ERROR_PRINT(fmt, ...) \
    WOLFHSM_CFG_PRINTF("ERROR [%s:%d]: " fmt, __func__, __LINE__, ##__VA_ARGS__)
#else
#define WH_ERROR_PRINT(...) WH_ERROR_PRINT2(__VA_ARGS__, "")
#define WH_ERROR_PRINT2(fmt, ...) \
    WOLFHSM_CFG_PRINTF("ERROR [%s:%d]: " fmt, __func__, __LINE__, ##__VA_ARGS__)
#endif
/*
 * Helper macro for test error propagation
 * Evaluates the "call" argument, and if not equal to zero, displays the
 * stringified call argument along with caller source file info and
 * causes the calling function to return the value of "call".
 * Use a specific variable name to not overlap with local vars (rc or ret).
 */
#define WH_TEST_RETURN_ON_FAIL(call)                                       \
    do {                                                                   \
        int _whTestRet = (call);                                           \
        if (_whTestRet != WH_TEST_SUCCESS && _whTestRet != WH_TEST_SKIP) { \
            WH_ERROR_PRINT(#call ": ret=%d\n", _whTestRet);                \
            return _whTestRet;                                             \
        }                                                                  \
    } while (0)

/* Number of cryptoCb dispatch modes the test suites exercise on the client
 * devId. With DMA compiled in we run the relevant tests twice -- once with
 * the standard (non-DMA) path (preferDma=0) and once with DMA preferred
 * (preferDma=1) -- toggling the client context via wh_Client_SetDmaMode().
 * Without DMA there is only the std path. The test configs leave
 * whClientConfig.devId 0, so WH_CLIENT_DEVID resolves to the default global
 * WH_DEV_ID. The DMA-only WH_DEV_ID_DMA is exercised by running the
 * wolfCrypt test suite against it (TESTWOLFCRYPT=1 defaults WC_USE_DEVID to
 * WH_DEV_ID; TESTWOLFCRYPT_DMA=1 uses WH_DEV_ID_DMA). */
#if defined(WOLFHSM_CFG_DMA) && \
    !defined(WOLFHSM_CFG_DMA_REQUIRE_ALIGNED_PADDED_OUTPUT)
#define WH_TEST_DMA_MODE_CNT 2
#else
/* Without DMA, or with WOLFHSM_CFG_DMA_REQUIRE_ALIGNED_PADDED_OUTPUT (wolfCrypt
 * cannot use DMA there, so wh_Client_SetDmaMode(client, 1) is refused) */
#define WH_TEST_DMA_MODE_CNT 1
#endif

/* First dispatch mode for large-data tests. LARGE_DATA_DMA_ONLY skips the std
 * path, so without a DMA mode the loops run nothing */
#if !defined(WOLFHSM_CFG_TEST_CLIENT_LARGE_DATA_DMA_ONLY)
#define WH_TEST_DMA_MODE_FIRST 0
#elif WH_TEST_DMA_MODE_CNT > 1
#define WH_TEST_DMA_MODE_FIRST 1
#else
#define WH_TEST_DMA_MODE_FIRST WH_TEST_DMA_MODE_CNT
#endif

/*
 * Helper macro for test error propagation
 * Mimics "assert" semantics by evaluating the "statement" argument, and if not
 * true, displays the stringified argument along with caller source file info
 * and causes the calling function to return the value of WH_TEST_FAIL
 */
#define WH_TEST_ASSERT_RETURN(statement)                 \
    do {                                                 \
        if (!(statement)) {                              \
            WH_ERROR_PRINT("(" #statement ") failed\n"); \
            return WH_TEST_FAIL;                         \
        }                                                \
    } while (0)

#if defined(WOLFHSM_CFG_TEST_ASSERT_FUNC)
#define WH_TEST_ASSERT(condition) WOLFHSM_CFG_TEST_ASSERT_FUNC((condition))
#else
#define WH_TEST_ASSERT(condition) assert((condition))
#endif

/*
 * Helper macro for test error propagation
 * Wraps stdlib assert() with a custom error message
 */
#define WH_TEST_ASSERT_MSG(condition, message, ...)                        \
    do {                                                                   \
        if (!(condition)) {                                                \
            WOLFHSM_CFG_PRINTF("\n\n***TEST FAILURE***\nin %s:%s():%d: " message "\n", \
                   __FILE__, __func__, __LINE__, ##__VA_ARGS__);           \
            WH_TEST_ASSERT(condition);                                             \
        }                                                                  \
    } while (0)


typedef enum {
    WH_NVM_TEST_BACKEND_FLASH = 0,
#if defined(WOLFHSM_CFG_SERVER_NVM_FLASH_LOG)
    WH_NVM_TEST_BACKEND_FLASH_LOG,
#endif
    WH_NVM_TEST_BACKEND_COUNT
} whTestNvmBackendType;

/* union helper struct to be able to test more than one NVM implementation */
typedef struct {
    union {
        struct {
            whNvmFlashContext nvmFlashCtx;
            whNvmFlashConfig  nvmFlashCfg;
        };
#if defined(WOLFHSM_CFG_SERVER_NVM_FLASH_LOG)
        struct {
            whNvmFlashLogContext nvmFlashLogCtx;
            whNvmFlashLogConfig  nvmFlashLogCfg;
        };
#endif /* WOLFHSM_CFG_SERVER_NVM_FLASH_LOG */
    };
} whTestNvmBackendUnion;

int whTest_NvmCfgBackend(whTestNvmBackendType   type,
                         whTestNvmBackendUnion* nvmSetup, whNvmConfig* nvmCfg,
                         whFlashRamsimCfg* fCfg, whFlashRamsimCtx* fCtx,
                         const whFlashCb* fCb);
#endif /* WH_TEST_COMMON_H_ */
