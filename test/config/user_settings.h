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
 * user_settings.h
 *
 * Configured to support library testing
 */

#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

/** Settings specific to the host arch, OS, and compiler */
/* #define BIG_ENDIAN_ORDER */
/* #define SINGLE_THREADED */
/* #define WC_NO_ASYNC_THREADING */

/*
#define WOLFHSM_CFG_DEBUG
#define WOLFHSM_CFG_DEBUG_VERBOSE
*/

/** wolfHSM required settings for wolfCrypt */
#define WOLF_CRYPTO_CB

/* Port keys (WOLFHSM_CFG_PORTKEY) use key references and keystore requests */
#ifndef WOLF_PRIVATE_KEY_ID
#define WOLF_PRIVATE_KEY_ID
#endif
#ifndef WOLF_CRYPTO_CB_KEYSTORE
#define WOLF_CRYPTO_CB_KEYSTORE
#endif
/* Allow test makefile to turn keygen on/off */
#ifndef WOLFHSM_CFG_TEST_NO_KEY_GEN
#define WOLFSSL_KEY_GEN
#endif
#define WOLFSSL_ASN_TEMPLATE
#define WOLFSSL_BASE64_ENCODE
#define HAVE_ANONYMOUS_INLINE_AGGREGATES 1
#define NO_INLINE
#define WOLFSSL_IGNORE_FILE_WARN


/* For ACert support (also requires WOLFSSL_ASN_TEMPLATE) */
#define WOLFSSL_ACERT

/* The following settings reduce memory footprint when not using the TLS
 * transport. If TLS is needed, these settings should be removed. */
#ifndef WOLFHSM_CFG_TLS
#define NO_TLS
#define WOLFSSL_USER_IO
#endif /* WOLFHSM_CFG_TLS */

/** Math library selection for test */
#define USE_FAST_MATH

/** wolfHSM recommended */
/* #define WOLFSSL_NO_MALLOC */
#define WOLFSSL_USE_ALIGN
#define TFM_TIMING_RESISTANT
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING


/* Test-specific settings */
#define NO_MAIN_DRIVER
#define NO_WRITE_TEMP_FILES
/* Cert buffers required for wolfCrypt tests to not need to run in the wolfSSL
 * root directory in conjunction with filesystem usage */
#define USE_CERT_BUFFERS_256
#define USE_CERT_BUFFERS_1024
#define USE_CERT_BUFFERS_2048
#define USE_CERT_BUFFERS_3072
#define USE_CERT_BUFFERS_4096

/** Remove unneeded features*/
#define NO_ERROR_STRINGS
#define NO_ERROR_QUEUE
#define NO_OLD_TLS
#define NO_DO178

/* Prevents certain functions (SHA, hash.c) on server from falling back to
 * client cryptoCb when using non-devId APIs */
#define WC_NO_DEFAULT_DEVID

/** Remove unneeded namespace */
#define NO_OLD_RNGNAME
#define NO_OLD_WC_NAMES
#define NO_OLD_SSL_NAMES
#define NO_OLD_SHA_NAMES
#define NO_OLD_MD5_NAME

/** RSA Options */
/*#define NO_RSA */
#define RSA_MIN_SIZE 1024
#define WC_RSA_PSS
#define WOLFSSL_PSS_LONG_SALT
#define FP_MAX_BITS 8192

/** ECC Options */
#define HAVE_ECC
#define TFM_ECC256
#define ECC_SHAMIR

/** Curve25519 Options */
#define HAVE_CURVE25519

/** DH and DHE Options */
#define NO_DH
#define HAVE_DH_DEFAULT_PARAMS
#define HAVE_FFDHE_2048

/** AES Options */
/* #define NO_AES */
#define HAVE_AESGCM
#define WOLFSSL_AES_COUNTER
#define GCM_TABLE_4BIT

#define WOLFSSL_AES_DIRECT
#define HAVE_AES_ECB
#define WOLFSSL_CMAC

/** SHA Options */
#define NO_SHA
/* #define NO_SHA256 */
#define WOLFSSL_SHA224
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define WOLFSSL_SHA512_HASHTYPE

#define WOLFSSL_SHA3
/* Enables wc_Sha3_SetFlags so the SHA3 Keccak-mode reject/fallback paths are
 * compiled and exercised by the test suite. */
#define WOLFSSL_HASH_FLAGS

/* Exposes the SM entries in the crypto callback info union. Without it
 * wolfSSL compiles no sm2sign/sm4cbc/... members and this build cannot
 * reference them. */
#define WOLFSSL_SM_CRYPTOCB

/* SM2 (ShangMi elliptic curve) Options. Needs ECC and SHA-256, both already
 * enabled above; SM2 signing hashes with SM3. */
#define WOLFSSL_SM2
#define WOLFSSL_SM3
/* sm2.c decodes the curve parameters from hex, which configure.ac pairs with
 * WOLFSSL_SM2 for the same reason. */
#define WOLFSSL_BASE16

/* SM4 (ShangMi block cipher) Options. All five modes are built so the
 * crypto callback covers every dispatch shape wolfSSL offers for SM4. */
#define WOLFSSL_SM4
#define WOLFSSL_SM4_ECB
#define WOLFSSL_SM4_CBC
#define WOLFSSL_SM4_CTR
#define WOLFSSL_SM4_GCM
#define WOLFSSL_SM4_CCM

#ifndef WOLFHSM_CFG_TEST_NO_SHAKE128
#define WOLFSSL_SHAKE128
#endif
#ifndef WOLFHSM_CFG_TEST_NO_SHAKE256
#define WOLFSSL_SHAKE256
#endif
/* Also dispatch SHAKE absorb and squeeze to the crypto callback */
#define WOLF_CRYPTO_CB_SHAKE_XOF

/* ML-DSA and ML-KEM both hash with SHAKE128 and SHAKE256. */
#if !defined(WOLFHSM_CFG_TEST_NO_SHAKE128) && \
    !defined(WOLFHSM_CFG_TEST_NO_SHAKE256)
#define WOLFSSL_HAVE_MLDSA
#define WOLFSSL_HAVE_MLKEM
#endif

/* SLH-DSA: only 128s fits in the default WOLFHSM_CFG_COMM_DATA_LEN */
#ifndef WOLFHSM_CFG_TEST_NO_SHAKE256
#define WOLFSSL_HAVE_SLHDSA
#define WOLFSSL_SLHDSA_PARAM_NO_128F
#define WOLFSSL_SLHDSA_PARAM_NO_192
#define WOLFSSL_SLHDSA_PARAM_NO_256
#endif

/* LMS / HSS Options (RFC 8554, NIST SP 800-208) */
#define WOLFSSL_HAVE_LMS

/* XMSS / XMSS^MT Options (RFC 8391, NIST SP 800-208) */
#define WOLFSSL_HAVE_XMSS


/* Ed25519 Options */
#define HAVE_ED25519

/* The following options can be individually controlled to customize the
 * ML-DSA configuration */
#if 0
#define WOLFSSL_MLDSA_VERIFY_ONLY
#endif
#if 0
#define WOLFSSL_MLDSA_NO_VERIFY
#endif
#if 0
#define WOLFSSL_MLDSA_NO_SIGN
#endif
#if 0
#define WOLFSSL_MLDSA_NO_MAKE_KEY
#endif

/** Composite features */
#define HAVE_HKDF
#define HAVE_CMAC_KDF

/* Remove unneeded crypto */
#define NO_DSA
#define NO_RC4
#define NO_PSK
#define NO_MD4
#define NO_MD5
#define NO_DES3
#define NO_PWDBASED


/* Allows custom "custom_time()" function to be used for benchmark */
/*
#define WOLFSSL_USER_CURRTIME
#define USER_TICKS
#define HAVE_WC_INTROSPECTION
*/

/* Standard Lib - C89 */
/*
#define XSTRCASECMP(s1,s2) strcmp((s1),(s2))
*/

/* POSIX version of strcasecmp */
#include <strings.h>

/* ------------------------------------------------------------------------- */
/* Memory */
/* ------------------------------------------------------------------------- */
#if 0
    /* Static memory requires fast math or SP math with no malloc */
    #define WOLFSSL_STATIC_MEMORY

    /* Disable fallback malloc/free */
    #define WOLFSSL_NO_MALLOC
    #if 1
        #define WOLFSSL_MALLOC_CHECK /* trap malloc failure */
    #endif
#endif

#endif /* USER_SETTINGS_H */
