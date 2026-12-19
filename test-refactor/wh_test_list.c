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
 * Registry of every test function. To add a test:
 *   1. Add a WH_TEST_DECL(name); line below so the test has a
 *      weak skip stub when its feature gate is off.
 *   2. Add a row to the appropriate per-group array (Misc /
 *      Server / Client) so the runner picks it up.
 *
 * The weak stub returns WH_TEST_SKIPPED; the real test, when
 * compiled in, provides a strong symbol that the linker picks
 * instead.
 *
 * Per-file crypto suites are aggregated into a single whTest_Crypto_*
 * entry point per source file; the per-subtest functions are file-static
 * and run via WH_TEST_RUN_SUBTEST from inside the group entry point.
 */

#include "wh_test_list.h"

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#endif

/* Test declarations and weak skip implementations. */
WH_TEST_DECL(whTest_CacheHelpers);
WH_TEST_DECL(whTest_ClientDevId);
WH_TEST_DECL(whTest_ClientIdBinding);
WH_TEST_DECL(whTest_Comm);
WH_TEST_DECL(whTest_CryptoAffinity);
WH_TEST_DECL(whTest_CryptoAesGcmDmaAad);
WH_TEST_DECL(whTest_CryptoSm4DmaLength);
WH_TEST_DECL(whTest_CustomCb);
WH_TEST_DECL(whTest_Dma);
WH_TEST_DECL(whTest_DmaNonCoherent);
WH_TEST_DECL(whTest_PortKey);
WH_TEST_DECL(whTest_PortKeyCrypto);
WH_TEST_DECL(whTest_KeystoreReqSize);
WH_TEST_DECL(whTest_KeyExportPublicDma);
WH_TEST_DECL(whTest_MessageNvmTranslate);
WH_TEST_DECL(whTest_MultiClient);
WH_TEST_DECL(whTest_Lock);
WH_TEST_DECL(whTest_Log);
WH_TEST_DECL(whTest_CertVerify);
WH_TEST_DECL(whTest_CertNvmPolicy);
WH_TEST_DECL(whTest_CertReadRejectsServerOnly);
WH_TEST_DECL(whTest_CertEraseCannotReachNonCert);
WH_TEST_DECL(whTest_CertPerClientIsolation);
WH_TEST_DECL(whTest_CertVerifyCacheFullChain);
WH_TEST_DECL(whTest_CertReadTrusted);
WH_TEST_DECL(whTest_PortKeyServer);
WH_TEST_DECL(whTest_ServerImgMgr);
WH_TEST_DECL(whTest_NvmOptional);
WH_TEST_DECL(whTest_NvmPolicyChecked);
WH_TEST_DECL(whTest_ClientCerts);
WH_TEST_DECL(whTest_Counter);
WH_TEST_DECL(whTest_Crypto_Aes);
WH_TEST_DECL(whTest_CryptoAesKeyUsagePolicies);
WH_TEST_DECL(whTest_Crypto_Cmac);
WH_TEST_DECL(whTest_Crypto_Curve25519);
WH_TEST_DECL(whTest_Crypto_Ecc);
WH_TEST_DECL(whTest_Crypto_Ed25519);
WH_TEST_DECL(whTest_Crypto_Hmac);
WH_TEST_DECL(whTest_Crypto_Kdf);
WH_TEST_DECL(whTest_Crypto_KeyPolicy);
WH_TEST_DECL(whTest_Crypto_KeyWrap);
WH_TEST_DECL(whTest_Crypto_Keystore);
WH_TEST_DECL(whTest_Crypto_Lms);
WH_TEST_DECL(whTest_Crypto_MlDsa);
WH_TEST_DECL(whTest_Crypto_MlKem);
WH_TEST_DECL(whTest_Crypto_Rng);
WH_TEST_DECL(whTest_Crypto_Rsa);
WH_TEST_DECL(whTest_Crypto_Sha);
WH_TEST_DECL(whTest_Crypto_Sm2);
WH_TEST_DECL(whTest_Crypto_Sm4);
WH_TEST_DECL(whTest_Crypto_Sha3);
WH_TEST_DECL(whTest_Crypto_Shake);
WH_TEST_DECL(whTest_Crypto_SlhDsa);
WH_TEST_DECL(whTest_Crypto_WcId);
WH_TEST_DECL(whTest_Crypto_Xmss);
WH_TEST_DECL(whTest_CryptoEcc256);
WH_TEST_DECL(whTest_CryptoEd25519BufferTooSmall);
WH_TEST_DECL(whTest_CryptoMlDsaBufferTooSmall);
WH_TEST_DECL(whTest_CryptoRsaBufferTooSmall);
WH_TEST_DECL(whTest_CryptoSha256);
WH_TEST_DECL(whTest_KeyWrap);
WH_TEST_DECL(whTest_She);
WH_TEST_DECL(whTest_SheKeywrapInterop);
WH_TEST_DECL(whTest_SheMasterEcuKeyFallback);
WH_TEST_DECL(whTest_SheNoNvm);
WH_TEST_DECL(whTest_SheReqSizeChecking);
WH_TEST_DECL(whTest_SheLoadKeyOversizedSlot);
WH_TEST_DECL(whTest_SheStateGate);
WH_TEST_DECL(whTest_SheTestKeyMgmtRejected);
WH_TEST_DECL(whTest_ShePrngSeedPersistence);
WH_TEST_DECL(whTest_SheSaveReclaim);
WH_TEST_DECL(whTest_SheUidClient);
WH_TEST_DECL(whTest_SheUidCb);
WH_TEST_DECL(whTest_Echo);
WH_TEST_DECL(whTest_NvmDma);
WH_TEST_DECL(whTest_NvmOps);
WH_TEST_DECL(whTest_ServerInfo);
WH_TEST_DECL(whTest_WolfCryptTest);
WH_TEST_DECL(whTest_AuthBadArgs);
WH_TEST_DECL(whTest_AuthLogin);
WH_TEST_DECL(whTest_AuthLogout);
WH_TEST_DECL(whTest_AuthAddUser);
WH_TEST_DECL(whTest_AuthDeleteUser);
WH_TEST_DECL(whTest_AuthUserGet);
WH_TEST_DECL(whTest_AuthSetPermissions);
WH_TEST_DECL(whTest_AuthSetCredentials);
WH_TEST_DECL(whTest_AuthRequestAuthorization);

const whTestCase whTestsMisc[] = {
    {"whTest_CacheHelpers",        whTest_CacheHelpers       },
    {"whTest_ClientDevId",         whTest_ClientDevId        },
    {"whTest_ClientIdBinding",     whTest_ClientIdBinding    },
    {"whTest_Comm",                whTest_Comm               },
    {"whTest_CustomCb",            whTest_CustomCb           },
    {"whTest_Dma",                 whTest_Dma                },
    {"whTest_DmaNonCoherent",      whTest_DmaNonCoherent     },
    {"whTest_CryptoAffinity",      whTest_CryptoAffinity     },
    {"whTest_CryptoAesGcmDmaAad",  whTest_CryptoAesGcmDmaAad },
    {"whTest_KeystoreReqSize",     whTest_KeystoreReqSize    },
    {"whTest_KeyExportPublicDma",  whTest_KeyExportPublicDma },
    {"whTest_MessageNvmTranslate", whTest_MessageNvmTranslate},
    {"whTest_MultiClient",         whTest_MultiClient        },
    {"whTest_PortKey",             whTest_PortKey            },
    {"whTest_PortKeyCrypto",       whTest_PortKeyCrypto      },
    {"whTest_Lock",                whTest_Lock               },
    {"whTest_Log",                 whTest_Log                },
    {"whTest_SheKeywrapInterop",   whTest_SheKeywrapInterop  },
    {"whTest_SheNoNvm",            whTest_SheNoNvm           },
    {"whTest_SheUidCb",            whTest_SheUidCb           },
};
const size_t whTestsMiscCount = ARRAY_SIZE(whTestsMisc);

const whTestCase whTestsServer[] = {
    {"whTest_CertVerify",                  whTest_CertVerify                 },
    {"whTest_CertNvmPolicy",               whTest_CertNvmPolicy              },
    {"whTest_CertReadRejectsServerOnly",   whTest_CertReadRejectsServerOnly  },
    {"whTest_CertEraseCannotReachNonCert", whTest_CertEraseCannotReachNonCert},
    {"whTest_CertPerClientIsolation",      whTest_CertPerClientIsolation     },
    {"whTest_CertVerifyCacheFullChain",    whTest_CertVerifyCacheFullChain   },
    {"whTest_ServerImgMgr",                whTest_ServerImgMgr               },
    {"whTest_CertReadTrusted",             whTest_CertReadTrusted            },
    {"whTest_NvmOptional",                 whTest_NvmOptional                },
    {"whTest_NvmPolicyChecked",            whTest_NvmPolicyChecked           },
    {"whTest_SheMasterEcuKeyFallback",     whTest_SheMasterEcuKeyFallback    },
    {"whTest_SheReqSizeChecking",          whTest_SheReqSizeChecking         },
    {"whTest_SheLoadKeyOversizedSlot",     whTest_SheLoadKeyOversizedSlot    },
    {"whTest_PortKeyServer",               whTest_PortKeyServer              },
    {"whTest_SheStateGate",                whTest_SheStateGate               },
    {"whTest_SheTestKeyMgmtRejected",      whTest_SheTestKeyMgmtRejected     },
    {"whTest_ShePrngSeedPersistence",      whTest_ShePrngSeedPersistence     },
    {"whTest_SheSaveReclaim",              whTest_SheSaveReclaim             },
    {"whTest_CryptoSm4DmaLength",          whTest_CryptoSm4DmaLength         },
};
const size_t whTestsServerCount = ARRAY_SIZE(whTestsServer);

const whTestCase whTestsClient[] = {
    {"whTest_ClientCerts",                 whTest_ClientCerts                },
    {"whTest_Counter",                     whTest_Counter                    },
    {"whTest_Crypto_Aes",                  whTest_Crypto_Aes                 },
    {"whTest_CryptoAesKeyUsagePolicies",   whTest_CryptoAesKeyUsagePolicies  },
    {"whTest_Crypto_Cmac",                 whTest_Crypto_Cmac                },
    {"whTest_Crypto_Curve25519",           whTest_Crypto_Curve25519          },
    {"whTest_Crypto_Ecc",                  whTest_Crypto_Ecc                 },
    {"whTest_Crypto_Ed25519",              whTest_Crypto_Ed25519             },
    {"whTest_Crypto_Hmac",                 whTest_Crypto_Hmac                },
    {"whTest_Crypto_Kdf",                  whTest_Crypto_Kdf                 },
    {"whTest_Crypto_KeyPolicy",            whTest_Crypto_KeyPolicy           },
    {"whTest_Crypto_KeyWrap",              whTest_Crypto_KeyWrap             },
    {"whTest_Crypto_Keystore",             whTest_Crypto_Keystore            },
    {"whTest_Crypto_Lms",                  whTest_Crypto_Lms                 },
    {"whTest_Crypto_MlDsa",                whTest_Crypto_MlDsa               },
    {"whTest_Crypto_MlKem",                whTest_Crypto_MlKem               },
    {"whTest_Crypto_Rng",                  whTest_Crypto_Rng                 },
    {"whTest_Crypto_Rsa",                  whTest_Crypto_Rsa                 },
    {"whTest_Crypto_Sha",                  whTest_Crypto_Sha                 },
    {"whTest_Crypto_Sm2",                  whTest_Crypto_Sm2                 },
    {"whTest_Crypto_Sm4",                  whTest_Crypto_Sm4                 },
    {"whTest_Crypto_Sha3",                 whTest_Crypto_Sha3                },
    {"whTest_Crypto_Shake",                whTest_Crypto_Shake               },
    {"whTest_Crypto_SlhDsa",               whTest_Crypto_SlhDsa              },
    {"whTest_Crypto_WcId",                 whTest_Crypto_WcId                },
    {"whTest_Crypto_Xmss",                 whTest_Crypto_Xmss                },
    {"whTest_CryptoEcc256",                whTest_CryptoEcc256               },
    {"whTest_CryptoEd25519BufferTooSmall", whTest_CryptoEd25519BufferTooSmall},
    {"whTest_CryptoMlDsaBufferTooSmall",   whTest_CryptoMlDsaBufferTooSmall  },
    {"whTest_CryptoRsaBufferTooSmall",     whTest_CryptoRsaBufferTooSmall    },
    {"whTest_CryptoSha256",                whTest_CryptoSha256               },
    {"whTest_KeyWrap",                     whTest_KeyWrap                    },
    {"whTest_She",                         whTest_She                        },
    {"whTest_SheUidClient",                whTest_SheUidClient               },
    {"whTest_Echo",                        whTest_Echo                       },
    {"whTest_NvmDma",                      whTest_NvmDma                     },
    {"whTest_NvmOps",                      whTest_NvmOps                     },
    {"whTest_ServerInfo",                  whTest_ServerInfo                 },
    {"whTest_WolfCryptTest",               whTest_WolfCryptTest              },
    {"whTest_AuthBadArgs",                 whTest_AuthBadArgs                },
    {"whTest_AuthLogin",                   whTest_AuthLogin                  },
    {"whTest_AuthLogout",                  whTest_AuthLogout                 },
    {"whTest_AuthAddUser",                 whTest_AuthAddUser                },
    {"whTest_AuthDeleteUser",              whTest_AuthDeleteUser             },
    {"whTest_AuthUserGet",                 whTest_AuthUserGet                },
    {"whTest_AuthSetPermissions",          whTest_AuthSetPermissions         },
    {"whTest_AuthSetCredentials",          whTest_AuthSetCredentials         },
    {"whTest_AuthRequestAuthorization",    whTest_AuthRequestAuthorization   },
};
const size_t whTestsClientCount = ARRAY_SIZE(whTestsClient);
