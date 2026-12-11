/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#ifndef LIBSPDM_MACRO_CHECK_H
#define LIBSPDM_MACRO_CHECK_H

#define LIBSPDM_ASYM_ALGO_SUPPORT \
    ((LIBSPDM_RSA_SSA_SUPPORT) || (LIBSPDM_RSA_PSS_SUPPORT) || (LIBSPDM_ECDSA_SUPPORT) || \
     (LIBSPDM_SM2_DSA_SUPPORT) || (LIBSPDM_EDDSA_SUPPORT))

#define LIBSPDM_DHE_ALGO_SUPPORT \
    ((LIBSPDM_FFDHE_SUPPORT) || (LIBSPDM_ECDHE_SUPPORT) || (LIBSPDM_SM2_KEY_EXCHANGE_SUPPORT))

#define LIBSPDM_AEAD_ALGO_SUPPORT \
    ((LIBSPDM_AEAD_GCM_SUPPORT) || (LIBSPDM_AEAD_CHACHA20_POLY1305_SUPPORT) || \
     (LIBSPDM_AEAD_SM4_SUPPORT))

#define LIBSPDM_HASH_ALGO_SUPPORT \
    ((LIBSPDM_SHA2_SUPPORT) || (LIBSPDM_SHA3_SUPPORT) || \
     (LIBSPDM_SM3_SUPPORT))

#define LIBSPDM_PQC_ASYM_ALGO_SUPPORT \
    ((LIBSPDM_ML_DSA_SUPPORT) || (LIBSPDM_SLH_DSA_SUPPORT))

#define LIBSPDM_KEM_ALGO_SUPPORT (LIBSPDM_ML_KEM_SUPPORT)

#if LIBSPDM_FIPS_MODE
#define LIBSPDM_FIPS_ASYM_ALGO_SUPPORT \
    ((LIBSPDM_RSA_SSA_SUPPORT) || (LIBSPDM_RSA_PSS_SUPPORT) || (LIBSPDM_ECDSA_SUPPORT) || \
     (LIBSPDM_EDDSA_SUPPORT))

#define LIBSPDM_FIPS_DHE_ALGO_SUPPORT \
    ((LIBSPDM_FFDHE_SUPPORT) || (LIBSPDM_ECDHE_SUPPORT))

#define LIBSPDM_FIPS_AEAD_ALGO_SUPPORT (LIBSPDM_AEAD_GCM_SUPPORT)

#define LIBSPDM_FIPS_HASH_ALGO_SUPPORT \
    ((LIBSPDM_SHA2_SUPPORT) || (LIBSPDM_SHA3_SUPPORT))

#define LIBSPDM_FIPS_PQC_ASYM_ALGO_SUPPORT (LIBSPDM_ML_DSA_SUPPORT)

#define LIBSPDM_FIPS_KEM_ALGO_SUPPORT (LIBSPDM_ML_KEM_SUPPORT)
#endif /*LIBSPDM_FIPS_MODE*/

#if ((LIBSPDM_ML_KEM_SUPPORT) || (LIBSPDM_DHE_ALGO_SUPPORT)) && \
    !(LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP)
    #error KEM/DHE support requires KEY_EX_CAP capability.
#endif

#if ((LIBSPDM_ASYM_ALGO_SUPPORT) || (LIBSPDM_ML_DSA_SUPPORT) || (LIBSPDM_SLH_DSA_SUPPORT)) && \
    !((LIBSPDM_ENABLE_CAPABILITY_CERT_CAP) || (LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP) || \
    (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP))
    #error Asymmetric signature support requires CERT_CAP, CHAL_CAP, or KEY_EX_CAP.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && !(LIBSPDM_ASYM_ALGO_SUPPORT || LIBSPDM_PQC_ASYM_ALGO_SUPPORT)
    #error If KEY_EX_CAP is enabled then at least one base asymmetric or PQC asymmetric algorithm must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP) && !(LIBSPDM_ASYM_ALGO_SUPPORT || LIBSPDM_PQC_ASYM_ALGO_SUPPORT)
    #error If CERT_CAP is enabled then at least one base asymmetric or PQC asymmetric algorithm must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP) && !(LIBSPDM_ASYM_ALGO_SUPPORT || LIBSPDM_PQC_ASYM_ALGO_SUPPORT)
    #error If CHAL_CAP is enabled then at least one base asymmetric or PQC asymmetric algorithm must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && !(LIBSPDM_DHE_ALGO_SUPPORT || LIBSPDM_KEM_ALGO_SUPPORT)
    #error If KEY_EX_CAP is enabled then at least one DHE or KEM algorithm must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && !LIBSPDM_AEAD_ALGO_SUPPORT
    #error If KEY_EX_CAP is enabled then at least one AEAD algorithm must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) && !LIBSPDM_AEAD_ALGO_SUPPORT
    #error If PSK_CAP is enabled then at least one AEAD algorithm must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP) && !LIBSPDM_HASH_ALGO_SUPPORT
    #error If CERT_CAP is enabled then at least one HASH algorithm must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP) && !LIBSPDM_HASH_ALGO_SUPPORT
    #error If CHAL_CAP is enabled then at least one HASH algorithm must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && !LIBSPDM_HASH_ALGO_SUPPORT
    #error If KEY_EX_CAP is enabled then at least one HASH algorithm must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) && !LIBSPDM_HASH_ALGO_SUPPORT
    #error If PSK_CAP is enabled then at least one HASH algorithm must also be enabled.
#endif

#if !(LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP)
    #error If SET_KEY_PAIR_INFO_CAP is enabled then GET_KEY_PAIR_INFO_CAP must also be enabled.
#endif

#if (LIBSPDM_EVENT_RECIPIENT_SUPPORT) && !(LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP)
/* This restriction may be removed or altered in a future version of libspdm. */
    #error If endpoint is an event recipient then ENCAP_CAP must also be enabled.
#endif

/* HEARTBEAT and the event messages are only allowed in a session. */
#if (LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP) && \
    !((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))
    #error If HBEAT_CAP is enabled then KEY_EX_CAP or PSK_CAP must also be enabled.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP) && \
    !((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))
    #error If EVENT_CAP is enabled then KEY_EX_CAP or PSK_CAP must also be enabled.
#endif

#if (LIBSPDM_EVENT_RECIPIENT_SUPPORT) && \
    !((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))
    #error If endpoint is an event recipient then KEY_EX_CAP or PSK_CAP must also be enabled.
#endif

#if (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT) && !(LIBSPDM_CERT_PARSE_SUPPORT)
    #error If SEND_GET_CERTIFICATE_SUPPORT is enabled then CERT_PARSE_SUPPORT must also be enabled.
#endif

#if ((LIBSPDM_MAX_VERSION_COUNT) == 0) || ((LIBSPDM_MAX_VERSION_COUNT) > 255)
    #error LIBSPDM_MAX_VERSION_COUNT must be between 1 and 255 inclusive.
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
#if (LIBSPDM_MAX_SESSION_COUNT) > 65535
    #error LIBSPDM_MAX_SESSION_COUNT must be less than 65536.
#endif
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

#if LIBSPDM_FIPS_MODE
#if (LIBSPDM_ASYM_ALGO_SUPPORT) && !LIBSPDM_FIPS_ASYM_ALGO_SUPPORT
    #error ASYM algo is cleared after FIPS enforcement.
#endif

#if (LIBSPDM_DHE_ALGO_SUPPORT) && !LIBSPDM_FIPS_DHE_ALGO_SUPPORT
    #error DHE algo is cleared after FIPS enforcement.
#endif

#if (LIBSPDM_AEAD_ALGO_SUPPORT) && !LIBSPDM_FIPS_AEAD_ALGO_SUPPORT
    #error AEAD algo is cleared after FIPS enforcement.
#endif

#if (LIBSPDM_HASH_ALGO_SUPPORT) && !LIBSPDM_FIPS_HASH_ALGO_SUPPORT
    #error HASH algo is cleared after FIPS enforcement.
#endif

#if (LIBSPDM_PQC_ASYM_ALGO_SUPPORT) && !LIBSPDM_FIPS_PQC_ASYM_ALGO_SUPPORT
    #error PQC ASYM algo is cleared after FIPS enforcement.
#endif

#if (LIBSPDM_KEM_ALGO_SUPPORT) && !LIBSPDM_FIPS_KEM_ALGO_SUPPORT
    #error KEM algo is cleared after FIPS enforcement.
#endif
#endif /*LIBSPDM_FIPS_MODE*/

#undef LIBSPDM_ASYM_ALGO_SUPPORT
#undef LIBSPDM_DHE_ALGO_SUPPORT
#undef LIBSPDM_AEAD_ALGO_SUPPORT
#undef LIBSPDM_HASH_ALGO_SUPPORT
#undef LIBSPDM_PQC_ASYM_ALGO_SUPPORT
#undef LIBSPDM_KEM_ALGO_SUPPORT

#if LIBSPDM_FIPS_MODE
#undef LIBSPDM_FIPS_ASYM_ALGO_SUPPORT
#undef LIBSPDM_FIPS_DHE_ALGO_SUPPORT
#undef LIBSPDM_FIPS_AEAD_ALGO_SUPPORT
#undef LIBSPDM_FIPS_HASH_ALGO_SUPPORT
#undef LIBSPDM_FIPS_PQC_ASYM_ALGO_SUPPORT
#undef LIBSPDM_FIPS_KEM_ALGO_SUPPORT
#endif /*LIBSPDM_FIPS_MODE*/

#endif /* LIBSPDM_MACRO_CHECK_H */
