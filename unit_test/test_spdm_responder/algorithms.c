/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#pragma pack(1)
typedef struct {
    spdm_negotiate_algorithms_request_t spdm_request_version10;
    spdm_negotiate_algorithms_common_struct_table_t struct_table[4];
} libspdm_negotiate_algorithms_request_spdm11_t;

typedef struct {
    spdm_negotiate_algorithms_request_t spdm_request_version10;
    spdm_negotiate_algorithms_common_struct_table_t struct_table[5];
} libspdm_negotiate_algorithms_request_spdm11_more_algo_t;

typedef struct {
    spdm_negotiate_algorithms_request_t spdm_request_version10;
    uint32_t extra[21];
    spdm_negotiate_algorithms_common_struct_table_t struct_table[4];
} libspdm_negotiate_algorithms_request_spdm11_oversized_t;

typedef struct {
    spdm_negotiate_algorithms_request_t spdm_request_version10;
    spdm_negotiate_algorithms_common_struct_table_t struct_table[12];
} libspdm_negotiate_algorithms_request_spdm11_multiple_tables_t;

typedef struct {
    spdm_negotiate_algorithms_request_t spdm_request_version10;
    spdm_negotiate_algorithms_common_struct_table_t struct_table[4];
} libspdm_negotiate_algorithms_request_spdm12_t;

typedef struct {
    spdm_negotiate_algorithms_request_t spdm_request_version10;
    spdm_negotiate_algorithms_common_struct_table_t struct_table[5];
} libspdm_negotiate_algorithms_request_spdm12_more_algo_t;

typedef struct {
    spdm_negotiate_algorithms_request_t spdm_request_version10;
    spdm_negotiate_algorithms_common_struct_table_t struct_table[6];
} libspdm_negotiate_algorithms_request_spdm14_t;

typedef struct {
    spdm_message_header_t header;
    uint16_t length;
    uint8_t measurement_specification_sel;
    uint8_t reserved;
    uint32_t measurement_hash_algo;
    uint32_t base_asym_sel;
    uint32_t base_hash_sel;
    uint8_t reserved2[12];
    uint8_t ext_asym_sel_count;
    uint8_t ext_hash_sel_count;
    uint16_t reserved3;
    spdm_negotiate_algorithms_common_struct_table_t struct_table[4];
} libspdm_algorithms_response_mine_t;

typedef struct {
    spdm_message_header_t header;
    uint16_t length;
    uint8_t measurement_specification_sel;
    uint8_t other_params_selection;
    uint32_t measurement_hash_algo;
    uint32_t base_asym_sel;
    uint32_t base_hash_sel;
    uint32_t pqc_asym_sel;
    uint8_t reserved2[7];
    uint8_t mel_specification_sel;
    uint8_t ext_asym_sel_count;
    uint8_t ext_hash_sel_count;
    uint16_t reserved3;
    spdm_negotiate_algorithms_common_struct_table_t struct_table[6];
} libspdm_algorithms_response_spdm14_t;
#pragma pack()

#if LIBSPDM_ML_DSA_44_SUPPORT
#define LIBSPDM_TEST_PQC_ASYM_ALGO_1 SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44
#elif LIBSPDM_ML_DSA_65_SUPPORT
#define LIBSPDM_TEST_PQC_ASYM_ALGO_1 SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65
#else
#define LIBSPDM_TEST_PQC_ASYM_ALGO_1 SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87
#endif

#if LIBSPDM_ML_DSA_65_SUPPORT
#define LIBSPDM_TEST_PQC_ASYM_ALGO_2 SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65
#elif LIBSPDM_ML_DSA_87_SUPPORT
#define LIBSPDM_TEST_PQC_ASYM_ALGO_2 SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87
#else
#define LIBSPDM_TEST_PQC_ASYM_ALGO_2 SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44
#endif

#if LIBSPDM_ML_KEM_512_SUPPORT
#define LIBSPDM_TEST_KEM_ALGO_1 SPDM_ALGORITHMS_KEM_ALG_ML_KEM_512
#elif LIBSPDM_ML_KEM_768_SUPPORT
#define LIBSPDM_TEST_KEM_ALGO_1 SPDM_ALGORITHMS_KEM_ALG_ML_KEM_768
#else
#define LIBSPDM_TEST_KEM_ALGO_1 SPDM_ALGORITHMS_KEM_ALG_ML_KEM_1024
#endif

static spdm_negotiate_algorithms_request_t m_libspdm_negotiate_algorithms_request1 = {
    { SPDM_MESSAGE_VERSION_10, SPDM_NEGOTIATE_ALGORITHMS, 0, 0 },
    sizeof(spdm_negotiate_algorithms_request_t),
    SPDM_MEASUREMENT_SPECIFICATION_DMTF,
};
static size_t m_libspdm_negotiate_algorithms_request1_size =
    sizeof(m_libspdm_negotiate_algorithms_request1);

static spdm_negotiate_algorithms_request_t m_libspdm_negotiate_algorithms_request2 = {
    { SPDM_MESSAGE_VERSION_10, SPDM_NEGOTIATE_ALGORITHMS, 0, 0 },
    sizeof(spdm_negotiate_algorithms_request_t),
    SPDM_MEASUREMENT_SPECIFICATION_DMTF,
};
static size_t m_libspdm_negotiate_algorithms_request2_size = sizeof(spdm_message_header_t);

static libspdm_negotiate_algorithms_request_spdm11_t m_libspdm_negotiate_algorithm_request3 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
static size_t m_libspdm_negotiate_algorithm_request3_size = sizeof(m_libspdm_negotiate_algorithm_request3);
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */

static libspdm_negotiate_algorithms_request_spdm11_t m_libspdm_negotiate_algorithm_request4 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request4_size = sizeof(m_libspdm_negotiate_algorithm_request4);

static libspdm_negotiate_algorithms_request_spdm11_t m_libspdm_negotiate_algorithm_request5 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request5_size = sizeof(m_libspdm_negotiate_algorithm_request5);

static libspdm_negotiate_algorithms_request_spdm11_t m_libspdm_negotiate_algorithm_request6 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_521_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request6_size = sizeof(m_libspdm_negotiate_algorithm_request6);

static libspdm_negotiate_algorithms_request_spdm11_t m_libspdm_negotiate_algorithm_request7 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_CHACHA20_POLY1305
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request7_size = sizeof(m_libspdm_negotiate_algorithm_request7);

static libspdm_negotiate_algorithms_request_spdm11_t m_libspdm_negotiate_algorithm_request8 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request8_size = sizeof(m_libspdm_negotiate_algorithm_request8);

static libspdm_negotiate_algorithms_request_spdm11_t m_libspdm_negotiate_algorithm_request9 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            0x00000020
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request9_size = sizeof(m_libspdm_negotiate_algorithm_request9);

static spdm_negotiate_algorithms_request_t m_libspdm_negotiate_algorithm_request10 = {
    {
        SPDM_MESSAGE_VERSION_10,
        SPDM_NEGOTIATE_ALGORITHMS,
        0,
        0
    },
    0x44,
    SPDM_MEASUREMENT_SPECIFICATION_DMTF,
};
static size_t m_libspdm_negotiate_algorithm_request10_size = 0x44;

static libspdm_negotiate_algorithms_request_spdm11_oversized_t m_libspdm_negotiate_algorithm_request11 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_oversized_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {0},
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request11_size =
    sizeof(m_libspdm_negotiate_algorithm_request11);

static libspdm_negotiate_algorithms_request_spdm11_multiple_tables_t
    m_libspdm_negotiate_algorithm_request12 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            12,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_multiple_tables_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_128_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_3072
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_CHACHA20_POLY1305
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request12_size =
    sizeof(m_libspdm_negotiate_algorithm_request12);

static libspdm_negotiate_algorithms_request_spdm11_t
    m_libspdm_negotiate_algorithm_request13 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            3,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t)-
        sizeof(spdm_negotiate_algorithms_common_struct_table_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request13_size =
    sizeof(m_libspdm_negotiate_algorithm_request13)-
    sizeof( spdm_negotiate_algorithms_common_struct_table_t);

static libspdm_negotiate_algorithms_request_spdm11_more_algo_t
    m_libspdm_negotiate_algorithm_request14 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            5,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_more_algo_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_FFDHE_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_128_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_PQC_ASYM_ALG,
            0x20,
            0
        },
    }
};
static size_t m_libspdm_negotiate_algorithm_request14_size =
    sizeof(m_libspdm_negotiate_algorithm_request14);

static libspdm_negotiate_algorithms_request_spdm11_t
    m_libspdm_negotiate_algorithm_request15 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            12,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            1,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request15_size =
    sizeof(m_libspdm_negotiate_algorithm_request15);

static libspdm_negotiate_algorithms_request_spdm11_t m_libspdm_negotiate_algorithm_request16 = {
    {
        {
            SPDM_MESSAGE_VERSION_11,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1 |
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_SHA512_SUPPORT) && \
    (LIBSPDM_ECDSA_P521_SUPPORT) && (LIBSPDM_ECDHE_P384_SUPPORT)
static size_t m_libspdm_negotiate_algorithm_request16_size =
    sizeof(m_libspdm_negotiate_algorithm_request16);
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (..) */

static libspdm_negotiate_algorithms_request_spdm12_t
    m_libspdm_negotiate_algorithm_request17 = {
    {
        {
            SPDM_MESSAGE_VERSION_12,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm12_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
static size_t m_libspdm_negotiate_algorithm_request17_size =
    sizeof(m_libspdm_negotiate_algorithm_request17);
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */

static libspdm_negotiate_algorithms_request_spdm12_t
    m_libspdm_negotiate_algorithm_request18 = {
    {
        {
            SPDM_MESSAGE_VERSION_12,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm12_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
        /* Illegal OpaqueDataFmt. */
        0x04,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
static size_t m_libspdm_negotiate_algorithm_request18_size =
    sizeof(m_libspdm_negotiate_algorithm_request18);
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */

static libspdm_negotiate_algorithms_request_spdm11_t m_libspdm_negotiate_algorithm_request24 = {
    {
        {
            SPDM_MESSAGE_VERSION_12,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm11_t),
        0, /* SPDM_MEASUREMENT_SPECIFICATION_DMTF */
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
static size_t m_libspdm_negotiate_algorithm_request24_size =
    sizeof(m_libspdm_negotiate_algorithm_request24);
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */

static libspdm_negotiate_algorithms_request_spdm12_t
    m_libspdm_negotiate_algorithm_request25 = {
    {
        {
            SPDM_MESSAGE_VERSION_12,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm12_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request25_size =
    sizeof(m_libspdm_negotiate_algorithm_request25);

static libspdm_negotiate_algorithms_request_spdm12_t
    m_libspdm_negotiate_algorithm_request26 = {
    {
        {
            SPDM_MESSAGE_VERSION_12,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm12_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request26_size =
    sizeof(m_libspdm_negotiate_algorithm_request26);

static libspdm_negotiate_algorithms_request_spdm12_more_algo_t
    m_libspdm_negotiate_algorithm_request27 = {
    {
        {
            SPDM_MESSAGE_VERSION_12,
            SPDM_NEGOTIATE_ALGORITHMS,
            5,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm12_more_algo_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE - 1,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        },
    }
};
static size_t m_libspdm_negotiate_algorithm_request27_size =
    sizeof(m_libspdm_negotiate_algorithm_request27);

static libspdm_negotiate_algorithms_request_spdm12_more_algo_t
    m_libspdm_negotiate_algorithm_request28 = {
    {
        {
            SPDM_MESSAGE_VERSION_12,
            SPDM_NEGOTIATE_ALGORITHMS,
            5,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm12_more_algo_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE + 1,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request28_size =
    sizeof(m_libspdm_negotiate_algorithm_request28);

static libspdm_negotiate_algorithms_request_spdm12_t
    m_libspdm_negotiate_algorithm_request29 = {
    {
        {
            SPDM_MESSAGE_VERSION_12,
            SPDM_NEGOTIATE_ALGORITHMS,
            4,
            0
        },
        sizeof(libspdm_negotiate_algorithms_request_spdm12_t),
        SPDM_MEASUREMENT_SPECIFICATION_DMTF,
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
    },
    {
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE,
            0x20,
            SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD,
            0x20,
            /* No supported AlgTypes */
            0x00
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG,
            0x20,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048
        },
        {
            SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE,
            0x20,
            SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM
        }
    }
};
static size_t m_libspdm_negotiate_algorithm_request29_size =
    sizeof(m_libspdm_negotiate_algorithm_request29);

static spdm_negotiate_algorithms_request_t m_libspdm_negotiate_algorithms_request30 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_NEGOTIATE_ALGORITHMS, 0, 0 },
    sizeof(spdm_negotiate_algorithms_request_t),
    SPDM_MEASUREMENT_SPECIFICATION_DMTF,
    SPDM_ALGORITHMS_MULTI_KEY_CONN,
};
static size_t m_libspdm_negotiate_algorithms_request30_size =
    sizeof(m_libspdm_negotiate_algorithms_request30);

static void rsp_algorithms_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request1_size,
        &m_libspdm_negotiate_algorithms_request1, &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_algorithms_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
}

static void rsp_algorithms_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request2_size,
        &m_libspdm_negotiate_algorithms_request2, &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

static void rsp_algorithms_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_BUSY;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request1_size,
        &m_libspdm_negotiate_algorithms_request1, &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_BUSY);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_BUSY);
}

static void rsp_algorithms_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NEED_RESYNC;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request1_size,
        &m_libspdm_negotiate_algorithms_request1, &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_REQUEST_RESYNCH);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NEED_RESYNC);
}

static void rsp_algorithms_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NOT_STARTED;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request1_size,
        &m_libspdm_negotiate_algorithms_request1, &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 7: SPDM 1.1 NEGOTIATE_ALGORITHMS when both sides set KEY_EX_CAP, ENCRYPT_CAP, MAC_CAP,
 * MUT_AUTH_CAP and PSK_CAP.
 * Expected behavior: ALGORITHMS selects the local DHE group, AEAD, ReqBaseAsymAlg and key schedule.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is disabled, as the case negotiates a DHE group.
 **/
static void rsp_algorithms_case7(void **state) {
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_algorithms_response_mine_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request3_size,
                                              &m_libspdm_negotiate_algorithm_request3,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size,
                      sizeof(spdm_algorithms_response_t)+4*
                      sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal (spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_11);

    assert_int_equal (spdm_response->struct_table[0].alg_supported,
                      spdm_context->local_context.algorithm.dhe_named_group);
    assert_int_equal (spdm_response->struct_table[1].alg_supported,
                      spdm_context->local_context.algorithm.aead_cipher_suite);
    assert_int_equal (spdm_response->struct_table[2].alg_supported,
                      spdm_context->local_context.algorithm.req_base_asym_alg);
    assert_int_equal (spdm_response->struct_table[3].alg_supported,
                      spdm_context->local_context.algorithm.key_schedule);
#else
    skip();
#endif
}

static void rsp_algorithms_case8(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request4_size,
                                              &m_libspdm_negotiate_algorithm_request4,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case9(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request5_size,
                                              &m_libspdm_negotiate_algorithm_request5,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case10(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request6_size,
                                              &m_libspdm_negotiate_algorithm_request6,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case11(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request7_size,
                                              &m_libspdm_negotiate_algorithm_request7,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case12(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request8_size,
                                              &m_libspdm_negotiate_algorithm_request8,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case13(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xD;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request9_size,
                                              &m_libspdm_negotiate_algorithm_request9,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case14(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xE;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    libspdm_reset_message_a(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request10_size,
                                              &m_libspdm_negotiate_algorithm_request10,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case15(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xF;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request11_size,
                                              &m_libspdm_negotiate_algorithm_request11,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case16(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_algorithms_response_mine_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x10;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request12_size,
                                              &m_libspdm_negotiate_algorithm_request12,
                                              &response_size,
                                              response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

static void rsp_algorithms_case17(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_algorithms_response_mine_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x11;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    /* GET_VERSION clears the negotiated algorithms, so start from none rather than
     * from whatever an earlier test case left behind. */
    libspdm_zero_mem(&spdm_context->connection_info.algorithm,
                     sizeof(spdm_context->connection_info.algorithm));

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request13_size,
                                              &m_libspdm_negotiate_algorithm_request13,
                                              &response_size,
                                              response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

static void rsp_algorithms_case18(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_algorithms_response_mine_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x12;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request14_size,
                                              &m_libspdm_negotiate_algorithm_request14,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case19(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_algorithms_response_mine_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x13;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request15_size,
                                              &m_libspdm_negotiate_algorithm_request15,
                                              &response_size,
                                              response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 20: both the Requester and the Responder support several algorithms of each kind.
 * Expected behavior: ALGORITHMS selects the strongest common ones: SHA-512, ECDSA P-521 and
 * secp384r1.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP, LIBSPDM_SHA512_SUPPORT,
 * LIBSPDM_ECDSA_P521_SUPPORT or LIBSPDM_ECDHE_P384_SUPPORT is disabled, as the case checks for
 * those selections.
 **/
static void rsp_algorithms_case20(void **state) {
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_SHA512_SUPPORT) && \
    (LIBSPDM_ECDSA_P521_SUPPORT) && (LIBSPDM_ECDHE_P384_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_algorithms_response_mine_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x14;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_512 |
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    spdm_context->local_context.algorithm.base_asym_algo =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521 |
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384 |
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048;
    spdm_context->local_context.algorithm.dhe_named_group =
        SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_521_R1 |
        SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1 |
        SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request16_size,
                                              &m_libspdm_negotiate_algorithm_request16,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size,
                      sizeof(spdm_algorithms_response_t)+4*
                      sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal (spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_11);

    assert_int_equal (spdm_response->base_hash_sel, SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_512);
    assert_int_equal (spdm_response->base_hash_sel,
                      spdm_context->connection_info.algorithm.base_hash_algo);

    assert_int_equal (spdm_response->base_asym_sel,
                      SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521);
    assert_int_equal (spdm_response->base_asym_sel,
                      spdm_context->connection_info.algorithm.base_asym_algo);

    assert_int_equal (spdm_response->struct_table[0].alg_supported,
                      SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1);
    assert_int_equal (spdm_response->struct_table[0].alg_supported,
                      spdm_context->connection_info.algorithm.dhe_named_group);

    assert_int_equal (spdm_response->struct_table[1].alg_supported,
                      spdm_context->connection_info.algorithm.aead_cipher_suite);
    assert_int_equal (spdm_response->struct_table[2].alg_supported,
                      spdm_context->connection_info.algorithm.req_base_asym_alg);
    assert_int_equal (spdm_response->struct_table[3].alg_supported,
                      spdm_context->connection_info.algorithm.key_schedule);
#else
    skip();
#endif
}

/**
 * Test 21: as test 7, with message A already holding data.
 * Expected behavior: ALGORITHMS selects the local DHE group, AEAD, ReqBaseAsymAlg and key schedule,
 * and the request and response are appended to message A.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is disabled, as the case negotiates a DHE group.
 **/
static void rsp_algorithms_case21(void **state) {
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_algorithms_response_mine_t *spdm_response;
    size_t arbitrary_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x15;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    /*filling A with arbitrary data*/
    arbitrary_size = 10;
    libspdm_set_mem(spdm_context->transcript.message_a.buffer, arbitrary_size, (uint8_t) 0xFF);
    spdm_context->transcript.message_a.buffer_size = arbitrary_size;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context,
        m_libspdm_negotiate_algorithm_request3_size, &m_libspdm_negotiate_algorithm_request3,
        &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_algorithms_response_t) +
                     4*sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_11);

    assert_int_equal(spdm_response->struct_table[0].alg_supported,
                     spdm_context->local_context.algorithm.dhe_named_group);
    assert_int_equal(spdm_response->struct_table[1].alg_supported,
                     spdm_context->local_context.algorithm.aead_cipher_suite);
    assert_int_equal(spdm_response->struct_table[2].alg_supported,
                     spdm_context->local_context.algorithm.req_base_asym_alg);
    assert_int_equal(spdm_response->struct_table[3].alg_supported,
                     spdm_context->local_context.algorithm.key_schedule);

    assert_int_equal(spdm_context->transcript.message_a.buffer_size,
                     arbitrary_size + m_libspdm_negotiate_algorithm_request3_size + response_size);
    assert_memory_equal(spdm_context->transcript.message_a.buffer + arbitrary_size,
                        &m_libspdm_negotiate_algorithm_request3,
                        m_libspdm_negotiate_algorithm_request3_size);
    assert_memory_equal(spdm_context->transcript.message_a.buffer + arbitrary_size +
                        m_libspdm_negotiate_algorithm_request3_size, response, response_size);
#else
    skip();
#endif
}

/**
 * Test 22: SPDM 1.2 NEGOTIATE_ALGORITHMS when both sides set KEY_EX_CAP, ENCRYPT_CAP, MAC_CAP,
 * MUT_AUTH_CAP and PSK_CAP.
 * Expected behavior: ALGORITHMS carries four algorithm structures with the local DHE group, AEAD,
 * ReqBaseAsymAlg and key schedule.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is disabled, as the case negotiates a DHE group.
 **/
static void rsp_algorithms_case22(void **state)
{
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_algorithms_response_mine_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x16;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    /* spdm_context->connection_info.algorithm.other_params_support = SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1; */
    libspdm_reset_message_a(spdm_context);
    spdm_context->local_context.capability.flags = 0;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request17_size,
                                              &m_libspdm_negotiate_algorithm_request17,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size,
                      sizeof(spdm_algorithms_response_t)+4*
                      sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->header.param1, 4);
    assert_int_equal (spdm_response->struct_table[0].alg_supported,
                      spdm_context->local_context.algorithm.dhe_named_group);
    assert_int_equal (spdm_response->struct_table[1].alg_supported,
                      spdm_context->local_context.algorithm.aead_cipher_suite);
    assert_int_equal (spdm_response->struct_table[2].alg_supported,
                      spdm_context->local_context.algorithm.req_base_asym_alg);
    assert_int_equal (spdm_response->struct_table[3].alg_supported,
                      spdm_context->local_context.algorithm.key_schedule);
#else
    skip();
#endif
}

/**
 * Test 23: SPDM 1.2 NEGOTIATE_ALGORITHMS selecting the opaque data format, with KEY_EX_CAP,
 * ENCRYPT_CAP, MAC_CAP, MUT_AUTH_CAP and PSK_CAP set on both sides.
 * Expected behavior: ALGORITHMS selects OpaqueDataFmt1 when it is supported, ignores
 * MULTI_KEY_CONN in SPDM 1.2, and prefers OpaqueDataFmt1 when both formats are offered.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is disabled, as the case negotiates a DHE group.
 **/
static void rsp_algorithms_case23(void **state)
{
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x17;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    libspdm_reset_message_a(spdm_context);
    spdm_context->local_context.capability.flags = 0;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    /* Sub Case 1: other_params_support set OpaqueDataFmt1 */
    m_libspdm_negotiate_algorithm_request18.spdm_request_version10.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    spdm_context->local_context.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request18_size,
                                              &m_libspdm_negotiate_algorithm_request18,
                                              &response_size,
                                              response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_algorithms_response_t) + 4*
                     sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->other_params_selection, SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1);
    assert_int_equal(spdm_context->connection_info.algorithm.other_params_support,
                     SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1);

    /* Sub Case 2: Populate reserved field for version 1.2.
     * Field values marked as Reserved shall be written as zero (0). */
    spdm_context->local_context.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1 |
        SPDM_ALGORITHMS_MULTI_KEY_CONN;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request18_size,
                                              &m_libspdm_negotiate_algorithm_request18,
                                              &response_size,
                                              response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_algorithms_response_t) + 4*
                     sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->other_params_selection, SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1);
    assert_int_equal(spdm_context->connection_info.algorithm.other_params_support,
                     SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1);

    /* Sub Case 3: OpaqueDataFmt. Supports both SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_0 and
     * SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1. */
    m_libspdm_negotiate_algorithm_request18.spdm_request_version10.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_0 |
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    spdm_context->local_context.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_0 |
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request18_size,
                                              &m_libspdm_negotiate_algorithm_request18,
                                              &response_size,
                                              response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_algorithms_response_t) + 4*
                     sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->other_params_selection, SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1);
    assert_int_equal(spdm_context->connection_info.algorithm.other_params_support,
                     SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1);
#else
    skip();
#endif
}

/**
 * Test 24: the Responder sets MEAS_CAP_SIG but the Requester's NEGOTIATE_ALGORITHMS offers no
 * measurement specification.
 * Expected behavior: ALGORITHMS selects no measurement specification and no measurement hash.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP is disabled, as it also negotiates a DHE group.
 **/
static void rsp_algorithms_case24(void **state)
{
#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x18;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_a(spdm_context);
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request24_size,
                                              &m_libspdm_negotiate_algorithm_request24,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_algorithms_response_t) +
                     4*sizeof(spdm_negotiate_algorithms_common_struct_table_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->measurement_hash_algo, 0);
    assert_int_equal(spdm_response->measurement_specification_sel, 0);
#else
    skip();
#endif
}

static void rsp_algorithms_case25(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x19;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_a(spdm_context);
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request25_size,
                                              &m_libspdm_negotiate_algorithm_request25,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case26(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1A;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_a(spdm_context);
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request26_size,
                                              &m_libspdm_negotiate_algorithm_request26,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case27(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1B;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_a(spdm_context);
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request27_size,
                                              &m_libspdm_negotiate_algorithm_request27,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case28(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1C;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_a(spdm_context);
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request28_size,
                                              &m_libspdm_negotiate_algorithm_request28,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

static void rsp_algorithms_case29(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1C;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    libspdm_reset_message_a(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms (spdm_context,
                                              m_libspdm_negotiate_algorithm_request29_size,
                                              &m_libspdm_negotiate_algorithm_request29,
                                              &response_size,
                                              response);
    assert_int_equal (status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal (spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal (spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal (spdm_response->header.param2, 0);
}

/**
 * Test 30: MULTI_KEY_CONN_REQ and MULTI_KEY_CONN_RSP value calculation
 * +---------------+--------------------------+--------------------+
 * | MULTI_KEY_CAP | RequesterMultiKeyConnSel | MULTI_KEY_CONN_REQ |
 * +---------------+--------------------------+--------------------+
 * | 00b           | 0                        | false              |
 *  ----------------------------------------------------------------
 * | 00b           | 1                        | invalid            |
 *  ----------------------------------------------------------------
 * | 01b           | 0                        | invalid            |
 *  ----------------------------------------------------------------
 * | 01b           | 1                        | true               |
 *  ----------------------------------------------------------------
 * | 10b           | 0                        | false              |
 *  ----------------------------------------------------------------
 * | 10b           | 1                        | true               |
 * +---------------+--------------------------+--------------------+
 * | MULTI_KEY_CAP | ResponderMultiKeyConn    | MULTI_KEY_CONN_RSP |
 * +---------------+--------------------------+--------------------+
 * | 00b           | 0                        | false              |
 *  ----------------------------------------------------------------
 * | 00b           | 1                        | invalid            |
 *  ----------------------------------------------------------------
 * | 01b           | 0                        | invalid            |
 *  ----------------------------------------------------------------
 * | 01b           | 1                        | true               |
 *  ----------------------------------------------------------------
 * | 10b           | 0                        | false              |
 *  ----------------------------------------------------------------
 * | 10b           | 1                        | true               |
 *  ----------------------------------------------------------------
 **/
static void rsp_algorithms_case30(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1D;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.measurement_hash_algo = 0;
    spdm_context->local_context.algorithm.measurement_spec = 0;
    spdm_context->local_context.capability.flags = 0;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.algorithm.other_params_support = 0;
    spdm_context->connection_info.capability.flags = 0;
    m_libspdm_negotiate_algorithms_request30.other_params_support = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request30_size,
        &m_libspdm_negotiate_algorithms_request30, &response_size,
        response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_algorithms_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_context->connection_info.multi_key_conn_rsp, false);
    assert_int_equal(spdm_context->connection_info.multi_key_conn_req, false);

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.algorithm.other_params_support = SPDM_ALGORITHMS_MULTI_KEY_CONN;
    spdm_context->connection_info.capability.flags = 0;
    m_libspdm_negotiate_algorithms_request30.other_params_support = SPDM_ALGORITHMS_MULTI_KEY_CONN;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request30_size,
        &m_libspdm_negotiate_algorithms_request30, &response_size,
        response);
    /* MULTI_KEY_CONN_REQ and MULTI_KEY_CONN_RSP invalid */
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MULTI_KEY_CAP_ONLY;
    spdm_context->local_context.algorithm.other_params_support = 0;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MULTI_KEY_CAP_ONLY;
    m_libspdm_negotiate_algorithms_request30.other_params_support = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request30_size,
        &m_libspdm_negotiate_algorithms_request30, &response_size,
        response);
    /* MULTI_KEY_CONN_REQ and MULTI_KEY_CONN_RSP invalid */
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal (response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MULTI_KEY_CAP_ONLY;
    spdm_context->local_context.algorithm.other_params_support = SPDM_ALGORITHMS_MULTI_KEY_CONN;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MULTI_KEY_CAP_ONLY;
    m_libspdm_negotiate_algorithms_request30.other_params_support = SPDM_ALGORITHMS_MULTI_KEY_CONN;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request30_size,
        &m_libspdm_negotiate_algorithms_request30, &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_algorithms_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_context->connection_info.multi_key_conn_rsp, true);
    assert_int_equal(spdm_context->connection_info.multi_key_conn_req, true);

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MULTI_KEY_CAP_NEG;
    spdm_context->local_context.algorithm.other_params_support = 0;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MULTI_KEY_CAP_NEG;
    m_libspdm_negotiate_algorithms_request30.other_params_support = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request30_size,
        &m_libspdm_negotiate_algorithms_request30, &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_algorithms_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_context->connection_info.multi_key_conn_rsp, false);
    assert_int_equal(spdm_context->connection_info.multi_key_conn_req, false);

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MULTI_KEY_CAP_NEG;
    spdm_context->local_context.algorithm.other_params_support = SPDM_ALGORITHMS_MULTI_KEY_CONN;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MULTI_KEY_CAP_NEG;
    m_libspdm_negotiate_algorithms_request30.other_params_support = SPDM_ALGORITHMS_MULTI_KEY_CONN;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request30_size,
        &m_libspdm_negotiate_algorithms_request30, &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_algorithms_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_context->connection_info.multi_key_conn_rsp, true);
    assert_int_equal(spdm_context->connection_info.multi_key_conn_req, true);
}

/**
 * Test 31: NEGOTIATE_ALGORITHMS message received with MEL correct
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void rsp_algorithms_case31(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1E;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.measurement_hash_algo = 0;
    spdm_context->local_context.algorithm.measurement_spec = 0;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.algorithm.other_params_support = 0;
    spdm_context->local_context.algorithm.mel_spec = SPDM_MEL_SPECIFICATION_DMTF;
    libspdm_reset_message_a(spdm_context);

    /* Sub Case 1: MEL_CAP set 1, mel_specification set SPDM_MEL_SPECIFICATION_DMTF*/
    m_libspdm_negotiate_algorithms_request30.other_params_support = 0;
    m_libspdm_negotiate_algorithms_request30.mel_specification = SPDM_MEL_SPECIFICATION_DMTF;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEL_CAP;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request30_size,
        &m_libspdm_negotiate_algorithms_request30, &response_size,
        response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_algorithms_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->mel_specification_sel, SPDM_MEL_SPECIFICATION_DMTF);
    assert_int_equal(spdm_context->connection_info.algorithm.mel_spec, SPDM_MEL_SPECIFICATION_DMTF);

    /* Sub Case 2: MEL_CAP set 0, mel_specification set SPDM_MEL_SPECIFICATION_DMTF*/
    m_libspdm_negotiate_algorithms_request30.mel_specification = SPDM_MEL_SPECIFICATION_DMTF;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    libspdm_reset_message_a(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request30_size,
        &m_libspdm_negotiate_algorithms_request30, &response_size,
        response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_algorithms_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->mel_specification_sel, 0);
    assert_int_equal(spdm_context->connection_info.algorithm.mel_spec, 0);
}

/**
 * Test 32: NEGOTIATE_ALGORITHMS message received with MEAS correct
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void rsp_algorithms_case32(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1F;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.measurement_spec = 0;
    spdm_context->local_context.algorithm.measurement_spec |= SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.algorithm.other_params_support = 0;
    libspdm_reset_message_a(spdm_context);

    /* Sub Case 1: MEL_CAP set 1, measurement_spec set SPDM_MEASUREMENT_SPECIFICATION_DMTF*/
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->local_context.algorithm.measurement_spec |= SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request1_size,
        &m_libspdm_negotiate_algorithms_request1, &response_size,
        response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_algorithms_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->measurement_specification_sel,
                     SPDM_MEASUREMENT_SPECIFICATION_DMTF);
    assert_int_equal(spdm_context->connection_info.algorithm.measurement_spec,
                     SPDM_MEASUREMENT_SPECIFICATION_DMTF);

    /* Sub Case 2: MEL_CAP set 0, measurement_spec set 0*/
    spdm_context->local_context.capability.flags = 0;
    spdm_context->local_context.algorithm.measurement_hash_algo = 0;
    spdm_context->local_context.algorithm.measurement_spec = 0;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    m_libspdm_negotiate_algorithms_request1.measurement_specification = 0;
    libspdm_reset_message_a(spdm_context);

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request1_size,
        &m_libspdm_negotiate_algorithms_request1, &response_size,
        response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_algorithms_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
    assert_int_equal(spdm_response->measurement_specification_sel, 0);
    assert_int_equal(spdm_context->connection_info.algorithm.measurement_spec, 0);
}

/**
 * Test 33: EP_INFO_CAP_SIG is negotiated but req_base_asym_alg negotiation results in 0.
 * Expected behavior: returns SPDM_ERROR_CODE_INVALID_REQUEST.
 **/
static void rsp_algorithms_case33(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x20;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    /* EP_INFO_CAP_SIG on requester side; no MUT_AUTH_CAP */
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_SIG;

    /* request8 has req_base_asym_alg = ECDSA_ECC_NIST_P521; local has RSASSA_2048 -> intersection = 0 */
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context,
        m_libspdm_negotiate_algorithm_request8_size,
        &m_libspdm_negotiate_algorithm_request8,
        &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 34: EP_INFO_CAP_SIG is negotiated and req_base_asym_alg intersection is non-zero.
 * Expected behavior: returns SPDM_ALGORITHMS (success).
 **/
static void rsp_algorithms_case34(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x21;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    /* EP_INFO_CAP_SIG on requester side; no MUT_AUTH_CAP */
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_SIG;

    /* request7 has req_base_asym_alg = RSASSA_2048 = g_libspdm_use_req_asym_algo -> intersection != 0 */
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context,
        m_libspdm_negotiate_algorithm_request7_size,
        &m_libspdm_negotiate_algorithm_request7,
        &response_size,
        response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ALGORITHMS);
}

/**
 * Test 35: malformed NEGOTIATE_ALGORITHMS requests are rejected during request validation.
 * Expected behavior: each malformed request returns SPDM_ERROR_CODE_INVALID_REQUEST or
 * VersionMismatch, as appropriate.
 **/
static void rsp_algorithms_case35(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_error_response_t *spdm_response;
    libspdm_negotiate_algorithms_request_spdm11_t request11;
    spdm_negotiate_algorithms_request_t request10;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x22;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    request10 = m_libspdm_negotiate_algorithms_request1;
    request10.header.spdm_version = SPDM_MESSAGE_VERSION_11;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request10), &request10,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_VERSION_MISMATCH);

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    request11 = m_libspdm_negotiate_algorithm_request3;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context,
                                             sizeof(spdm_negotiate_algorithms_request_t),
                                             &request11, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

    request11 = m_libspdm_negotiate_algorithm_request3;
    request11.struct_table[0].alg_count = 0x10;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request11), &request11,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

    request11 = m_libspdm_negotiate_algorithm_request3;
    request11.struct_table[0].alg_count = 0x21;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request11), &request11,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

    request11 = m_libspdm_negotiate_algorithm_request3;
    request11.spdm_request_version10.length =
        SPDM_NEGOTIATE_ALGORITHMS_REQUEST_MAX_LENGTH_VERSION_11 + 1;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request11), &request11,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

    request10 = m_libspdm_negotiate_algorithms_request1;
    request10.length = SPDM_NEGOTIATE_ALGORITHMS_REQUEST_MAX_LENGTH_VERSION_10 + 1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request10), &request10,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    request11 = m_libspdm_negotiate_algorithm_request3;
    request11.spdm_request_version10.length = sizeof(spdm_negotiate_algorithms_request_t);
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request11), &request11,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
}

/**
 * Test 36: each known algorithm structure type rejects AlgSupported == 0.
 * Expected behavior: the responder returns SPDM_ERROR_CODE_INVALID_REQUEST.
 **/
static void rsp_algorithms_case36(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_error_response_t *spdm_response;
    libspdm_negotiate_algorithms_request_spdm11_t request12;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x23;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;

    request12 = m_libspdm_negotiate_algorithm_request24;
    request12.struct_table[0].alg_supported = 0;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request12), &request12,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

    request12 = m_libspdm_negotiate_algorithm_request24;
    request12.struct_table[1].alg_supported = 0;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request12), &request12,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

    request12 = m_libspdm_negotiate_algorithm_request24;
    request12.struct_table[2].alg_supported = 0;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request12), &request12,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

    request12 = m_libspdm_negotiate_algorithm_request24;
    request12.struct_table[3].alg_supported = 0;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request12), &request12,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
}

/**
 * Test 37: SPDM 1.4 responder handles PQC-first and traditional-first success paths.
 * Expected behavior: the response zeros the deprioritized algorithm family.
 * Skipped if no ML-DSA or no ML-KEM parameter set is enabled (as with Mbed TLS), as the Responder
 * then selects neither LIBSPDM_TEST_PQC_ASYM_ALGO_1 nor LIBSPDM_TEST_KEM_ALGO_1.
 **/
static void rsp_algorithms_case37(void **state)
{
#if ((LIBSPDM_ML_DSA_44_SUPPORT) || (LIBSPDM_ML_DSA_65_SUPPORT) || (LIBSPDM_ML_DSA_87_SUPPORT)) && \
    ((LIBSPDM_ML_KEM_512_SUPPORT) || (LIBSPDM_ML_KEM_768_SUPPORT) || (LIBSPDM_ML_KEM_1024_SUPPORT))
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    libspdm_algorithms_response_spdm14_t *spdm_response;
    libspdm_negotiate_algorithms_request_spdm14_t request14;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x24;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.pqc_asym_algo = LIBSPDM_TEST_PQC_ASYM_ALGO_1;
    spdm_context->local_context.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.req_pqc_asym_alg = LIBSPDM_TEST_PQC_ASYM_ALGO_1;
    spdm_context->local_context.algorithm.kem_alg = LIBSPDM_TEST_KEM_ALGO_1;
    spdm_context->local_context.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP;

    libspdm_zero_mem(&request14, sizeof(request14));
    request14.spdm_request_version10.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    request14.spdm_request_version10.header.request_response_code = SPDM_NEGOTIATE_ALGORITHMS;
    request14.spdm_request_version10.header.param1 = 6;
    request14.spdm_request_version10.length = sizeof(request14);
    request14.spdm_request_version10.base_asym_algo = g_libspdm_use_asym_algo;
    request14.spdm_request_version10.base_hash_algo = g_libspdm_use_hash_algo;
    request14.spdm_request_version10.pqc_asym_algo = LIBSPDM_TEST_PQC_ASYM_ALGO_1;
    request14.struct_table[0].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE;
    request14.struct_table[0].alg_count = 0x20;
    request14.struct_table[0].alg_supported = g_libspdm_use_dhe_algo;
    request14.struct_table[1].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD;
    request14.struct_table[1].alg_count = 0x20;
    request14.struct_table[1].alg_supported = g_libspdm_use_aead_algo;
    request14.struct_table[2].alg_type =
        SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG;
    request14.struct_table[2].alg_count = 0x20;
    request14.struct_table[2].alg_supported = g_libspdm_use_req_asym_algo;
    request14.struct_table[3].alg_type =
        SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE;
    request14.struct_table[3].alg_count = 0x20;
    request14.struct_table[3].alg_supported = g_libspdm_use_key_schedule_algo;
    request14.struct_table[4].alg_type =
        SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_PQC_ASYM_ALG;
    request14.struct_table[4].alg_count = 0x20;
    request14.struct_table[4].alg_supported = LIBSPDM_TEST_PQC_ASYM_ALGO_1;
    request14.struct_table[5].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEM_ALG;
    request14.struct_table[5].alg_count = 0x20;
    request14.struct_table[5].alg_supported = LIBSPDM_TEST_KEM_ALGO_1;

    spdm_context->local_context.algorithm.pqc_first = true;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request14), &request14,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->base_asym_sel, 0);
    assert_int_equal(spdm_response->pqc_asym_sel, LIBSPDM_TEST_PQC_ASYM_ALGO_1);
    assert_int_equal(spdm_response->struct_table[0].alg_supported, 0);
    assert_int_equal(spdm_response->struct_table[2].alg_supported, 0);
    assert_int_equal(spdm_response->struct_table[4].alg_supported, LIBSPDM_TEST_PQC_ASYM_ALGO_1);
    assert_int_equal(spdm_response->struct_table[5].alg_supported, LIBSPDM_TEST_KEM_ALGO_1);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.algorithm.pqc_first = false;
    libspdm_reset_message_a(spdm_context);
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request14), &request14,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->base_asym_sel, g_libspdm_use_asym_algo);
    assert_int_equal(spdm_response->pqc_asym_sel, 0);
    assert_int_equal(spdm_response->struct_table[0].alg_supported, g_libspdm_use_dhe_algo);
    assert_int_equal(spdm_response->struct_table[2].alg_supported, g_libspdm_use_req_asym_algo);
    assert_int_equal(spdm_response->struct_table[4].alg_supported, 0);
    assert_int_equal(spdm_response->struct_table[5].alg_supported, 0);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);
#else
    skip();
#endif
}

/**
 * Test 38: invalid MULTI_KEY_CAP request bits are rejected in SPDM 1.3.
 * Expected behavior: returns SPDM_ERROR_CODE_INVALID_REQUEST.
 **/
static void rsp_algorithms_case38(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_error_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x25;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.measurement_hash_algo = 0;
    spdm_context->local_context.algorithm.measurement_spec = 0;
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MULTI_KEY_CAP_ONLY |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MULTI_KEY_CAP_NEG;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MULTI_KEY_CAP_ONLY |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MULTI_KEY_CAP_NEG;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(
        spdm_context, m_libspdm_negotiate_algorithms_request30_size,
        &m_libspdm_negotiate_algorithms_request30, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
}

/**
 * Test 39: an unsupported measurement specification is rejected.
 * Expected behavior: returns SPDM_ERROR_CODE_INVALID_REQUEST.
 **/
static void rsp_algorithms_case39(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_error_response_t *spdm_response;
    spdm_negotiate_algorithms_request_t request10;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x26;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.measurement_spec = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP;

    request10 = m_libspdm_negotiate_algorithms_request1;
    request10.base_asym_algo = g_libspdm_use_asym_algo;
    request10.base_hash_algo = g_libspdm_use_hash_algo;
    request10.measurement_specification = 0x2;
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(request10), &request10,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

}

/**
 * Send an SPDM 1.3 NEGOTIATE_ALGORITHMS that offers the test's signing and hash algorithms to a
 * Responder that sets EP_INFO_CAP_SIG and supports the given signing and hash algorithms. Returns
 * the response code, or the error code of an ERROR response.
 **/
static uint8_t rsp_algorithms_ep_info(libspdm_context_t *spdm_context, uint32_t base_asym_algo,
                                      uint32_t base_hash_algo)
{
    libspdm_return_t status;
    spdm_negotiate_algorithms_request_t spdm_request;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_message_header_t *spdm_response;

    /* An SPDM 1.3 negotiation does not overwrite pqc_asym_algo, so clear what earlier cases
     * negotiated. */
    libspdm_zero_mem(&spdm_context->connection_info.algorithm,
                     sizeof(spdm_context->connection_info.algorithm));
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_EP_INFO_CAP_SIG;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->local_context.algorithm.base_asym_algo = base_asym_algo;
    spdm_context->local_context.algorithm.base_hash_algo = base_hash_algo;
    spdm_context->local_context.algorithm.measurement_spec = 0;
    spdm_context->local_context.algorithm.measurement_hash_algo = 0;
    spdm_context->local_context.algorithm.other_params_support = 0;
    libspdm_reset_message_a(spdm_context);

    libspdm_zero_mem(&spdm_request, sizeof(spdm_request));
    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_request.header.request_response_code = SPDM_NEGOTIATE_ALGORITHMS;
    spdm_request.length = sizeof(spdm_request);
    spdm_request.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_request.base_hash_algo = g_libspdm_use_hash_algo;

    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context, sizeof(spdm_request), &spdm_request,
                                             &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    if (spdm_response->request_response_code == SPDM_ERROR) {
        return spdm_response->param1;
    }
    return spdm_response->request_response_code;
}

/**
 * Test 40: The Responder sets EP_INFO_CAP_SIG, and a signed ENDPOINT_INFO is a signature over the
 *          hash of IL1/IL2.
 * Expected behavior: the Responder returns ERROR(InvalidRequest) when it would select no signing
 *                    algorithm or no hash algorithm, and returns ALGORITHMS when it selects both.
 **/
static void rsp_algorithms_case40(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x28;

    assert_int_equal(rsp_algorithms_ep_info(spdm_context, 0, g_libspdm_use_hash_algo),
                     SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(rsp_algorithms_ep_info(spdm_context, g_libspdm_use_asym_algo, 0),
                     SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(rsp_algorithms_ep_info(spdm_context, g_libspdm_use_asym_algo,
                                            g_libspdm_use_hash_algo),
                     SPDM_ALGORITHMS);
}

/**
 * Test 41: a NEGOTIATE_ALGORITHMS request that fails validation must not leave
 * any negotiated algorithm behind.
 * Expected Behavior: the responder returns INVALID_REQUEST, and
 * connection_info.algorithm is exactly as it was before the request, so a later
 * retry that covers fewer algorithm types cannot inherit values from this one.
 **/
static void rsp_algorithms_case41(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_algorithms_response_t *spdm_response;
    libspdm_device_algorithm_t algorithm_before;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x29;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->local_context.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.dhe_named_group = m_libspdm_use_dhe_algo;
    spdm_context->local_context.algorithm.aead_cipher_suite = m_libspdm_use_aead_algo;
    spdm_context->local_context.algorithm.req_base_asym_alg = m_libspdm_use_req_asym_algo;
    spdm_context->local_context.algorithm.key_schedule = m_libspdm_use_key_schedule_algo;

    libspdm_reset_message_a(spdm_context);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    /* Start from a known, empty negotiation result. */
    libspdm_zero_mem(&spdm_context->connection_info.algorithm,
                     sizeof(spdm_context->connection_info.algorithm));
    libspdm_copy_mem(&algorithm_before, sizeof(algorithm_before),
                     &spdm_context->connection_info.algorithm,
                     sizeof(spdm_context->connection_info.algorithm));

    /* request4 offers DHE, AEAD, ReqBaseAsym and KeySchedule but no base hash, so
     * the responder selects those, then fails because CHAL_CAP needs a hash. */
    response_size = sizeof(response);
    status = libspdm_get_response_algorithms(spdm_context,
                                             m_libspdm_negotiate_algorithm_request4_size,
                                             &m_libspdm_negotiate_algorithm_request4,
                                             &response_size,
                                             response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);

    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_CAPABILITIES);
    assert_memory_equal(&spdm_context->connection_info.algorithm, &algorithm_before,
                        sizeof(algorithm_before));
}

int libspdm_rsp_algorithms_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Success Case*/
        cmocka_unit_test(rsp_algorithms_case1),
        /* Bad request size*/
        cmocka_unit_test(rsp_algorithms_case2),
        /* response_state: LIBSPDM_RESPONSE_STATE_BUSY*/
        cmocka_unit_test(rsp_algorithms_case3),
        /* response_state: LIBSPDM_RESPONSE_STATE_NEED_RESYNC*/
        cmocka_unit_test(rsp_algorithms_case4),
        /* connection_state Check*/
        cmocka_unit_test(rsp_algorithms_case6),
        /* Success case V1.1*/
        cmocka_unit_test(rsp_algorithms_case7),
        /* No match for base_asym_algo*/
        cmocka_unit_test(rsp_algorithms_case8),
        /* No match for base_hash_algo*/
        cmocka_unit_test(rsp_algorithms_case9),
        /* No match for dhe_named_group*/
        cmocka_unit_test(rsp_algorithms_case10),
        /* No match for aead_cipher_suite*/
        cmocka_unit_test(rsp_algorithms_case11),
        /* No match for req_base_asym_alg*/
        cmocka_unit_test(rsp_algorithms_case12),
        /* No match for key_schedule*/
        cmocka_unit_test(rsp_algorithms_case13),
        /* Spdm length greater than 64 bytes for V1.0*/
        cmocka_unit_test(rsp_algorithms_case14),
        /* Spdm length greater than 128 bytes for V1.1*/
        cmocka_unit_test(rsp_algorithms_case15),
        /* Multiple repeated Alg structs for V1.1*/
        cmocka_unit_test(rsp_algorithms_case16),
        /* param1 is smaller than the number of Alg structs for V1.1*/
        cmocka_unit_test(rsp_algorithms_case17),
        /* param1 is bigger than the number of  Alg structs for V1.1*/
        cmocka_unit_test(rsp_algorithms_case18),
        /* Invalid  Alg structs + valid Alg Structs for V1.1*/
        cmocka_unit_test(rsp_algorithms_case19),
        /* When support multiple algorithms, then defaults to choose the strongest available algorithm*/
        cmocka_unit_test(rsp_algorithms_case20),
        /* Buffer verification*/
        cmocka_unit_test(rsp_algorithms_case21),
        /* Success case V1.2*/
        cmocka_unit_test(rsp_algorithms_case22),
        /* Version 1.2 Check other_params_support */
        cmocka_unit_test(rsp_algorithms_case23),
        /* No support for MEASUREMENT from requester*/
        cmocka_unit_test(rsp_algorithms_case24),
        /* Invalid (Redundant) alg_type value*/
        cmocka_unit_test(rsp_algorithms_case25),
        /* Invalid (Decreasing) alg_type value*/
        cmocka_unit_test(rsp_algorithms_case26),
        /* Invalid (smaller than DHE) alg_type value*/
        cmocka_unit_test(rsp_algorithms_case27),
        /* Invalid (bigger than KEY_SCHEDULE) alg_type value*/
        cmocka_unit_test(rsp_algorithms_case28),
        /* Invalid AlgStruct, contains an AlgSupported=0 (Non-supported)*/
        cmocka_unit_test(rsp_algorithms_case29),
        /* MULTI_KEY_CONN_REQ and MULTI_KEY_CONN_RSP value validation*/
        cmocka_unit_test(rsp_algorithms_case30),
        /* Success Case , set MELspecificationSel*/
        cmocka_unit_test(rsp_algorithms_case31),
        /* Success Case , set MeasurementSpecification*/
        cmocka_unit_test(rsp_algorithms_case32),
        /* EP_INFO_CAP_SIG negotiated, req_base_asym_alg intersection = 0 */
        cmocka_unit_test(rsp_algorithms_case33),
        /* EP_INFO_CAP_SIG negotiated, req_base_asym_alg intersection != 0, success */
        cmocka_unit_test(rsp_algorithms_case34),
        /* Malformed NEGOTIATE_ALGORITHMS requests are rejected during validation */
        cmocka_unit_test(rsp_algorithms_case35),
        /* Each known algorithm structure type rejects AlgSupported == 0 */
        cmocka_unit_test(rsp_algorithms_case36),
        cmocka_unit_test(rsp_algorithms_case37),
        cmocka_unit_test(rsp_algorithms_case38),
        cmocka_unit_test(rsp_algorithms_case39),
        /* EP_INFO_CAP_SIG needs a hash and a signing algorithm */
        cmocka_unit_test(rsp_algorithms_case40),
        /* A failed negotiation must not leave any algorithm selected */
        cmocka_unit_test(rsp_algorithms_case41),
    };

    m_libspdm_negotiate_algorithms_request1.base_asym_algo = g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithms_request1.base_hash_algo = g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithms_request2.base_asym_algo = g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithms_request2.base_hash_algo = g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request3.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request3.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request4.spdm_request_version10.base_asym_algo =
        (g_libspdm_use_asym_algo >> 1);
    m_libspdm_negotiate_algorithm_request4.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request5.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request5.spdm_request_version10.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA3_512;
    m_libspdm_negotiate_algorithm_request6.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request6.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request7.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request7.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request8.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request8.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request9.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request9.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request10.base_asym_algo = g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request10.base_hash_algo = g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request10.ext_asym_count = 0x09;
    m_libspdm_negotiate_algorithm_request11.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request11.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request11.spdm_request_version10.ext_asym_count = 0x15;
    m_libspdm_negotiate_algorithm_request12.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request12.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request13.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request13.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request14.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request14.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request15.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request15.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request16.spdm_request_version10.base_asym_algo =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521 |
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384 |
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256 |
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072 |
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048;
    m_libspdm_negotiate_algorithm_request16.spdm_request_version10.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_512 |
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384 |
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    m_libspdm_negotiate_algorithm_request17.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request17.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request18.spdm_request_version10.base_hash_algo =
        g_libspdm_use_hash_algo;
    m_libspdm_negotiate_algorithm_request18.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;
    m_libspdm_negotiate_algorithm_request24.spdm_request_version10.base_asym_algo =
        g_libspdm_use_asym_algo;

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        false,
    };

    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}
