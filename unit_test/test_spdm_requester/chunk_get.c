/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_secured_message_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP

static void *m_libspdm_local_certificate_chain_test_case_1;
static size_t m_libspdm_local_certificate_chain_size_test_case_1;
static uint16_t m_libspdm_local_req_msg_size_test_case_1;

static uint8_t m_libspdm_local_large_response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE];

#define BUFFER_SIZE_FOR_CHUNK_SEQ_NO_WRAP_TEST 0x200000
static uint8_t m_libspdm_local_response_buffer_for_chunk_seq_no_wrap_test[
    BUFFER_SIZE_FOR_CHUNK_SEQ_NO_WRAP_TEST];

/* Case 6 is slow, because each of its 65536 chunks zeroes the 2 MiB sender/receiver section of the
 * scratch buffer. It is skipped until the scratch buffer layout changes. */
#define ENABLE_CHUNK_SEQ_NO_WRAP_TEST 0

static size_t m_libspdm_local_buffer_size;
static uint8_t m_libspdm_local_buffer[LIBSPDM_MAX_MESSAGE_M1M2_BUFFER_SIZE];

static uint8_t m_libspdm_local_request_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE];

static uint8_t m_libspdm_local_certificate_chain_test_case_4[LIBSPDM_MAX_CERT_CHAIN_SIZE];

/* Override the LIBSPDM_DATA_TRANSFER_SIZE just for the unit tests in this file.
 * All other unit tests have the default data transfer size due to the specific
 * unit tests requests and responses hardcode for each test case. */
#define CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE (42)

#define CHUNK_GET_UNIT_TEST_CHUNK_HANDLE (10)

/* The SPDM 1.2 and 1.3 chunk transfer size limit is
 * (DataTransferSize - sizeof(spdm_chunk_response_response_t)) * 65536 - sizeof(uint32_t).
 * 65549 is the smallest DataTransferSize whose limit exceeds UINT32_MAX:
 * (65549 - 12) * 65536 - 4 = 4295032828, which wraps to 65532 in 32 bits. */
#define CHUNK_GET_REQUESTER_UNIT_TEST_LARGE_DATA_TRANSFER_SIZE (65549)

/* A response that does not fit in one message, and the buffer the Requester returns it in. */
static uint8_t m_libspdm_chunk_get_large_response[
    CHUNK_GET_REQUESTER_UNIT_TEST_LARGE_DATA_TRANSFER_SIZE + 1];
static uint8_t m_libspdm_chunk_get_large_response_buffer[
    sizeof(m_libspdm_chunk_get_large_response)];

/* Large responses whose final bytes arrive in a CHUNK_RESPONSE with LastChunk clear. In case 0xE
 * the first CHUNK_RESPONSE carries 26 bytes and the second 30, each in 42 bytes. In case 0xF the
 * first CHUNK_RESPONSE carries all 48 bytes. In cases 0x10 and 0x11 the first CHUNK_RESPONSE
 * carries 26 bytes of a 56-byte response and the second carries none, with LastChunk clear in case
 * 0x10 and set in case 0x11. */
static const uint32_t m_libspdm_chunk_get_no_last_chunk_size_e[] = { 26, 30 };
static const uint32_t m_libspdm_chunk_get_no_last_chunk_size_f[] = { 48 };
static const uint32_t m_libspdm_chunk_get_empty_chunk_size[] = { 26, 0 };
static uint8_t m_libspdm_chunk_get_no_last_response[56];
static uint8_t m_libspdm_chunk_get_no_last_response_buffer[LIBSPDM_MAX_SPDM_MSG_SIZE];
static uint32_t m_libspdm_chunk_get_no_last_chunk_count;

static void libspdm_requester_chunk_get_test_case1_build_certificates_response(
    void *context, void *response, size_t *response_size,
    size_t sub_cert_index, size_t *sub_cert_count)
{
    spdm_certificate_response_t *cert_rsp;
    uint16_t sub_cert_portion_length;
    uint16_t sub_cert_remainder_length;

    if (m_libspdm_local_certificate_chain_test_case_1 == NULL) {
        if (!libspdm_read_responder_public_certificate_chain(
                g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
                &m_libspdm_local_certificate_chain_test_case_1,
                &m_libspdm_local_certificate_chain_size_test_case_1, NULL, NULL)) {
            assert_true(false);
            return;
        }
    }
    LIBSPDM_ASSERT(m_libspdm_local_certificate_chain_test_case_1 != NULL);

    *sub_cert_count = (m_libspdm_local_certificate_chain_size_test_case_1 +
                       m_libspdm_local_req_msg_size_test_case_1 - 1) /
                      m_libspdm_local_req_msg_size_test_case_1;

    if (sub_cert_index != *sub_cert_count - 1) {
        sub_cert_portion_length = m_libspdm_local_req_msg_size_test_case_1;
        sub_cert_remainder_length =
            (uint16_t) (m_libspdm_local_certificate_chain_size_test_case_1 -
                        m_libspdm_local_req_msg_size_test_case_1 *
                        (sub_cert_index + 1));
    } else {
        sub_cert_portion_length = (uint16_t) (
            m_libspdm_local_certificate_chain_size_test_case_1 -
            m_libspdm_local_req_msg_size_test_case_1 * (*sub_cert_count - 1));
        sub_cert_remainder_length = 0;
    }

    cert_rsp = (spdm_certificate_response_t*) ((uint8_t*) response);

    cert_rsp->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    cert_rsp->header.request_response_code = SPDM_CERTIFICATE;
    cert_rsp->header.param1 = 0;
    cert_rsp->header.param2 = 0;
    cert_rsp->portion_length = sub_cert_portion_length;
    cert_rsp->remainder_length = sub_cert_remainder_length;

    libspdm_copy_mem(
        cert_rsp + 1, sub_cert_portion_length,
        (uint8_t*) m_libspdm_local_certificate_chain_test_case_1 +
        m_libspdm_local_req_msg_size_test_case_1 * sub_cert_index,
        sub_cert_portion_length);

    *response_size = sizeof(spdm_certificate_response_t) + sub_cert_portion_length;
}

static void libspdm_requester_chunk_get_test_case2_build_measurements_response(
    void* context, void* response, size_t* response_size)
{
    libspdm_context_t* spdm_context;
    spdm_measurements_response_t* meas_rsp = NULL;
    spdm_measurement_block_dmtf_t* measurement_block;

    spdm_context = (libspdm_context_t*) context;
    /* This is get measurements test case 20, but changed to SPDM version 1.2
     * which includes opaque data */

    uint8_t* ptr;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;

    *response_size = sizeof(spdm_measurements_response_t) +
                     2 * (sizeof(spdm_measurement_block_dmtf_t) +
                          libspdm_get_measurement_hash_size(
                              g_libspdm_use_measurement_hash_algo)) +
                     SPDM_NONCE_SIZE + sizeof(uint16_t);

    meas_rsp = (spdm_measurements_response_t*)((uint8_t*) response);
    meas_rsp->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    meas_rsp->header.request_response_code = SPDM_MEASUREMENTS;
    meas_rsp->header.param1 = 0;
    meas_rsp->header.param2 = 0;
    meas_rsp->number_of_blocks = 2;
    libspdm_write_uint24(meas_rsp->measurement_record_length,
                         2 * ((uint32_t) (sizeof(spdm_measurement_block_dmtf_t) +
                                          libspdm_get_measurement_hash_size( g_libspdm_use_measurement_hash_algo))));
    measurement_block = (void*) (meas_rsp + 1);
    libspdm_set_mem(
        measurement_block,
        2 * (sizeof(spdm_measurement_block_dmtf_t) +
             libspdm_get_measurement_hash_size( g_libspdm_use_measurement_hash_algo)), 1);
    measurement_block->measurement_block_common_header.index = 1;
    measurement_block->measurement_block_common_header.measurement_specification =
        SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    measurement_block->measurement_block_common_header.measurement_size =
        (uint16_t) (sizeof(spdm_measurement_block_dmtf_header_t) +
                    libspdm_get_measurement_hash_size( g_libspdm_use_measurement_hash_algo));
    measurement_block =
        (void*) (((uint8_t*) measurement_block) +
                 (sizeof(spdm_measurement_block_dmtf_t) +
                  libspdm_get_measurement_hash_size( g_libspdm_use_measurement_hash_algo)));
    measurement_block->measurement_block_common_header.index = 2;
    measurement_block->measurement_block_common_header.measurement_specification =
        SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    measurement_block->measurement_block_common_header.measurement_size =
        (uint16_t) (sizeof(spdm_measurement_block_dmtf_header_t) +
                    libspdm_get_measurement_hash_size( g_libspdm_use_measurement_hash_algo));
    ptr = (uint8_t*) meas_rsp + *response_size - SPDM_NONCE_SIZE - sizeof(uint16_t);
    libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
    ptr += SPDM_NONCE_SIZE;
    /* Set opaque data length to 0 */
    *ptr = 0;
    ptr++;
    *ptr = 0;
}

static void libspdm_requester_chunk_get_test_case3_build_challenge_response(
    void* context, void* response, size_t* response_size)
{
    libspdm_context_t* spdm_context;
    spdm_challenge_auth_response_t* spdm_response;
    void* data;
    size_t data_size;
    uint8_t* ptr;
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    size_t sig_size;

    spdm_context = (libspdm_context_t*) context;
    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo,
            g_libspdm_use_asym_algo, &data,
            &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    *response_size = sizeof(spdm_challenge_auth_response_t) +
                     libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                     SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                     libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    spdm_response = response;

    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = (1 << 0);
    ptr = (void*) (spdm_response + 1);
    libspdm_hash_all(
        g_libspdm_use_hash_algo,
        spdm_context->local_context.local_cert_chain_provision[0],
        spdm_context->local_context.local_cert_chain_provision_size[0],
        ptr);
    free(data);
    data = NULL;

    ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
    ptr += SPDM_NONCE_SIZE;
    /* libspdm_zero_mem (ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
     * ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
    libspdm_write_uint16(ptr, 0);
    ptr += sizeof(uint16_t);

    libspdm_copy_mem(
        &m_libspdm_local_buffer[m_libspdm_local_buffer_size],
        sizeof(m_libspdm_local_buffer) -
        (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] - m_libspdm_local_buffer),
        spdm_response, (size_t) ptr - (size_t) spdm_response);
    m_libspdm_local_buffer_size += ((size_t) ptr - (size_t) spdm_response);
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "m_libspdm_local_buffer_size (0x%zx):\n",
                   m_libspdm_local_buffer_size));
    libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
    libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                     m_libspdm_local_buffer_size, hash_data);
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "HashDataSize (0x%x):\n",
                   libspdm_get_hash_size(g_libspdm_use_hash_algo)));
    libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
    sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    libspdm_responder_data_sign(
        spdm_context,
        spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_CHALLENGE_AUTH,
            g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, m_libspdm_local_buffer, m_libspdm_local_buffer_size,
            ptr, &sig_size);
    ptr += sig_size;
}

static void libspdm_requester_chunk_get_test_case4_build_digest_response(
    void* context, void* response, size_t* response_size)
{
    libspdm_context_t *spdm_context;
    spdm_digest_response_t* spdm_response;
    uint8_t* digest;
    uint8_t slot_id;

    spdm_context = (libspdm_context_t*)context;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    *response_size = sizeof(spdm_digest_response_t) +
                     libspdm_get_hash_size(g_libspdm_use_hash_algo) * SPDM_MAX_SLOT_COUNT;
    spdm_response = response;

    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response->header.param1 = 0;
    spdm_response->header.request_response_code = SPDM_DIGESTS;
    spdm_response->header.param2 = 0;
    libspdm_set_mem(m_libspdm_local_certificate_chain_test_case_4,
                    sizeof(m_libspdm_local_certificate_chain_test_case_4),
                    (uint8_t) (0xFF));

    digest = (void*) (spdm_response + 1);
    libspdm_zero_mem(digest, libspdm_get_hash_size(g_libspdm_use_hash_algo) * SPDM_MAX_SLOT_COUNT);
    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        libspdm_hash_all(
            g_libspdm_use_hash_algo,
            m_libspdm_local_certificate_chain_test_case_4,
            sizeof(m_libspdm_local_certificate_chain_test_case_4), &digest[0]);
        digest += libspdm_get_hash_size(g_libspdm_use_hash_algo);
    }
    spdm_response->header.param2 |= (0xFF << 0);
}

static void libspdm_requester_chunk_get_test_case5_case6_build_vendor_response(
    void* context, void* response, size_t* response_size)
{
    spdm_vendor_defined_response_msg_t *spdm_response;

    /* For exceed max chunk seq no */
    *response_size =
        (CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE -
         sizeof(spdm_chunk_response_response_t)) * 65536 - sizeof(uint32_t) + 0x10;

    libspdm_set_mem(response, *response_size, 0xff);

    spdm_response = response;

    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response->header.request_response_code = SPDM_VENDOR_DEFINED_RESPONSE;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;

    spdm_response->standard_id = 6;
    spdm_response->len = 2;
}

static void libspdm_requester_chunk_get_test_case8_build_digest_response(
    void* context, void* response, size_t* response_size)
{
    /* this is referenced from case 4, but use spdm 1.4 */
    libspdm_context_t *spdm_context;
    spdm_digest_response_t* spdm_response;
    uint8_t* digest;
    uint8_t slot_id;

    spdm_context = (libspdm_context_t*)context;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    *response_size = sizeof(spdm_digest_response_t) +
                     libspdm_get_hash_size(g_libspdm_use_hash_algo) * SPDM_MAX_SLOT_COUNT;
    spdm_response = response;

    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_14;
    spdm_response->header.param1 = 0;
    spdm_response->header.request_response_code = SPDM_DIGESTS;
    spdm_response->header.param2 = 0;
    libspdm_set_mem(m_libspdm_local_certificate_chain_test_case_4,
                    sizeof(m_libspdm_local_certificate_chain_test_case_4),
                    (uint8_t) (0xFF));

    digest = (void*) (spdm_response + 1);
    libspdm_zero_mem(digest, libspdm_get_hash_size(g_libspdm_use_hash_algo) * SPDM_MAX_SLOT_COUNT);
    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        libspdm_hash_all(
            g_libspdm_use_hash_algo,
            m_libspdm_local_certificate_chain_test_case_4,
            sizeof(m_libspdm_local_certificate_chain_test_case_4), &digest[0]);
        digest += libspdm_get_hash_size(g_libspdm_use_hash_algo);
    }
    spdm_response->header.param1 |= (0xFF << 0); /* 1.3+ supported_slot_mask */
    spdm_response->header.param2 |= (0xFF << 0);
}

static void libspdm_requester_chunk_get_test_case11_build_capabilities_response(
    void *context, void *response, size_t *response_size)
{
    spdm_capabilities_response_t *spdm_response;
    spdm_supported_algorithms_block_t *supported_algorithms;
    spdm_negotiate_algorithms_common_struct_table_t *struct_table;

    *response_size = sizeof(spdm_capabilities_response_t) +
                     sizeof(spdm_supported_algorithms_block_t) +
                     4 * sizeof(spdm_negotiate_algorithms_common_struct_table_t);
    spdm_response = response;

    libspdm_zero_mem(spdm_response, *response_size);
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_CAPABILITIES;
    spdm_response->header.param1 =
        SPDM_CAPABILITIES_RESPONSE_PARAM1_SUPPORTED_ALGORITHMS;
    spdm_response->header.param2 = 0;
    spdm_response->ct_exponent = 0;
    spdm_response->flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_response->data_transfer_size = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;
    spdm_response->max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;

    supported_algorithms =
        (spdm_supported_algorithms_block_t *)((uint8_t *)spdm_response +
                                              sizeof(spdm_capabilities_response_t));

    supported_algorithms->param1 = 4;
    supported_algorithms->param2 = 0;
    supported_algorithms->length = sizeof(spdm_supported_algorithms_block_t) +
                                   4 * sizeof(spdm_negotiate_algorithms_common_struct_table_t);
    supported_algorithms->measurement_specification = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    supported_algorithms->other_params_support = 0;
    supported_algorithms->base_asym_algo = g_libspdm_use_asym_algo;
    supported_algorithms->base_hash_algo = g_libspdm_use_hash_algo;
    supported_algorithms->ext_asym_count = 0;
    supported_algorithms->ext_hash_count = 0;
    supported_algorithms->mel_specification = SPDM_MEL_SPECIFICATION_DMTF;

    struct_table =
        (spdm_negotiate_algorithms_common_struct_table_t *)(supported_algorithms + 1);

    struct_table[0].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE;
    struct_table[0].alg_count = 0x20;
    struct_table[0].alg_supported = SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1;

    struct_table[1].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD;
    struct_table[1].alg_count = 0x20;
    struct_table[1].alg_supported = SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM;

    struct_table[2].alg_type =
        SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG;
    struct_table[2].alg_count = 0x20;
    struct_table[2].alg_supported = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048;

    struct_table[3].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE;
    struct_table[3].alg_count = 0x20;
    struct_table[3].alg_supported = SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM;
}

static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    libspdm_test_context_t* spdm_test_context;
    size_t header_size = sizeof(libspdm_test_message_header_t);

    spdm_test_context = libspdm_get_test_context();

    libspdm_copy_mem(m_libspdm_local_request_buffer, sizeof(m_libspdm_local_request_buffer),
                     (const uint8_t *)request + header_size, request_size - header_size);

    if (spdm_test_context->case_id == 0x1) {
        const spdm_get_certificate_request_t *spdm_request =
            (const void *)((const uint8_t *)request + header_size);
        if (spdm_request->header.request_response_code == SPDM_GET_CERTIFICATE) {
            m_libspdm_local_req_msg_size_test_case_1 = spdm_request->length;
        }
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x2) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x3) {
        const uint8_t* ptr;
        ptr = (const uint8_t*) request;

        if (ptr[2] == SPDM_CHALLENGE) {
            m_libspdm_local_buffer_size = 0;
            libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer),
                             &ptr[1], request_size - 1);
            m_libspdm_local_buffer_size += (request_size - 1);
        }
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x4) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x5) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x6) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x7) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x8) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x9) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0xA) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0xB) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0xC) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0xD) {
        return LIBSPDM_STATUS_SUCCESS;
    } else if ((spdm_test_context->case_id >= 0xE) && (spdm_test_context->case_id <= 0x11)) {
        return LIBSPDM_STATUS_SUCCESS;
    } else {
        return LIBSPDM_STATUS_SEND_FAIL;
    }
}

static libspdm_return_t receive_message(
    void *spdm_context, size_t *response_size, void **response, uint64_t timeout)
{
    libspdm_test_context_t* spdm_test_context;
    uint8_t chunk_handle = CHUNK_GET_UNIT_TEST_CHUNK_HANDLE;
    static uint32_t current_case_id = 0;
    static bool error_large_response_sent = false;

    static spdm_message_header_t* sub_rsp = NULL;
    static size_t sub_rsp_size = 0;
    static size_t sub_rsp_copied = 0;
    static size_t sub_rsp_remaining = 0;
    static uint16_t chunk_seq_no = 0;

    spdm_message_header_t* spdm_request_header;
    spdm_chunk_response_response_t* chunk_rsp;
    spdm_chunk_response_response_14_t* chunk_rsp_14;
    size_t chunk_rsp_size;
    uint8_t* chunk_copy_to;
    size_t chunk_copy_size;
    size_t transport_header_size;
    void (*build_response_func)(void*, void*, size_t *);

    build_response_func = NULL;

    spdm_test_context = libspdm_get_test_context();
    spdm_request_header = (spdm_message_header_t*) m_libspdm_local_request_buffer;

    /* Start each case afresh, since a failed case can stop partway through a large response. */
    if (spdm_test_context->case_id != current_case_id) {
        current_case_id = spdm_test_context->case_id;
        sub_rsp = NULL;
        sub_rsp_size = 0;
        sub_rsp_copied = 0;
        sub_rsp_remaining = 0;
        chunk_seq_no = 0;
        error_large_response_sent = false;
    }

    if (spdm_test_context->case_id == 0x7) {
        /* This case only returns ERROR(RequestResynch), with an SPDMVersion that does not match
         * the request. */
        spdm_error_response_t* error_rsp;
        size_t error_rsp_size;

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        error_rsp = (void*) ((uint8_t*) *response + transport_header_size);
        error_rsp_size = sizeof(spdm_error_response_t) + sizeof(uint8_t);

        error_rsp->header.spdm_version = SPDM_MESSAGE_VERSION_10;
        error_rsp->header.request_response_code = SPDM_ERROR;
        error_rsp->header.param1 = SPDM_ERROR_CODE_REQUEST_RESYNCH;
        error_rsp->header.param2 = 0;

        libspdm_transport_test_encode_message(
            spdm_context, NULL, false, false,
            error_rsp_size, error_rsp,
            response_size, response);

        return LIBSPDM_STATUS_SUCCESS;
    }

    if (spdm_test_context->case_id == 0xD) {
        /* This case starts at the first CHUNK_GET. Each chunk fills the Requester's
         * DataTransferSize. */
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        chunk_rsp = (void*) ((uint8_t*) *response + transport_header_size);

        chunk_rsp->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        chunk_rsp->header.request_response_code = SPDM_CHUNK_RESPONSE;
        chunk_rsp->header.param1 = 0;
        chunk_rsp->header.param2 = chunk_handle;
        chunk_rsp->chunk_seq_no = chunk_seq_no;

        chunk_copy_to = (uint8_t*) (chunk_rsp + 1);
        chunk_copy_size = CHUNK_GET_REQUESTER_UNIT_TEST_LARGE_DATA_TRANSFER_SIZE
                          - sizeof(spdm_chunk_response_response_t);

        if (chunk_seq_no == 0) {
            sub_rsp_copied = 0;
            libspdm_write_uint32(chunk_copy_to, sizeof(m_libspdm_chunk_get_large_response));
            chunk_copy_to += sizeof(uint32_t);
            chunk_copy_size -= sizeof(uint32_t);
        }

        sub_rsp_remaining = sizeof(m_libspdm_chunk_get_large_response) - sub_rsp_copied;
        if (chunk_copy_size >= sub_rsp_remaining) {
            chunk_copy_size = sub_rsp_remaining;
            chunk_rsp->header.param1 = SPDM_CHUNK_GET_RESPONSE_ATTRIBUTE_LAST_CHUNK;
        }

        libspdm_copy_mem(chunk_copy_to,
                         *response_size - (chunk_copy_to - (uint8_t*) *response),
                         m_libspdm_chunk_get_large_response + sub_rsp_copied,
                         chunk_copy_size);

        sub_rsp_copied += chunk_copy_size;
        chunk_rsp->chunk_size = (uint32_t) chunk_copy_size;
        chunk_seq_no++;
        chunk_rsp_size = (size_t) (chunk_copy_to - (uint8_t*) chunk_rsp) + chunk_copy_size;

        libspdm_transport_test_encode_message(
            spdm_context, NULL, false, false,
            chunk_rsp_size, chunk_rsp,
            response_size, response);

        return LIBSPDM_STATUS_SUCCESS;
    }

    if ((spdm_test_context->case_id >= 0xE) && (spdm_test_context->case_id <= 0x11)) {
        /* These cases start at the first CHUNK_GET, and answer each CHUNK_GET with the chunk that
         * it names. Only the final CHUNK_RESPONSE of case 0x11 has LastChunk set. */
        const spdm_chunk_get_request_t *chunk_get_request;
        const uint32_t *chunk_sizes;
        size_t chunk_count;
        uint32_t large_size;
        uint32_t offset;
        uint16_t seq_no;
        size_t i;

        if (spdm_test_context->case_id == 0xE) {
            chunk_sizes = m_libspdm_chunk_get_no_last_chunk_size_e;
            chunk_count = LIBSPDM_ARRAY_SIZE(m_libspdm_chunk_get_no_last_chunk_size_e);
        } else if (spdm_test_context->case_id == 0xF) {
            chunk_sizes = m_libspdm_chunk_get_no_last_chunk_size_f;
            chunk_count = LIBSPDM_ARRAY_SIZE(m_libspdm_chunk_get_no_last_chunk_size_f);
        } else {
            chunk_sizes = m_libspdm_chunk_get_empty_chunk_size;
            chunk_count = LIBSPDM_ARRAY_SIZE(m_libspdm_chunk_get_empty_chunk_size);
        }
        large_size = 0;
        for (i = 0; i < chunk_count; i++) {
            large_size += chunk_sizes[i];
        }
        if (spdm_test_context->case_id >= 0x10) {
            large_size = sizeof(m_libspdm_chunk_get_no_last_response);
        }

        chunk_get_request = (const void *) m_libspdm_local_request_buffer;
        seq_no = chunk_get_request->chunk_seq_no;
        if ((chunk_get_request->header.request_response_code != SPDM_CHUNK_GET) ||
            (seq_no >= chunk_count)) {
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        m_libspdm_chunk_get_no_last_chunk_count++;

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        chunk_rsp = (void*) ((uint8_t*) *response + transport_header_size);

        chunk_rsp->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        chunk_rsp->header.request_response_code = SPDM_CHUNK_RESPONSE;
        chunk_rsp->header.param1 = 0;
        if ((spdm_test_context->case_id == 0x11) && (seq_no == chunk_count - 1)) {
            chunk_rsp->header.param1 = SPDM_CHUNK_GET_RESPONSE_ATTRIBUTE_LAST_CHUNK;
        }
        chunk_rsp->header.param2 = chunk_handle;
        chunk_rsp->chunk_seq_no = seq_no;

        chunk_copy_to = (uint8_t*) (chunk_rsp + 1);
        if (seq_no == 0) {
            libspdm_write_uint32(chunk_copy_to, large_size);
            chunk_copy_to += sizeof(uint32_t);
        }
        offset = 0;
        for (i = 0; i < seq_no; i++) {
            offset += chunk_sizes[i];
        }
        chunk_copy_size = chunk_sizes[seq_no];
        libspdm_copy_mem(chunk_copy_to,
                         *response_size - (chunk_copy_to - (uint8_t*) *response),
                         m_libspdm_chunk_get_no_last_response + offset,
                         chunk_copy_size);
        chunk_rsp->chunk_size = (uint32_t) chunk_copy_size;
        chunk_rsp_size = (size_t) (chunk_copy_to - (uint8_t*) chunk_rsp) + chunk_copy_size;

        libspdm_transport_test_encode_message(
            spdm_context, NULL, false, false,
            chunk_rsp_size, chunk_rsp,
            response_size, response);

        return LIBSPDM_STATUS_SUCCESS;
    }

    /* First response to the other cases is always an error large response */
    if (error_large_response_sent == false) {
        error_large_response_sent = true;

        spdm_error_response_t* error_rsp;
        size_t error_rsp_size;

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        error_rsp = (void*) ((uint8_t*) *response + transport_header_size);
        error_rsp_size = sizeof(spdm_error_response_t) + sizeof(uint8_t);

        error_rsp->header.spdm_version = spdm_request_header->spdm_version;
        error_rsp->header.request_response_code = SPDM_ERROR;
        error_rsp->header.param1 = SPDM_ERROR_CODE_LARGE_RESPONSE;
        error_rsp->header.param2 = 0;
        libspdm_write_uint16((uint8_t *)(error_rsp + 1), chunk_handle);

        libspdm_transport_test_encode_message(
            spdm_context, NULL, false, false,
            error_rsp_size, error_rsp,
            response_size, response);

        return LIBSPDM_STATUS_SUCCESS;
    }

    if (spdm_test_context->case_id == 0x1) {

        /* Refers to just the certificate portion in the cert response */
        static size_t sub_cert_index = 0;
        static size_t sub_cert_count = 0;

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        chunk_rsp = (void*) ((uint8_t*) *response + transport_header_size);

        chunk_rsp->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        chunk_rsp->header.request_response_code = SPDM_CHUNK_RESPONSE;
        chunk_rsp->header.param1 = 0;
        chunk_rsp->header.param2 = chunk_handle;

        chunk_copy_to = (uint8_t*) (chunk_rsp + 1);
        chunk_copy_size = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE
                          - sizeof(spdm_chunk_response_response_t);

        if (sub_rsp_copied == 0) {
            sub_rsp = (spdm_message_header_t*) m_libspdm_local_large_response_buffer;
            sub_rsp_size = sizeof(m_libspdm_local_large_response_buffer);
            libspdm_zero_mem(sub_rsp, sub_rsp_size);

            libspdm_requester_chunk_get_test_case1_build_certificates_response(
                spdm_context, sub_rsp, &sub_rsp_size, sub_cert_index, &sub_cert_count);

            sub_rsp_remaining = sub_rsp_size;
            sub_rsp_copied = 0;

            /* first chunk has size of large response */
            chunk_seq_no = 0;
            libspdm_write_uint32((uint8_t *)(chunk_rsp + 1), (uint32_t) sub_rsp_size);

            chunk_copy_to += sizeof(uint32_t);
            chunk_copy_size -= sizeof(uint32_t);
            chunk_copy_size = LIBSPDM_MIN(sub_rsp_remaining, chunk_copy_size);
            chunk_rsp_size = sizeof(spdm_chunk_response_response_t)
                             + sizeof(uint32_t) + chunk_copy_size;
        } else {
            chunk_copy_size = LIBSPDM_MIN(sub_rsp_remaining, chunk_copy_size);
            chunk_rsp_size = sizeof(spdm_chunk_response_response_t) + chunk_copy_size;
        }

        if (chunk_copy_size == sub_rsp_remaining) {
            chunk_rsp->header.param1 = SPDM_CHUNK_GET_RESPONSE_ATTRIBUTE_LAST_CHUNK;
        }

        libspdm_copy_mem(chunk_copy_to,
                         *response_size - (chunk_copy_to - (uint8_t*)*response),
                         (uint8_t*) sub_rsp + sub_rsp_copied,
                         chunk_copy_size);

        sub_rsp_copied += chunk_copy_size;
        sub_rsp_remaining -= chunk_copy_size;
        chunk_rsp->chunk_size = (uint32_t) chunk_copy_size;
        chunk_rsp->chunk_seq_no = chunk_seq_no;
        chunk_seq_no++;

        libspdm_transport_test_encode_message(
            spdm_context, NULL, false, false,
            chunk_rsp_size, chunk_rsp,
            response_size, response);

        if (sub_rsp_copied >= sub_rsp_size) {
            sub_cert_index++;
            sub_rsp = NULL;
            sub_rsp_size = 0;
            sub_rsp_copied = 0;
            sub_rsp_remaining = 0;
            chunk_seq_no = 0;
            error_large_response_sent = false;

            if (sub_cert_index == sub_cert_count) {
                sub_cert_index = 0;

                free(m_libspdm_local_certificate_chain_test_case_1);
                m_libspdm_local_certificate_chain_test_case_1 = NULL;
                m_libspdm_local_certificate_chain_size_test_case_1 = 0;
            }
        }

        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x2) {
        build_response_func = libspdm_requester_chunk_get_test_case2_build_measurements_response;
    } else if (spdm_test_context->case_id == 0x3) {
        build_response_func = libspdm_requester_chunk_get_test_case3_build_challenge_response;
    } else if (spdm_test_context->case_id == 0x4) {
        build_response_func = libspdm_requester_chunk_get_test_case4_build_digest_response;
    } else if (spdm_test_context->case_id == 0x5) {
        build_response_func = libspdm_requester_chunk_get_test_case5_case6_build_vendor_response;
    } else if (spdm_test_context->case_id == 0x6) {
        build_response_func = libspdm_requester_chunk_get_test_case5_case6_build_vendor_response;
    } else if (spdm_test_context->case_id == 0xC) {
        /* Return a single CHUNK_RESPONSE whose declared chunk_size is larger than the
         * number of bytes actually present in the received message. Reassembly must
         * reject it instead of reading past the response. */
        spdm_chunk_response_response_t* mal_rsp;
        size_t mal_rsp_size;
        uint32_t declared_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12 * 2;

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        mal_rsp = (void*) ((uint8_t*) *response + transport_header_size);

        /* Only the minimum-sized message is actually sent. */
        mal_rsp_size = SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12;
        libspdm_zero_mem(mal_rsp, mal_rsp_size);

        mal_rsp->header.spdm_version = spdm_request_header->spdm_version;
        mal_rsp->header.request_response_code = SPDM_CHUNK_RESPONSE;
        mal_rsp->header.param1 = SPDM_CHUNK_GET_RESPONSE_ATTRIBUTE_LAST_CHUNK;
        mal_rsp->header.param2 = chunk_handle;
        mal_rsp->chunk_seq_no = 0;
        /* Declared chunk_size equals the large message size, far more than is sent. */
        mal_rsp->chunk_size = declared_size;
        libspdm_write_uint32((uint8_t *)(mal_rsp + 1), declared_size);

        libspdm_transport_test_encode_message(
            spdm_context, NULL, false, false,
            mal_rsp_size, mal_rsp,
            response_size, response);

        return LIBSPDM_STATUS_SUCCESS;
    } else if (spdm_test_context->case_id == 0x8) {
        build_response_func = libspdm_requester_chunk_get_test_case8_build_digest_response;
    } else if (spdm_test_context->case_id == 0x9) {
        build_response_func = libspdm_requester_chunk_get_test_case4_build_digest_response;
    } else if (spdm_test_context->case_id == 0xA) {
        build_response_func = libspdm_requester_chunk_get_test_case8_build_digest_response;
    } else if (spdm_test_context->case_id == 0xB) {
        build_response_func =
            libspdm_requester_chunk_get_test_case11_build_capabilities_response;
    } else {
        LIBSPDM_ASSERT(0);
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    }

    if (build_response_func) {
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        chunk_rsp = (void*) ((uint8_t*) *response + transport_header_size);

        chunk_rsp->header.spdm_version = spdm_request_header->spdm_version;
        chunk_rsp->header.request_response_code = SPDM_CHUNK_RESPONSE;
        chunk_rsp->header.param1 = 0;
        chunk_rsp->header.param2 = chunk_handle;
        if (spdm_test_context->case_id == 0x9 || spdm_test_context->case_id == 0xA) {
            chunk_rsp->header.param2 = (uint8_t)(chunk_handle + 1);
        }

        chunk_copy_to = (uint8_t*) (chunk_rsp + 1);
        chunk_copy_size = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE
                          - sizeof(spdm_chunk_response_response_t);

        if (sub_rsp_copied == 0) {

            sub_rsp = (spdm_message_header_t*) m_libspdm_local_large_response_buffer;
            sub_rsp_size = sizeof(m_libspdm_local_large_response_buffer);
            if (spdm_test_context->case_id == 0x5 || spdm_test_context->case_id == 0x6) {
                sub_rsp =
                    (spdm_message_header_t*)
                    m_libspdm_local_response_buffer_for_chunk_seq_no_wrap_test;
                sub_rsp_size = sizeof(m_libspdm_local_response_buffer_for_chunk_seq_no_wrap_test);
            }
            libspdm_zero_mem(sub_rsp, sub_rsp_size);

            build_response_func(spdm_context, sub_rsp, &sub_rsp_size);

            sub_rsp_remaining = sub_rsp_size;
            sub_rsp_copied = 0;

            /* first chunk has size of large response */
            chunk_seq_no = 0;
            libspdm_write_uint32((uint8_t *)(chunk_rsp + 1), (uint32_t)sub_rsp_size);

            chunk_copy_to += sizeof(uint32_t);
            chunk_copy_size -= sizeof(uint32_t);
            chunk_copy_size = LIBSPDM_MIN(sub_rsp_remaining, chunk_copy_size);
            chunk_rsp_size = sizeof(spdm_chunk_response_response_t)
                             + sizeof(uint32_t) + chunk_copy_size;

            /* case_id 0x5 will only get 1 chunk message */
            if (spdm_test_context->case_id == 0x5) {
                sub_rsp_size = sub_rsp_copied;
            }

        } else {
            chunk_copy_size = LIBSPDM_MIN(sub_rsp_remaining, chunk_copy_size);
            chunk_rsp_size = sizeof(spdm_chunk_response_response_t) + chunk_copy_size;
        }

        if (chunk_copy_size == sub_rsp_remaining) {
            chunk_rsp->header.param1 = SPDM_CHUNK_GET_RESPONSE_ATTRIBUTE_LAST_CHUNK;
        }

        libspdm_copy_mem(chunk_copy_to,
                         *response_size - (chunk_copy_to - (uint8_t*) *response),
                         (uint8_t*) sub_rsp + sub_rsp_copied,
                         chunk_copy_size);

        sub_rsp_copied += chunk_copy_size;
        sub_rsp_remaining -= chunk_copy_size;
        chunk_rsp->chunk_size = (uint32_t) chunk_copy_size;
        if (spdm_request_header->spdm_version < SPDM_MESSAGE_VERSION_14) {
            chunk_rsp->chunk_seq_no = chunk_seq_no++;
        } else {
            chunk_rsp_14 = (spdm_chunk_response_response_14_t*) chunk_rsp;
            chunk_rsp_14->chunk_seq_no = chunk_seq_no++;
        }

        libspdm_transport_test_encode_message(
            spdm_context, NULL, false, false,
            chunk_rsp_size, chunk_rsp,
            response_size, response);

        if (sub_rsp_copied >= sub_rsp_size) {
            sub_rsp = NULL;
            sub_rsp_size = 0;
            sub_rsp_copied = 0;
            sub_rsp_remaining = 0;
            chunk_seq_no = 0;
            error_large_response_sent = false;
        }
        return LIBSPDM_STATUS_SUCCESS;
    }
    return LIBSPDM_STATUS_SEND_FAIL;

}
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static void req_chunk_get_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t cert_chain_size;
    uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;
    const uint8_t* root_cert;
    size_t root_cert_size;
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    size_t count;
    #endif

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_DIGESTS;
    spdm_context->connection_info.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);

    spdm_context->local_context.capability.flags |=  SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size
        = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;
    spdm_context->local_context.is_requester = true;

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo,
            g_libspdm_use_asym_algo, &data,
            &data_size, &hash, &hash_size)) {
        assert_true(false);
        return;
    }
    if (!libspdm_x509_get_cert_from_cert_chain(
            (uint8_t*) data + sizeof(spdm_cert_chain_t) + hash_size,
            data_size - sizeof(spdm_cert_chain_t) - hash_size, 0,
            &root_cert, &root_cert_size)) {
        assert_true(false);
        return;
    }
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "root cert data :\n"));
    libspdm_dump_hex(root_cert, root_cert_size);
    spdm_context->local_context.peer_root_cert_provision_size[0] = root_cert_size;

    spdm_context->local_context.peer_root_cert_provision[0] = root_cert;
    libspdm_reset_message_b(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->transcript.message_m.buffer_size =
        spdm_context->transcript.message_m.max_buffer_size;
    #endif
    cert_chain_size = sizeof(cert_chain);
    libspdm_zero_mem(cert_chain, sizeof(cert_chain));
    status = libspdm_get_certificate(spdm_context, NULL, 0, &cert_chain_size, cert_chain);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    count = (data_size + m_libspdm_local_req_msg_size_test_case_1 - 1) / m_libspdm_local_req_msg_size_test_case_1;
    assert_int_equal(spdm_context->transcript.message_b.buffer_size,
                     sizeof(spdm_get_certificate_request_t) * count +
                     sizeof(spdm_certificate_response_t) * count +
                     data_size);
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
    #else
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
    #endif
    free(data);
}
#endif
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
static void req_chunk_get_case2(void **state)
{
    /* Copied from Get Measurements Test Case 0x20 */
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    uint8_t number_of_block;
    uint32_t measurement_record_length;
    uint8_t measurement_record[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE];
    uint8_t request_attribute;
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x02;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size
        = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
            &data, &data_size, &hash, &hash_size)) {
        assert_true(false);
        return;
    }
    libspdm_reset_message_m(spdm_context, NULL);
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.measurement_spec = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(
        spdm_context->connection_info.peer_used_cert_chain[0].buffer,
        sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
        data, data_size);
    #else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    #endif
    request_attribute = 0;

    measurement_record_length = sizeof(measurement_record);
    status = libspdm_get_measurement(
        spdm_context, NULL, request_attribute,
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS,
        0, NULL, &number_of_block, &measurement_record_length,
        measurement_record);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_m.buffer_size,
                     sizeof(spdm_message_header_t) +
                     sizeof(spdm_measurements_response_t) +
                     2 * (sizeof(spdm_measurement_block_dmtf_t) +
                          libspdm_get_measurement_hash_size(
                              g_libspdm_use_measurement_hash_algo)) +
                     sizeof(uint16_t) + SPDM_NONCE_SIZE);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
    #else
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
    #endif
    free(data);
}
#endif

#if LIBSPDM_SEND_CHALLENGE_SUPPORT
/**
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_chunk_get_case3(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    /* Copied from Challenge Test Case 2*/
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void* data;
    size_t data_size;
    void* hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size
        = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;

    if (!libspdm_read_responder_public_certificate_chain(
            g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
            &data, &data_size, &hash, &hash_size)) {
        assert_true(false);
        return;
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(
        spdm_context->connection_info.peer_used_cert_chain[0].buffer,
        sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
        data, data_size);
    #else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data, data_size,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
    #endif

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    free(data);
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
    #else
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
    #endif
#else
    skip();
#endif
}
#endif /* LIBSPDM_SEND_CHALLENGE_SUPPORT */

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static void req_chunk_get_case4(void **state)
{
    /* Copied from Get Digests Test Case 2*/
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    libspdm_data_parameter_t parameter;
    uint8_t slot_mask;
    uint8_t slot_id;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];
    uint8_t my_total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];
    uint8_t* digest;
    size_t data_return_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size
        = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;

    libspdm_set_mem(
        m_libspdm_local_certificate_chain_test_case_4,
        sizeof(m_libspdm_local_certificate_chain_test_case_4),
        (uint8_t) (0xFF));
    libspdm_reset_message_b(spdm_context);

    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->transcript.message_m.buffer_size =
        spdm_context->transcript.message_m.max_buffer_size;
    #endif
    libspdm_zero_mem(total_digest_buffer, sizeof(total_digest_buffer));
    status = libspdm_get_digest(spdm_context, NULL, &slot_mask, &total_digest_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(slot_mask, 0xFF);
    libspdm_zero_mem(my_total_digest_buffer, sizeof(my_total_digest_buffer));
    digest = my_total_digest_buffer;
    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        libspdm_hash_all(g_libspdm_use_hash_algo,
                         m_libspdm_local_certificate_chain_test_case_4,
                         sizeof(m_libspdm_local_certificate_chain_test_case_4), digest);
        digest += libspdm_get_hash_size(g_libspdm_use_hash_algo);
    }
    assert_memory_equal(total_digest_buffer, my_total_digest_buffer,
                        sizeof(my_total_digest_buffer));

    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    data_return_size = sizeof(uint8_t);
    status = libspdm_get_data(spdm_context, LIBSPDM_DATA_PEER_SLOT_MASK,
                              &parameter, &slot_mask, &data_return_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(data_return_size, sizeof(uint8_t));
    assert_int_equal(slot_mask, 0xFF);

    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(
        spdm_context->transcript.message_b.buffer_size,
        sizeof(spdm_get_digest_request_t) +
        sizeof(spdm_digest_response_t) +
        libspdm_get_hash_size(spdm_context->connection_info
                              .algorithm.base_hash_algo) * SPDM_MAX_SLOT_COUNT);
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
    #endif
}
#endif

#if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES
static void req_chunk_get_case5(void **state)
{
    /* Copied from Vendor Request case 1*/
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint16_t standard_id = 6;
    uint8_t vendor_id_len = 2;
    uint8_t vendor_id[SPDM_MAX_VENDOR_ID_LENGTH] = {0xAA, 0xAA};
    uint32_t data_len = 16;
    uint8_t data[16];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    /* Large response need a large scratch buffer. */
    spdm_context->connection_info.capability.max_spdm_msg_size =
        BUFFER_SIZE_FOR_CHUNK_SEQ_NO_WRAP_TEST;
    spdm_context->local_context.capability.max_spdm_msg_size =
        BUFFER_SIZE_FOR_CHUNK_SEQ_NO_WRAP_TEST;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;
    spdm_context->local_context.capability.sender_data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;
    spdm_context->local_context.is_requester = true;

    libspdm_unit_test_resize_scratch_buffer(spdm_test_context);

    libspdm_set_mem(data, sizeof(data), 0xAA);

    status = libspdm_vendor_send_request_receive_response(spdm_context, NULL,
                                                          standard_id, vendor_id_len, vendor_id,
                                                          data_len, data,
                                                          &standard_id, &vendor_id_len, vendor_id,
                                                          &data_len, data);

    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
}

static void req_chunk_get_case6(void **state)
{
    #if ENABLE_CHUNK_SEQ_NO_WRAP_TEST
    /* Copied from Chunk Get Request case 5*/
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint16_t standard_id = 6;
    uint8_t vendor_id_len = 2;
    uint8_t vendor_id[SPDM_MAX_VENDOR_ID_LENGTH] = {0xAA, 0xAA};
    uint32_t data_len = 16;
    uint8_t data[16];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    /* Large response need a large scratch buffer. */
    spdm_context->connection_info.capability.max_spdm_msg_size =
        BUFFER_SIZE_FOR_CHUNK_SEQ_NO_WRAP_TEST;
    spdm_context->local_context.capability.max_spdm_msg_size =
        BUFFER_SIZE_FOR_CHUNK_SEQ_NO_WRAP_TEST;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    /* to pass the exam of max_chunk_data_transfer_size*/
    spdm_context->local_context.capability.data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE + 0x10;
    spdm_context->connection_info.capability.data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE + 0x10;
    spdm_context->local_context.capability.sender_data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE + 0x10;
    spdm_context->local_context.is_requester = true;

    libspdm_unit_test_resize_scratch_buffer(spdm_test_context);

    libspdm_set_mem(data, sizeof(data), 0xAA);

    status = libspdm_vendor_send_request_receive_response(spdm_context, NULL,
                                                          standard_id, vendor_id_len, vendor_id,
                                                          data_len, data,
                                                          &standard_id, &vendor_id_len, vendor_id,
                                                          &data_len, data);

    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
    #else
    skip();
    #endif /* ENABLE_CHUNK_SEQ_NO_WRAP_TEST */
}

static void req_chunk_get_case7(void **state)
{
    /* Copied from Chunk Get Request case 5*/
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint16_t standard_id = 6;
    uint8_t vendor_id_len = 2;
    uint8_t vendor_id[SPDM_MAX_VENDOR_ID_LENGTH] = {0xAA, 0xAA};
    uint32_t data_len = 16;
    uint8_t data[16];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    /* Large response need a large scratch buffer. */
    spdm_context->connection_info.capability.max_spdm_msg_size =
        BUFFER_SIZE_FOR_CHUNK_SEQ_NO_WRAP_TEST;
    spdm_context->local_context.capability.max_spdm_msg_size =
        BUFFER_SIZE_FOR_CHUNK_SEQ_NO_WRAP_TEST;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;
    spdm_context->connection_info.capability.data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;
    spdm_context->local_context.capability.sender_data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;
    spdm_context->local_context.is_requester = true;

    libspdm_unit_test_resize_scratch_buffer(spdm_test_context);

    libspdm_set_mem(data, sizeof(data), 0xAA);

    status = libspdm_vendor_send_request_receive_response(spdm_context, NULL,
                                                          standard_id, vendor_id_len, vendor_id,
                                                          data_len, data,
                                                          &standard_id, &vendor_id_len, vendor_id,
                                                          &data_len, data);

    assert_int_equal(status, LIBSPDM_STATUS_RESYNCH_PEER);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NOT_STARTED);
    /* The ERROR answers VENDOR_DEFINED_REQUEST itself, so no CHUNK_GET is sent. */
    assert_int_equal(((spdm_message_header_t *)m_libspdm_local_request_buffer)
                     ->request_response_code, SPDM_VENDOR_DEFINED_REQUEST);
}
#endif /* LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES */

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static void req_chunk_get_case8(void **state)
{
    /* Copied from Chunk Send Test Case 4, use spdm 1.4*/
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    libspdm_data_parameter_t parameter;
    uint8_t slot_mask;
    uint8_t slot_id;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];
    uint8_t my_total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];
    uint8_t* digest;
    size_t data_return_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size
        = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;

    libspdm_set_mem(
        m_libspdm_local_certificate_chain_test_case_4,
        sizeof(m_libspdm_local_certificate_chain_test_case_4),
        (uint8_t) (0xFF));
    libspdm_reset_message_b(spdm_context);

    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->transcript.message_m.buffer_size =
        spdm_context->transcript.message_m.max_buffer_size;
    #endif
    libspdm_zero_mem(total_digest_buffer, sizeof(total_digest_buffer));
    status = libspdm_get_digest(spdm_context, NULL, &slot_mask, &total_digest_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(slot_mask, 0xFF);
    libspdm_zero_mem(my_total_digest_buffer, sizeof(my_total_digest_buffer));
    digest = my_total_digest_buffer;
    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        libspdm_hash_all(g_libspdm_use_hash_algo,
                         m_libspdm_local_certificate_chain_test_case_4,
                         sizeof(m_libspdm_local_certificate_chain_test_case_4), digest);
        digest += libspdm_get_hash_size(g_libspdm_use_hash_algo);
    }
    assert_memory_equal(total_digest_buffer, my_total_digest_buffer,
                        sizeof(my_total_digest_buffer));

    parameter.location = LIBSPDM_DATA_LOCATION_CONNECTION;
    data_return_size = sizeof(uint8_t);
    status = libspdm_get_data(spdm_context, LIBSPDM_DATA_PEER_SLOT_MASK,
                              &parameter, &slot_mask, &data_return_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(data_return_size, sizeof(uint8_t));
    assert_int_equal(slot_mask, 0xFF);

    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(
        spdm_context->transcript.message_b.buffer_size,
        sizeof(spdm_get_digest_request_t) +
        sizeof(spdm_digest_response_t) +
        libspdm_get_hash_size(spdm_context->connection_info
                              .algorithm.base_hash_algo) * SPDM_MAX_SLOT_COUNT);
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, 0);
    #endif
}
#endif

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
static void req_chunk_get_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size
        = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;

    libspdm_set_mem(
        m_libspdm_local_certificate_chain_test_case_4,
        sizeof(m_libspdm_local_certificate_chain_test_case_4),
        (uint8_t) (0xFF));
    libspdm_reset_message_b(spdm_context);

    libspdm_zero_mem(total_digest_buffer, sizeof(total_digest_buffer));
    status = libspdm_get_digest(spdm_context, NULL, &slot_mask, &total_digest_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    /* The CHUNK_RESPONSE to CHUNK_GET is rejected. */
    assert_int_equal(((spdm_message_header_t *)m_libspdm_local_request_buffer)
                     ->request_response_code, SPDM_CHUNK_GET);
}

static void req_chunk_get_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size
        = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;

    libspdm_set_mem(
        m_libspdm_local_certificate_chain_test_case_4,
        sizeof(m_libspdm_local_certificate_chain_test_case_4),
        (uint8_t) (0xFF));
    libspdm_reset_message_b(spdm_context);

    libspdm_zero_mem(total_digest_buffer, sizeof(total_digest_buffer));
    status = libspdm_get_digest(spdm_context, NULL, &slot_mask, &total_digest_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    /* The CHUNK_RESPONSE to CHUNK_GET is rejected. */
    assert_int_equal(((spdm_message_header_t *)m_libspdm_local_request_buffer)
                     ->request_response_code, SPDM_CHUNK_GET);
}

static void req_chunk_get_case12(void **state)
{
    /* A CHUNK_RESPONSE that declares a chunk_size larger than the bytes actually
     * present must be rejected during reassembly, not read past the response. */
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    uint8_t slot_mask;
    uint8_t total_digest_buffer[LIBSPDM_MAX_HASH_SIZE * SPDM_MAX_SLOT_COUNT];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        (SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP
         | SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);

    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size
        = CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;

    libspdm_set_mem(
        m_libspdm_local_certificate_chain_test_case_4,
        sizeof(m_libspdm_local_certificate_chain_test_case_4),
        (uint8_t) (0xFF));
    libspdm_reset_message_b(spdm_context);

    libspdm_zero_mem(total_digest_buffer, sizeof(total_digest_buffer));
    status = libspdm_get_digest(spdm_context, NULL, &slot_mask, &total_digest_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);
}
#endif

/* Test chunked CAPABILITIES response with Supported Algorithms Block */
static void req_chunk_get_case11(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t supported_algs_buffer[1024];
    size_t supported_algs_length;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_VERSION;

    /* Pre-set chunk capability so that chunk handling works during get_capabilities */
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;

    spdm_context->local_context.capability.data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE;
    spdm_context->local_context.capability.ct_exponent = 0;

    supported_algs_length = sizeof(supported_algs_buffer);
    status = libspdm_get_capabilities_with_supported_algs(
        spdm_context, &supported_algs_length, supported_algs_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(
        spdm_context->connection_info.capability.flags &
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP,
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP);
    assert_int_equal(spdm_context->connection_info.capability.data_transfer_size,
                     CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE);
    assert_int_equal(spdm_context->connection_info.capability.max_spdm_msg_size,
                     LIBSPDM_MAX_SPDM_MSG_SIZE);
    assert_true(supported_algs_length > 0);
}

/**
 * Test 13: a 65550-byte response, when the Requester's DataTransferSize is 65549.
 * Expected behavior: the Requester retrieves the response with two CHUNK_GET requests.
 **/
static void req_chunk_get_case13(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_message_header_t *large_response;
    spdm_error_response_t *error_response;
    spdm_error_data_large_response_t *extend_error_data;
    size_t response_size;
    size_t i;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xD;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size =
        CHUNK_GET_REQUESTER_UNIT_TEST_LARGE_DATA_TRANSFER_SIZE;
    spdm_context->local_context.capability.max_spdm_msg_size =
        sizeof(m_libspdm_chunk_get_large_response);
    libspdm_unit_test_resize_scratch_buffer(spdm_test_context);

    for (i = 0; i < sizeof(m_libspdm_chunk_get_large_response); i++) {
        m_libspdm_chunk_get_large_response[i] = (uint8_t) i;
    }
    large_response = (spdm_message_header_t *) m_libspdm_chunk_get_large_response;
    large_response->spdm_version = SPDM_MESSAGE_VERSION_12;
    large_response->request_response_code = SPDM_VENDOR_DEFINED_RESPONSE;

    /* The Responder has answered a request with ERROR(LargeResponse). */
    libspdm_zero_mem(m_libspdm_chunk_get_large_response_buffer,
                     sizeof(m_libspdm_chunk_get_large_response_buffer));
    error_response = (spdm_error_response_t *) m_libspdm_chunk_get_large_response_buffer;
    error_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    error_response->header.request_response_code = SPDM_ERROR;
    error_response->header.param1 = SPDM_ERROR_CODE_LARGE_RESPONSE;
    error_response->header.param2 = 0;
    extend_error_data = (spdm_error_data_large_response_t *) (error_response + 1);
    extend_error_data->handle = CHUNK_GET_UNIT_TEST_CHUNK_HANDLE;
    response_size = sizeof(spdm_error_response_t) + sizeof(spdm_error_data_large_response_t);

    status = libspdm_handle_error_large_response(
        spdm_context, NULL, &response_size, m_libspdm_chunk_get_large_response_buffer,
        sizeof(m_libspdm_chunk_get_large_response_buffer), false);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(m_libspdm_chunk_get_large_response));
    assert_memory_equal(m_libspdm_chunk_get_large_response_buffer,
                        m_libspdm_chunk_get_large_response,
                        sizeof(m_libspdm_chunk_get_large_response));
    /* The last request was the second CHUNK_GET. */
    assert_int_equal(((spdm_message_header_t *)m_libspdm_local_request_buffer)
                     ->request_response_code, SPDM_CHUNK_GET);
    assert_int_equal(((spdm_chunk_get_request_t *)m_libspdm_local_request_buffer)
                     ->chunk_seq_no, 1);
    assert_false(spdm_context->chunk_context.get.chunk_in_use);
}

/**
 * Start a CHUNK_GET transfer for case 0xE to 0x11, with the given DataTransferSize, as if the
 * Responder had answered a request with ERROR(LargeResponse).
 **/
static libspdm_return_t libspdm_requester_chunk_get_no_last_chunk(
    libspdm_test_context_t *spdm_test_context, uint32_t data_transfer_size)
{
    libspdm_return_t status;
    libspdm_context_t *spdm_context;
    spdm_message_header_t *large_response;
    spdm_error_response_t *error_response;
    spdm_error_data_large_response_t *extend_error_data;
    size_t response_size;
    size_t i;

    spdm_context = spdm_test_context->spdm_context;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.data_transfer_size = data_transfer_size;
    spdm_context->local_context.capability.max_spdm_msg_size = LIBSPDM_MAX_SPDM_MSG_SIZE;
    libspdm_unit_test_resize_scratch_buffer(spdm_test_context);

    for (i = 0; i < sizeof(m_libspdm_chunk_get_no_last_response); i++) {
        m_libspdm_chunk_get_no_last_response[i] = (uint8_t) i;
    }
    large_response = (spdm_message_header_t *) m_libspdm_chunk_get_no_last_response;
    large_response->spdm_version = SPDM_MESSAGE_VERSION_12;
    large_response->request_response_code = SPDM_VENDOR_DEFINED_RESPONSE;
    m_libspdm_chunk_get_no_last_chunk_count = 0;

    libspdm_zero_mem(m_libspdm_chunk_get_no_last_response_buffer,
                     sizeof(m_libspdm_chunk_get_no_last_response_buffer));
    error_response = (spdm_error_response_t *) m_libspdm_chunk_get_no_last_response_buffer;
    error_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    error_response->header.request_response_code = SPDM_ERROR;
    error_response->header.param1 = SPDM_ERROR_CODE_LARGE_RESPONSE;
    error_response->header.param2 = 0;
    extend_error_data = (spdm_error_data_large_response_t *) (error_response + 1);
    extend_error_data->handle = CHUNK_GET_UNIT_TEST_CHUNK_HANDLE;
    response_size = sizeof(spdm_error_response_t) + sizeof(spdm_error_data_large_response_t);

    status = libspdm_handle_error_large_response(
        spdm_context, NULL, &response_size, m_libspdm_chunk_get_no_last_response_buffer,
        sizeof(m_libspdm_chunk_get_no_last_response_buffer), false);

    assert_false(spdm_context->chunk_context.get.chunk_in_use);

    return status;
}

/**
 * Test 14: the second CHUNK_RESPONSE carries the final bytes of the large response with LastChunk
 * clear.
 * Expected behavior: the Requester returns LIBSPDM_STATUS_INVALID_MSG_FIELD without another
 * CHUNK_GET.
 **/
static void req_chunk_get_case14(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = *state;
    spdm_test_context->case_id = 0xE;

    status = libspdm_requester_chunk_get_no_last_chunk(
        spdm_test_context, CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_libspdm_chunk_get_no_last_chunk_count, 2);
}

/**
 * Test 15: the first CHUNK_RESPONSE carries all 48 bytes of the large response with LastChunk
 * clear.
 * Expected behavior: the Requester returns LIBSPDM_STATUS_INVALID_MSG_FIELD without another
 * CHUNK_GET.
 **/
static void req_chunk_get_case15(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = *state;
    spdm_test_context->case_id = 0xF;

    status = libspdm_requester_chunk_get_no_last_chunk(
        spdm_test_context,
        (uint32_t) (sizeof(spdm_chunk_response_response_t) + sizeof(uint32_t) +
                    m_libspdm_chunk_get_no_last_chunk_size_f[0]));

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_libspdm_chunk_get_no_last_chunk_count, 1);
}

/**
 * Test 16: the second CHUNK_RESPONSE has ChunkSize 0 and LastChunk clear, while 30 bytes of the
 * large response remain.
 * Expected behavior: the Requester returns LIBSPDM_STATUS_INVALID_MSG_SIZE without another
 * CHUNK_GET.
 **/
static void req_chunk_get_case16(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = *state;
    spdm_test_context->case_id = 0x10;

    status = libspdm_requester_chunk_get_no_last_chunk(
        spdm_test_context, CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);
    assert_int_equal(m_libspdm_chunk_get_no_last_chunk_count, 2);
}

/**
 * Test 17: the second CHUNK_RESPONSE has ChunkSize 0 and LastChunk set, while 30 bytes of the
 * large response remain.
 * Expected behavior: the Requester returns LIBSPDM_STATUS_INVALID_MSG_FIELD without another
 * CHUNK_GET.
 **/
static void req_chunk_get_case17(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = *state;
    spdm_test_context->case_id = 0x11;

    status = libspdm_requester_chunk_get_no_last_chunk(
        spdm_test_context, CHUNK_GET_REQUESTER_UNIT_TEST_DATA_TRANSFER_SIZE);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_libspdm_chunk_get_no_last_chunk_count, 2);
}

int libspdm_req_chunk_get_test(void)
{
    /* Test the CHUNK_GET handlers in various requester handlers */
    const struct CMUnitTest test_cases[] = {
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        /* Request a certificate in portions */
        cmocka_unit_test(req_chunk_get_case1),
#endif
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
        /* Request all measurements */
        cmocka_unit_test(req_chunk_get_case2),
#endif
#if LIBSPDM_SEND_CHALLENGE_SUPPORT
        /* Request Challenge */
        cmocka_unit_test(req_chunk_get_case3),
#endif
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        /* Request Digests */
        cmocka_unit_test(req_chunk_get_case4),
#endif
#if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES
        /* Request Vendor Specific Response and chunk data size
         * exceed max_chunk_data_transfer_size
         */
        cmocka_unit_test(req_chunk_get_case5),
        /* Request Vendor Specific Response and chunk seq no wrapped */
        cmocka_unit_test(req_chunk_get_case6),
        /* Request Vendor Specific Response
         * and receive error code RequestResync */
        cmocka_unit_test(req_chunk_get_case7),
#endif
#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
        /* Request Digests with spdm 1.4 */
        cmocka_unit_test(req_chunk_get_case8),
        /* Reject CHUNK_RESPONSE with mismatched handle */
        cmocka_unit_test(req_chunk_get_case9),
        /* Reject CHUNK_RESPONSE with mismatched handle in spdm 1.4 */
        cmocka_unit_test(req_chunk_get_case10),
        /* Reject CHUNK_RESPONSE whose chunk_size exceeds the bytes received */
        cmocka_unit_test(req_chunk_get_case12),
#endif
        /* Chunked CAPABILITIES response with Supported Algorithms Block */
        cmocka_unit_test(req_chunk_get_case11),
        /* Response larger than 65532 bytes, with a DataTransferSize of 65549 */
        cmocka_unit_test(req_chunk_get_case13),
        /* Final bytes in a CHUNK_RESPONSE without LastChunk */
        cmocka_unit_test(req_chunk_get_case14),
        /* Whole response in the first CHUNK_RESPONSE, without LastChunk */
        cmocka_unit_test(req_chunk_get_case15),
        /* CHUNK_RESPONSE with ChunkSize 0, with LastChunk clear and then set */
        cmocka_unit_test(req_chunk_get_case16),
        cmocka_unit_test(req_chunk_get_case17),
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        true,
        send_message,
        receive_message,
    };

    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP*/
