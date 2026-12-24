/**
 *  Copyright Notice:
 *  Copyright 2024-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_secured_message_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP

static uint8_t m_response_total_key_pairs;
static uint8_t m_response_key_pair_id;
static uint16_t m_response_capabilities;
static uint16_t m_response_key_usage_capabilities;
static uint16_t m_response_current_key_usage;
static uint32_t m_response_asym_algo_capabilities;
static uint32_t m_response_current_asym_algo;
static uint8_t m_response_assoc_cert_slot_mask;

static const uint32_t m_session_id = 0xFFFFFFFF;
static uint8_t m_spdm_request_buffer[0x1000];

static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = libspdm_get_test_context();
    switch (spdm_test_context->case_id) {
    case 0x1:
    case 0x2:
    case 0x3:
    case 0x4:
    case 0x5:
    case 0x7:
        return LIBSPDM_STATUS_SUCCESS;
    case 0x6: {
        libspdm_return_t status;
        libspdm_session_info_t *session_info;
        uint32_t *message_session_id;
        bool is_app_message;
        void *spdm_request_buffer;
        size_t spdm_request_size;
        uint8_t request_buffer[0x1000];
        const spdm_get_key_pair_info_request_t *spdm_request;

        /* Workaround request being const. */
        libspdm_copy_mem(request_buffer, sizeof(request_buffer), request, request_size);

        session_info = libspdm_get_session_info_via_session_id(spdm_context, m_session_id);
        assert_non_null(session_info);

        /* Workaround: Use single context to encode message and then decode message. */
        ((libspdm_secured_message_context_t *)(session_info->secured_message_context))->
        application_secret.request_data_sequence_number--;

        spdm_request_buffer = m_spdm_request_buffer;
        spdm_request_size = sizeof(m_spdm_request_buffer);
        status = libspdm_transport_test_decode_message(spdm_context, &message_session_id,
                                                       &is_app_message, true,
                                                       request_size, request_buffer,
                                                       &spdm_request_size, &spdm_request_buffer);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        assert_non_null(message_session_id);
        assert_int_equal(*message_session_id, m_session_id);

        spdm_request = spdm_request_buffer;
        assert_int_equal(spdm_request->header.request_response_code, SPDM_GET_KEY_PAIR_INFO);
        return LIBSPDM_STATUS_SUCCESS;
    }
    default:
        return LIBSPDM_STATUS_SEND_FAIL;
    }
}

static libspdm_return_t receive_message(
    void *spdm_context, size_t *response_size, void **response, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = libspdm_get_test_context();
    switch (spdm_test_context->case_id) {
    case 0x1:
    case 0x5:
    case 0x6: {
        spdm_key_pair_info_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        uint8_t total_key_pairs;
        uint8_t key_pair_id;
        uint16_t public_key_info_len;
        uint16_t capabilities;
        uint16_t key_usage_capabilities;
        uint16_t current_key_usage;
        uint32_t asym_algo_capabilities;
        uint32_t current_asym_algo;
        uint8_t assoc_cert_slot_mask;

        uint8_t public_key_info_rsa2048[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
                                             0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};

        key_pair_id = 1;
        total_key_pairs = 1;
        public_key_info_len = (uint16_t)sizeof(public_key_info_rsa2048);

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);
        spdm_response_size = sizeof(spdm_key_pair_info_response_t) + public_key_info_len;

        capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
        key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
        current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
        asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
        current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;

        /*association with slot 1*/
        assoc_cert_slot_mask = 0x02;

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_KEY_PAIR_INFO;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;
        spdm_response->total_key_pairs = total_key_pairs;
        spdm_response->key_pair_id = key_pair_id;
        spdm_response->capabilities = capabilities;
        spdm_response->key_usage_capabilities = key_usage_capabilities;
        spdm_response->current_key_usage = current_key_usage;
        spdm_response->asym_algo_capabilities = asym_algo_capabilities;
        spdm_response->current_asym_algo = current_asym_algo;
        spdm_response->public_key_info_len = public_key_info_len;
        spdm_response->assoc_cert_slot_mask = assoc_cert_slot_mask;

        libspdm_copy_mem((void*)(spdm_response + 1), public_key_info_len,
                         public_key_info_rsa2048, public_key_info_len);

        if (spdm_test_context->case_id == 0x6) {
            uint32_t session_id;
            libspdm_session_info_t *session_info;
            uint8_t *scratch_buffer;
            size_t scratch_buffer_size;

            session_id = m_session_id;
            session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
            assert_non_null(session_info);

            /* For a secured message, copy the message from the sender buffer to the scratch
             * buffer. transport_message is always in sender buffer. */
            libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer,
                                       &scratch_buffer_size);
            libspdm_copy_mem(scratch_buffer + transport_header_size,
                             scratch_buffer_size - transport_header_size,
                             spdm_response, spdm_response_size);
            spdm_response = (void *)(scratch_buffer + transport_header_size);

            libspdm_transport_test_encode_message(spdm_context, &session_id, false,
                                                  false, spdm_response_size,
                                                  spdm_response, response_size,
                                                  response);

            /* Workaround: Use single context to encode message and then decode message. */
            ((libspdm_secured_message_context_t *)(session_info->secured_message_context))->
            application_secret.response_data_sequence_number--;
        } else {
            libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                                  false, spdm_response_size,
                                                  spdm_response, response_size,
                                                  response);
        }
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x2: {
        spdm_key_pair_info_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        uint16_t public_key_info_len;
        uint8_t public_key_info_rsa2048[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
                                             0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};

        public_key_info_len = (uint16_t)sizeof(public_key_info_rsa2048);

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);
        spdm_response_size = sizeof(spdm_key_pair_info_response_t) + public_key_info_len;

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_KEY_PAIR_INFO;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;
        spdm_response->total_key_pairs = m_response_total_key_pairs;
        spdm_response->key_pair_id = m_response_key_pair_id;
        spdm_response->capabilities = m_response_capabilities;
        spdm_response->key_usage_capabilities = m_response_key_usage_capabilities;
        spdm_response->current_key_usage = m_response_current_key_usage;
        spdm_response->asym_algo_capabilities = m_response_asym_algo_capabilities;
        spdm_response->current_asym_algo = m_response_current_asym_algo;
        spdm_response->public_key_info_len = public_key_info_len;
        spdm_response->assoc_cert_slot_mask = m_response_assoc_cert_slot_mask;


        libspdm_copy_mem((void*)(spdm_response + 1), public_key_info_len,
                         public_key_info_rsa2048, public_key_info_len);
        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x3: {
        spdm_key_pair_info_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        uint8_t total_key_pairs;
        uint8_t key_pair_id;
        uint16_t public_key_info_len;
        uint16_t capabilities;
        uint16_t key_usage_capabilities;
        uint16_t current_key_usage;
        uint32_t asym_algo_capabilities;
        uint32_t current_asym_algo;
        uint8_t assoc_cert_slot_mask;
        uint8_t *ptr;

        uint8_t public_key_info_rsa2048[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
                                             0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};

        key_pair_id = 1;
        total_key_pairs = 1;
        public_key_info_len = (uint16_t)sizeof(public_key_info_rsa2048);

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);
        spdm_response_size = sizeof(spdm_key_pair_info_response_t) + public_key_info_len +
                             sizeof(uint8_t) + 5 + sizeof(uint8_t) + 4;

        capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
        key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
        current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
        asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
        current_asym_algo = 0;

        /* association with slot 1 */
        assoc_cert_slot_mask = 0x02;

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_14;
        spdm_response->header.request_response_code = SPDM_KEY_PAIR_INFO;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;
        spdm_response->total_key_pairs = total_key_pairs;
        spdm_response->key_pair_id = key_pair_id;
        spdm_response->capabilities = capabilities;
        spdm_response->key_usage_capabilities = key_usage_capabilities;
        spdm_response->current_key_usage = current_key_usage;
        spdm_response->asym_algo_capabilities = asym_algo_capabilities;
        spdm_response->current_asym_algo = current_asym_algo;
        spdm_response->public_key_info_len = public_key_info_len;
        spdm_response->assoc_cert_slot_mask = assoc_cert_slot_mask;

        libspdm_copy_mem((void*)(spdm_response + 1), public_key_info_len,
                         public_key_info_rsa2048, public_key_info_len);

        ptr = (uint8_t *)(spdm_response + 1) + public_key_info_len;
        *ptr = 5;
        ptr += sizeof(uint8_t);

        /* First 4 bytes carry ML_DSA_44 capability, 5th byte is non-zero to expose cursor bugs. */
        ptr[0] = 0x01;
        ptr[1] = 0x00;
        ptr[2] = 0x00;
        ptr[3] = 0x00;
        ptr[4] = 0x04;
        ptr += 5;

        *ptr = 4;
        ptr += sizeof(uint8_t);

        ptr[0] = 0x01;
        ptr[1] = 0x00;
        ptr[2] = 0x00;
        ptr[3] = 0x00;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x7: {
        spdm_key_pair_info_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint16_t public_key_info_len;
        uint8_t *ptr;

        /* AlgorithmIdentifier of ML-DSA-44 (id-ml-dsa-44, 2.16.840.1.101.3.4.3.17). */
        uint8_t public_key_info_mldsa44[] = {0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
                                             0x03, 0x04, 0x03, 0x11};

        public_key_info_len = (uint16_t)sizeof(public_key_info_mldsa44);

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);
        spdm_response_size = sizeof(spdm_key_pair_info_response_t) + public_key_info_len +
                             sizeof(uint8_t) + 4 + sizeof(uint8_t) + 4;

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_14;
        spdm_response->header.request_response_code = SPDM_KEY_PAIR_INFO;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;
        spdm_response->total_key_pairs = 1;
        spdm_response->key_pair_id = 1;
        spdm_response->capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
        spdm_response->key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
        spdm_response->current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
        /* A PQC-only key pair: no traditional asymmetric algorithm at all. */
        spdm_response->asym_algo_capabilities = 0;
        spdm_response->current_asym_algo = 0;
        spdm_response->public_key_info_len = public_key_info_len;
        /* association with slot 1 */
        spdm_response->assoc_cert_slot_mask = 0x02;

        libspdm_copy_mem((void*)(spdm_response + 1), public_key_info_len,
                         public_key_info_mldsa44, public_key_info_len);

        ptr = (uint8_t *)(spdm_response + 1) + public_key_info_len;
        /* PqcAsymAlgoCapLen and PqcAsymAlgoCapabilities = ML_DSA_44 */
        *ptr = 4;
        ptr += sizeof(uint8_t);
        libspdm_write_uint32(ptr, SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_44);
        ptr += 4;
        /* CurrentPqcAsymAlgoLen and CurrentPqcAsymAlgo = ML_DSA_44 */
        *ptr = 4;
        ptr += sizeof(uint8_t);
        libspdm_write_uint32(ptr, SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_44);

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x4: {
        spdm_key_pair_info_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        /* Truncated response carrying only the SPDM header. total_key_pairs and
         * key_pair_id are absent. */
        spdm_response_size = sizeof(spdm_message_header_t);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_KEY_PAIR_INFO;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    default:
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    }
}

/**
 * Test 1: Successful response to get key pair info
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void req_get_key_pair_info_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t key_pair_id;
    uint8_t associated_slot_id;
    uint8_t total_key_pairs;
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[SPDM_MAX_PUBLIC_KEY_INFO_LEN];

    key_pair_id = 1;
    associated_slot_id = 1;
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_KEY_PAIR_INFO_CAP;

    spdm_context->connection_info.peer_key_pair_id[associated_slot_id] = key_pair_id;
    public_key_info_len = SPDM_MAX_PUBLIC_KEY_INFO_LEN;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(capabilities, SPDM_KEY_PAIR_CAP_GEN_KEY_CAP);
    assert_int_equal(key_usage_capabilities, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE);
    assert_int_equal(current_key_usage, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE);
    assert_int_equal(asym_algo_capabilities, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);
    assert_int_equal(current_asym_algo, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);
}

/**
 * Test 2: The collection of multiple sub-cases for invalid combination.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_FIELD return code
 **/
static void req_get_key_pair_info_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t key_pair_id;
    uint8_t associated_slot_id;
    uint8_t total_key_pairs;
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[SPDM_MAX_PUBLIC_KEY_INFO_LEN];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    spdm_test_context->case_id = 0x2;
    public_key_info_len = SPDM_MAX_PUBLIC_KEY_INFO_LEN;

    /* Sub Case 1: key_pair_id > total_key_pairs*/
    key_pair_id = 2;
    associated_slot_id = 1;
    spdm_context->connection_info.peer_key_pair_id[associated_slot_id] = key_pair_id;

    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 2;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities =SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    /* Sub Case 2: responder and requester, the KeyPairID are not consistent.*/
    key_pair_id = 0xA0;
    associated_slot_id = 1;
    spdm_context->connection_info.peer_key_pair_id[associated_slot_id] = key_pair_id;

    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities =SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    /* Sub Case 3: not set capabilities.*/
    key_pair_id = 1;
    associated_slot_id = 1;
    spdm_context->connection_info.peer_key_pair_id[associated_slot_id] = key_pair_id;

    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = 0;
    m_response_key_usage_capabilities =SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(capabilities, 0);
    assert_int_equal(key_usage_capabilities, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE);
    assert_int_equal(current_key_usage, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE);
    assert_int_equal(asym_algo_capabilities, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);
    assert_int_equal(current_asym_algo, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);

    /* Sub Case 4: This bit shall not be set if CertAssocCap is not set.
     *              Set the ShareableCap bit and not set the CertAssocCap bit.*/
    key_pair_id = 1;
    associated_slot_id = 1;
    spdm_context->connection_info.peer_key_pair_id[associated_slot_id] = key_pair_id;

    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;

    m_response_capabilities = 0;
    m_response_capabilities |= SPDM_KEY_PAIR_CAP_SHAREABLE_CAP;
    m_response_capabilities &= ~SPDM_KEY_PAIR_CAP_CERT_ASSOC_CAP;

    m_response_key_usage_capabilities =SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    /* Sub Case 5: KeyUsageCapabilities at least one bit shall be set, not set KeyUsageCapabilities.*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities =0;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    /* Sub Case 6: KeyUsageCapabilities Set multiple bits.*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE |
                                        SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE |
                                        SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE |
                                        SPDM_KEY_USAGE_BIT_MASK_ENDPOINT_INFO_USE |
                                        SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE |
                                        SPDM_KEY_USAGE_BIT_MASK_VENDOR_KEY_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(capabilities, SPDM_KEY_PAIR_CAP_GEN_KEY_CAP);
    assert_int_equal(key_usage_capabilities, SPDM_KEY_USAGE_BIT_MASK);
    assert_int_equal(current_key_usage, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE);
    assert_int_equal(asym_algo_capabilities, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);
    assert_int_equal(current_asym_algo, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);

    /* Sub Case 7: not set CurrentKeyUsage*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = 0;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(capabilities, SPDM_KEY_PAIR_CAP_GEN_KEY_CAP);
    assert_int_equal(key_usage_capabilities, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE);
    assert_int_equal(current_key_usage, 0);
    assert_int_equal(asym_algo_capabilities, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);
    assert_int_equal(current_asym_algo, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);

    /* Sub Case 8:  CurrentKeyUsage Set multiple bits.*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE |
                                   SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE |
                                   SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE |
                                   SPDM_KEY_USAGE_BIT_MASK_ENDPOINT_INFO_USE |
                                   SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE |
                                   SPDM_KEY_USAGE_BIT_MASK_VENDOR_KEY_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    /* Sub Case 9:  CurrentKeyUsage and KeyUsageCapabilities, Set multiple bits.*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE |
                                        SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE |
                                   SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(capabilities, SPDM_KEY_PAIR_CAP_GEN_KEY_CAP);
    assert_int_equal(key_usage_capabilities, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE |
                     SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE);
    assert_int_equal(current_key_usage, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE |
                     SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE);
    assert_int_equal(asym_algo_capabilities, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);
    assert_int_equal(current_asym_algo, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);

    /* Sub Case 10: CurrentKeyUsage and KeyUsageCapabilities are not consistent.*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    /* Sub Case 11: AsymAlgoCapabilities, at least one bit shall be set.not set AsymAlgoCapabilities*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = 0;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    /* Sub Case 12: AsymAlgoCapabilities Set multiple bits.*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048 |
                                        SPDM_KEY_PAIR_ASYM_ALGO_CAP_ED448;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(capabilities, SPDM_KEY_PAIR_CAP_GEN_KEY_CAP);
    assert_int_equal(key_usage_capabilities, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE);
    assert_int_equal(current_key_usage, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE);
    assert_int_equal(asym_algo_capabilities, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048 |
                     SPDM_KEY_PAIR_ASYM_ALGO_CAP_ED448);
    assert_int_equal(current_asym_algo, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);

    /* Sub Case 13: CurrentAsymAlgo Set bits more than one bit.*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048 |
                                   SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA3072;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    /* Sub Case 14: AsymAlgoCapabilities and AsymAlgoCapabilities are not consistent.*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = SPDM_KEY_PAIR_CAP_GEN_KEY_CAP;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA3072;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0x2;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    /* Sub Case 15: AssocCertSlotMask set more than one bit, but ShareableCap is not set.*/
    m_response_total_key_pairs = 1;
    m_response_key_pair_id = 1;
    m_response_capabilities = 0;
    m_response_key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_response_asym_algo_capabilities = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_response_current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    /* association with slot 1*/
    m_response_assoc_cert_slot_mask = 0xFF;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

/**
 * Test 3: SPDM 1.4 KEY_PAIR_INFO parser must advance using raw PQC lengths.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void req_get_key_pair_info_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t key_pair_id;
    uint8_t associated_slot_id;
    uint8_t total_key_pairs;
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[SPDM_MAX_PUBLIC_KEY_INFO_LEN];

    key_pair_id = 1;
    associated_slot_id = 1;
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_KEY_PAIR_INFO_CAP;

    spdm_context->connection_info.peer_key_pair_id[associated_slot_id] = key_pair_id;
    public_key_info_len = SPDM_MAX_PUBLIC_KEY_INFO_LEN;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(pqc_asym_algo_capabilities, SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_44);
    assert_int_equal(current_pqc_asym_algo, SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_44);
}

/**
 * Test 4: Response truncated to the SPDM header, so total_key_pairs and key_pair_id
 *         are not present.
 * Expected Behavior: rejected with LIBSPDM_STATUS_INVALID_MSG_SIZE, without reading
 *                    the absent fields.
 **/
static void req_get_key_pair_info_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t key_pair_id;
    uint8_t associated_slot_id;
    uint8_t total_key_pairs;
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[SPDM_MAX_PUBLIC_KEY_INFO_LEN];

    key_pair_id = 1;
    associated_slot_id = 1;
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_KEY_PAIR_INFO_CAP;

    spdm_context->connection_info.peer_key_pair_id[associated_slot_id] = key_pair_id;
    public_key_info_len = SPDM_MAX_PUBLIC_KEY_INFO_LEN;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_SIZE);
}

/**
 * Test 5: The Requester's PublicKeyInfo buffer is smaller than the KEY_PAIR_INFO response's
 * PublicKeyInfoLen.
 * Expected Behavior: get a LIBSPDM_STATUS_BUFFER_TOO_SMALL return code
 **/
static void req_get_key_pair_info_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t key_pair_id;
    uint8_t associated_slot_id;
    uint8_t total_key_pairs;
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[SPDM_MAX_PUBLIC_KEY_INFO_LEN];

    key_pair_id = 1;
    associated_slot_id = 1;
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_KEY_PAIR_INFO_CAP;

    spdm_context->connection_info.peer_key_pair_id[associated_slot_id] = key_pair_id;

    /* Case 0x5 responds with the same 15-byte RSA 2048 PublicKeyInfo as case 0x1. */
    public_key_info_len = 14;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
}

/**
 * Test 6: Successful response to get key pair info in a session when the L1/L2 transcripts of the
 * session and of the connection are not empty.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, and the L1/L2 transcript of the
 * session is reset, but not that of the connection.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled or LIBSPDM_AEAD_AES_256_GCM_SUPPORT is disabled, as the case runs in a session that
 * uses AES-256-GCM.
 **/
static void req_get_key_pair_info_case6(void **state)
{
#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) && \
    (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    libspdm_session_info_t *session_info;
    uint8_t total_key_pairs;
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[SPDM_MAX_PUBLIC_KEY_INFO_LEN];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_KEY_PAIR_INFO_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    session_id = m_session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_unit_test_append_message_m(spdm_context, NULL);
    libspdm_unit_test_append_message_m(spdm_context, session_info);

    public_key_info_len = SPDM_MAX_PUBLIC_KEY_INFO_LEN;
    status = libspdm_get_key_pair_info(spdm_context, &session_id, 1, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, session_info));
    assert_false(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
#else
    skip();
#endif
}

/**
 * Test 7: SPDM 1.4 KEY_PAIR_INFO of a PQC-only key pair: AsymAlgoCapabilities is 0 and
 *         PqcAsymAlgoCapabilities is not. DSP0274 1.4 requires at least one bit set in
 *         AsymAlgoCapabilities or PqcAsymAlgoCapabilities, not in each of them.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void req_get_key_pair_info_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t key_pair_id;
    uint8_t associated_slot_id;
    uint8_t total_key_pairs;
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[SPDM_MAX_PUBLIC_KEY_INFO_LEN];

    key_pair_id = 1;
    associated_slot_id = 1;
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_KEY_PAIR_INFO_CAP;

    spdm_context->connection_info.peer_key_pair_id[associated_slot_id] = key_pair_id;
    public_key_info_len = SPDM_MAX_PUBLIC_KEY_INFO_LEN;

    status = libspdm_get_key_pair_info(spdm_context, NULL, key_pair_id, &total_key_pairs,
                                       &capabilities, &key_usage_capabilities, &current_key_usage,
                                       &asym_algo_capabilities, &current_asym_algo,
                                       &pqc_asym_algo_capabilities, &current_pqc_asym_algo,
                                       &assoc_cert_slot_mask, &public_key_info_len,
                                       public_key_info);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(asym_algo_capabilities, 0);
    assert_int_equal(current_asym_algo, 0);
    assert_int_equal(pqc_asym_algo_capabilities, SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_44);
    assert_int_equal(current_pqc_asym_algo, SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_44);
}

int libspdm_req_get_key_pair_info_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Successful response to get key pair info, key_pair_id is 1*/
        cmocka_unit_test(req_get_key_pair_info_case1),
        /* The collection of multiple sub-cases for invalid combination.*/
        cmocka_unit_test(req_get_key_pair_info_case2),
        /* SPDM 1.4 oversized PQC length uses raw_len for cursor advancement */
        cmocka_unit_test(req_get_key_pair_info_case3),
        /* Header-only response is rejected before reading the body fields */
        cmocka_unit_test(req_get_key_pair_info_case4),
        /* The Requester's PublicKeyInfo buffer is too small */
        cmocka_unit_test(req_get_key_pair_info_case5),
        /* Successful response in a session resets the session's L1/L2 */
        cmocka_unit_test_setup(req_get_key_pair_info_case6, libspdm_unit_test_reset_context),
        /* SPDM 1.4 PQC-only key pair: AsymAlgoCapabilities is 0 */
        cmocka_unit_test_setup(req_get_key_pair_info_case7, libspdm_unit_test_reset_context),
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

#endif /*LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP*/
