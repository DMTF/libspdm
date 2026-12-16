/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_SEND_CHALLENGE_SUPPORT)

static uint8_t m_requester_context[SPDM_REQ_CONTEXT_SIZE];

/**
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void rsp_encap_challenge_case1(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_challenge_auth_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_SENDER_BUFFER_SIZE];
    uint8_t *ptr;
    size_t response_size;
    size_t sig_size;
    bool need_continue;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    libspdm_reset_message_mut_c(spdm_context);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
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
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif
    spdm_context->encap_context.req_slot_id = 0;

    sig_size = libspdm_get_asym_signature_size(g_libspdm_use_req_asym_algo);
    response_size = sizeof(spdm_challenge_auth_response_t) +
                    libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                    SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 + sig_size;
    spdm_response = (void *)temp_buf;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = (1 << 0);

    ptr = (void *)(spdm_response + 1);
    libspdm_hash_all(g_libspdm_use_hash_algo, data, data_size, ptr);
    ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
    ptr += SPDM_NONCE_SIZE;

    libspdm_write_uint16(ptr, 0);
    ptr += sizeof(uint16_t);

    libspdm_requester_data_sign(
        spdm_context,
        spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_CHALLENGE_AUTH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, (uint8_t*)spdm_response, response_size - sig_size,
            ptr, &sig_size);

    status =  libspdm_process_encap_response_challenge_auth(spdm_context, response_size,
                                                            spdm_response,
                                                            &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    /* Completion of CHALLENGE sets M1/M2 to null. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_mut_c.buffer_size, 0);
#else
    assert_null(spdm_context->transcript.digest_context_mut_m1m2);
#endif
    free(data);
#else
    skip();
#endif
}

static void rsp_encap_challenge_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_error_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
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
    spdm_context->encap_context.req_slot_id = 0;

    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;

    response_size = sizeof(spdm_error_response_t);
    spdm_response = (void *)temp_buf;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response->header.request_response_code = SPDM_ERROR;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;

    status =   libspdm_process_encap_response_challenge_auth(spdm_context, response_size,
                                                             spdm_response,
                                                             NULL);
    assert_int_equal(status, LIBSPDM_STATUS_ERROR_PEER);
    free(data);
}


static void rsp_encap_challenge_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_challenge_auth_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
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
    spdm_context->encap_context.req_slot_id = 0;

    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;

    response_size = sizeof(spdm_error_response_t);
    spdm_response = (void *)temp_buf;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;

    status =   libspdm_process_encap_response_challenge_auth(spdm_context, response_size,
                                                             spdm_response,
                                                             NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    free(data);
}

static void rsp_encap_challenge_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_challenge_auth_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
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
    spdm_context->encap_context.req_slot_id = 0;

    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size;
    spdm_context->local_context.local_cert_chain_provision[0] = data;

    response_size = sizeof(spdm_error_response_t);
    spdm_response = (void *)temp_buf;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;

    status =   libspdm_process_encap_response_challenge_auth(spdm_context, response_size,
                                                             spdm_response,
                                                             NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    free(data);
}

static void rsp_encap_challenge_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_challenge_auth_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    size_t sig_size;
    uint8_t *ptr;
    bool need_continue;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    if (!libspdm_read_requester_public_key(g_libspdm_use_req_asym_algo, &data, &data_size)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.peer_public_key_provision = data;
    spdm_context->local_context.peer_public_key_provision_size = data_size;

    spdm_context->encap_context.req_slot_id = 0xFF;

    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);

    sig_size = libspdm_get_asym_signature_size(g_libspdm_use_req_asym_algo);
    response_size = sizeof(spdm_challenge_auth_response_t) +
                    libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                    SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 + sig_size;
    spdm_response = (void *)temp_buf;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
    spdm_response->header.param1 = (0xFF & SPDM_CHALLENGE_AUTH_RESPONSE_ATTRIBUTE_SLOT_ID_MASK);
    spdm_response->header.param2 = 0;

    ptr = (void *)(spdm_response + 1);
    libspdm_hash_all(g_libspdm_use_hash_algo, data, data_size, ptr);
    ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
    ptr += SPDM_NONCE_SIZE;

    libspdm_write_uint16(ptr, 0);
    ptr += sizeof(uint16_t);

    libspdm_requester_data_sign(
        spdm_context,
        spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_CHALLENGE_AUTH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, (uint8_t*)spdm_response, response_size - sig_size,
            ptr, &sig_size);

    status = libspdm_process_encap_response_challenge_auth(spdm_context, response_size,
                                                           spdm_response,
                                                           &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    free(data);
}

/**
 * Test 6: Successful case , With the correct challenge context field
 * Expected Behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void rsp_encap_challenge_case6(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_challenge_auth_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_SENDER_BUFFER_SIZE];
    uint8_t *ptr;
    size_t response_size;
    size_t sig_size;
    bool need_continue;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data,
                                                         &data_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    libspdm_reset_message_mut_c(spdm_context);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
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
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif
    spdm_context->encap_context.req_slot_id = 0;
    libspdm_set_mem(m_requester_context, SPDM_REQ_CONTEXT_SIZE, 0xAA);
    libspdm_copy_mem(spdm_context->encap_context.req_context, SPDM_REQ_CONTEXT_SIZE,
                     m_requester_context, SPDM_REQ_CONTEXT_SIZE);


    sig_size = libspdm_get_asym_signature_size(g_libspdm_use_req_asym_algo);
    response_size = sizeof(spdm_challenge_auth_response_t) +
                    libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                    SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 + SPDM_REQ_CONTEXT_SIZE + sig_size;
    spdm_response = (void *)temp_buf;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = (1 << 0);

    ptr = (void *)(spdm_response + 1);
    libspdm_hash_all(g_libspdm_use_hash_algo, data, data_size, ptr);
    ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
    ptr += SPDM_NONCE_SIZE;

    libspdm_write_uint16(ptr, 0);
    ptr += sizeof(uint16_t);

    libspdm_set_mem(ptr, SPDM_REQ_CONTEXT_SIZE, 0xAA);
    ptr += SPDM_REQ_CONTEXT_SIZE;

    libspdm_requester_data_sign(
        spdm_context,
        spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_CHALLENGE_AUTH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, (uint8_t*)spdm_response, response_size - sig_size,
            ptr, &sig_size);

    status =  libspdm_process_encap_response_challenge_auth(spdm_context, response_size,
                                                            spdm_response,
                                                            &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_mut_c.buffer_size, 0);
#else
    assert_null(spdm_context->transcript.digest_context_mut_m1m2);
#endif
    free(data);
#else
    skip();
#endif
}

/**
 * Test 7: build an encapsulated CHALLENGE with and without a RequesterContext.
 * Expected Behavior: the RequesterContext that is sent is also recorded in the encapsulated
 * context, since libspdm_process_encap_response_challenge_auth checks CHALLENGE_AUTH against it.
 **/
static void rsp_encap_challenge_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t encap_request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t encap_request_size;
    uint8_t zero_context[SPDM_REQ_CONTEXT_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->last_spdm_request_session_id_valid = false;
    libspdm_reset_message_mut_c(spdm_context);

    libspdm_set_mem(m_requester_context, SPDM_REQ_CONTEXT_SIZE, 0xAA);
    libspdm_zero_mem(spdm_context->encap_context.req_context, SPDM_REQ_CONTEXT_SIZE);

    encap_request_size = sizeof(encap_request);
    status = libspdm_get_encap_request_challenge(spdm_context, 0, m_requester_context,
                                                 &encap_request_size, encap_request);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(encap_request_size, sizeof(spdm_challenge_request_t) + SPDM_REQ_CONTEXT_SIZE);

    /* The context is placed in the request that is sent to the Requester ... */
    assert_memory_equal((uint8_t *)encap_request + sizeof(spdm_challenge_request_t),
                        m_requester_context, SPDM_REQ_CONTEXT_SIZE);
    /* ... and recorded so that the CHALLENGE_AUTH response can be verified against it. */
    assert_memory_equal(spdm_context->encap_context.req_context, m_requester_context,
                        SPDM_REQ_CONTEXT_SIZE);

    /* A NULL RequesterContext sends, and records, all zeros. */
    libspdm_zero_mem(zero_context, SPDM_REQ_CONTEXT_SIZE);
    libspdm_reset_message_mut_c(spdm_context);

    encap_request_size = sizeof(encap_request);
    status = libspdm_get_encap_request_challenge(spdm_context, 0, NULL,
                                                 &encap_request_size, encap_request);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_memory_equal((uint8_t *)encap_request + sizeof(spdm_challenge_request_t),
                        zero_context, SPDM_REQ_CONTEXT_SIZE);
    assert_memory_equal(spdm_context->encap_context.req_context, zero_context,
                        SPDM_REQ_CONTEXT_SIZE);
}

/**
 * Test 8: the slot of the Requester's certificate chain is bounds-checked.
 * Expected Behavior: a slot that is not less than SPDM_MAX_SLOT_COUNT is rejected with
 * LIBSPDM_STATUS_INVALID_PARAMETER before anything is recorded, as CHALLENGE_AUTH would otherwise
 * be verified against per-slot state that has no such entry. 0xFF, which designates the
 * Requester's provisioned public key, and the highest valid slot are accepted and placed in the
 * request.
 **/
static void rsp_encap_challenge_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_challenge_request_t *spdm_request;
    uint8_t encap_request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t encap_request_size;
    size_t index;
    const uint8_t invalid_slot_id[] = { SPDM_MAX_SLOT_COUNT, 0xF, 0xFE };
    const uint8_t valid_slot_id[] = { SPDM_MAX_SLOT_COUNT - 1, 0xFF };

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->last_spdm_request_session_id_valid = false;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(invalid_slot_id); index++) {
        spdm_context->encap_context.req_slot_id = 0;

        encap_request_size = sizeof(encap_request);
        status = libspdm_get_encap_request_challenge(spdm_context, invalid_slot_id[index], NULL,
                                                     &encap_request_size, encap_request);
        assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

        /* The slot was not recorded. */
        assert_int_equal(spdm_context->encap_context.req_slot_id, 0);
    }

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(valid_slot_id); index++) {
        libspdm_reset_message_mut_c(spdm_context);

        encap_request_size = sizeof(encap_request);
        status = libspdm_get_encap_request_challenge(spdm_context, valid_slot_id[index], NULL,
                                                     &encap_request_size, encap_request);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        spdm_request = (const void *)encap_request;
        assert_int_equal(spdm_request->header.param1, valid_slot_id[index]);
        assert_int_equal(spdm_context->encap_context.req_slot_id, valid_slot_id[index]);
    }

    spdm_context->encap_context.req_slot_id = 0;
}

/* Prepare an encapsulated CHALLENGE for slot 0 and build the Requester's CHALLENGE_AUTH response
 * to it, which carries the hash of the given certificate chain. The signature is never checked
 * against a key, so it is all zeros. Returns the size of the response. */
static size_t build_challenge_auth(libspdm_context_t *spdm_context, const void *cert_chain,
                                   size_t cert_chain_size, uint8_t *buffer, size_t buffer_size)
{
    spdm_challenge_auth_response_t *spdm_response;
    uint8_t *ptr;
    size_t hash_size;
    size_t sig_size;
    size_t response_size;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    libspdm_reset_message_mut_c(spdm_context);
    spdm_context->encap_context.req_slot_id = 0;

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    sig_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    response_size = sizeof(spdm_challenge_auth_response_t) + hash_size + SPDM_NONCE_SIZE +
                    sizeof(uint16_t) + sig_size;
    assert_true(response_size <= buffer_size);
    libspdm_zero_mem(buffer, response_size);

    spdm_response = (void *)buffer;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
    spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = (1 << 0);
    ptr = (void *)(spdm_response + 1);
    if (!libspdm_hash_all(g_libspdm_use_hash_algo, cert_chain, cert_chain_size, ptr)) {
        assert(false);
    }
    ptr += hash_size;
    if (!libspdm_get_random_number(SPDM_NONCE_SIZE, ptr)) {
        assert(false);
    }
    ptr += SPDM_NONCE_SIZE;
    libspdm_write_uint16(ptr, 0);

    return response_size;
}

/**
 * Test 9: the Requester delivers CHALLENGE_AUTH for slot 0, but no certificate chain is recorded
 * for that slot, as when the encapsulated flow did not retrieve one.
 * Expected Behavior: the certificate chain hash in CHALLENGE_AUTH cannot match, so
 * LIBSPDM_STATUS_INVALID_CERT is returned rather than asserting.
 **/
static void rsp_encap_challenge_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    bool need_continue;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
    response_size = build_challenge_auth(spdm_context, data, data_size, temp_buf,
                                         sizeof(temp_buf));
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);
#else
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);
#endif

    status = libspdm_process_encap_response_challenge_auth(spdm_context, response_size, temp_buf,
                                                           &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_CERT);
    free(data);
}

/**
 * Test 10: the Requester delivers CHALLENGE_AUTH for slot 0. The hash of its certificate chain is
 * recorded for that slot but the public key is not, as when the key of the leaf certificate could
 * not be retrieved.
 * Expected Behavior: the signature cannot be verified, so LIBSPDM_STATUS_VERIF_FAIL is returned
 * rather than asserting.
 * Skipped if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT is set, as the public key is then taken from
 * the recorded certificate chain.
 **/
static void rsp_encap_challenge_case10(void **state)
{
#if !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    bool need_continue;
    void *data;
    size_t data_size;
    bool result;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;

    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
    response_size = build_challenge_auth(spdm_context, data, data_size, temp_buf,
                                         sizeof(temp_buf));
    result = libspdm_hash_all(g_libspdm_use_hash_algo, data, data_size,
                              spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    assert_true(result);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(g_libspdm_use_hash_algo);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);

    status = libspdm_process_encap_response_challenge_auth(spdm_context, response_size, temp_buf,
                                                           &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_VERIF_FAIL);
    free(data);
#else
    skip();
#endif
}

int libspdm_rsp_encap_challenge_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(rsp_encap_challenge_case1),
        /* Error response: SPDM_ERROR*/
        cmocka_unit_test(rsp_encap_challenge_case2),
        /* Error request_response_code  : SPDM_CERTIFICATE */
        cmocka_unit_test(rsp_encap_challenge_case3),
        /* Error spdm_response_size */
        cmocka_unit_test(rsp_encap_challenge_case4),
        /* Success Case, use provisioned public key (slot 0xFF) */
        cmocka_unit_test(rsp_encap_challenge_case5),
        /* Success Case, V1.3 With the correct challenge context field */
        cmocka_unit_test(rsp_encap_challenge_case6),
        /* The RequesterContext that is sent is also recorded in the encapsulated context */
        cmocka_unit_test(rsp_encap_challenge_case7),
        /* The slot of the Requester's certificate chain is bounds-checked */
        cmocka_unit_test(rsp_encap_challenge_case8),
        /* No certificate chain is recorded for the slot */
        cmocka_unit_test_setup(rsp_encap_challenge_case9, libspdm_unit_test_reset_context),
        /* The certificate chain is recorded without its public key */
        cmocka_unit_test_setup(rsp_encap_challenge_case10, libspdm_unit_test_reset_context),
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        false,
    };

    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (...) */
