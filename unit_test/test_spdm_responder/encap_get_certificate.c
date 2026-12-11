/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/
#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)

static void *m_libspdm_local_certificate_chain;
static size_t m_libspdm_local_certificate_chain_size;

spdm_certificate_response_t m_spdm_get_certificate_response1;
size_t m_spdm_get_certificate_response1_size;

spdm_certificate_response_t m_spdm_get_certificate_response2 = {
    {SPDM_MESSAGE_VERSION_10, SPDM_ERROR, SPDM_ERROR_CODE_INVALID_REQUEST, 0},
    0,
    0
};
size_t m_spdm_get_certificate_response2_size = sizeof(m_spdm_get_certificate_response2);

/**
 * Test 1: Normal case, request a certificate chain
 * Expected Behavior: receives a valid certificate chain with the correct number of Certificate messages
 **/
static void rsp_encap_get_certificate_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;
    const uint8_t *root_cert;
    size_t root_cert_size;
    bool need_continue;
    spdm_certificate_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t temp_buf_size;
    uint16_t portion_length;
    uint16_t remainder_length;
    static size_t calling_index = 0;
    size_t spdm_response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    if (!libspdm_x509_get_cert_from_cert_chain(
            (uint8_t *)data + sizeof(spdm_cert_chain_t) + hash_size,
            data_size - sizeof(spdm_cert_chain_t) - hash_size, 0, &root_cert, &root_cert_size)) {
        assert(false);
    }
    libspdm_dump_hex( root_cert, root_cert_size);
    spdm_context->local_context.peer_root_cert_provision_size[0] = root_cert_size;
    spdm_context->local_context.peer_root_cert_provision[0] = root_cert;
    libspdm_reset_message_b(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;

    spdm_context->connection_info.algorithm.req_base_asym_alg =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;

    if (m_libspdm_local_certificate_chain == NULL) {
        if (!libspdm_read_responder_public_certificate_chain(
                m_libspdm_use_hash_algo, m_libspdm_use_asym_algo,
                &m_libspdm_local_certificate_chain,
                &m_libspdm_local_certificate_chain_size, NULL, NULL)) {
            assert_true(false);
            return;
        }
    }

    portion_length = LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN;
    remainder_length =
        (uint16_t)(m_libspdm_local_certificate_chain_size -
                   LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN *
                   (calling_index + 1));

    temp_buf_size = sizeof(spdm_certificate_response_t) + portion_length;
    spdm_response_size = temp_buf_size;
    spdm_response = (void *)temp_buf;

    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;
    spdm_response->portion_length = portion_length;
    spdm_response->remainder_length = remainder_length;
    libspdm_copy_mem(spdm_response + 1,
                     sizeof(temp_buf) - sizeof(*spdm_response),
                     (uint8_t *)m_libspdm_local_certificate_chain +
                     LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN * calling_index,
                     portion_length);

    free(m_libspdm_local_certificate_chain);
    m_libspdm_local_certificate_chain = NULL;
    m_libspdm_local_certificate_chain_size = 0;

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    spdm_context->encap_context.payload_buffer_size = 0;
    free(data);
}


/**
 * Test 2: force responder to send an ERROR message with code SPDM_ERROR_CODE_INVALID_REQUEST
 * Expected Behavior: get a RETURN_DEVICE_ERROR, with no CERTIFICATE messages received (checked in transcript.message_b buffer)
 **/
static void rsp_encap_get_certificate_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;
    const uint8_t *root_cert;
    size_t root_cert_size;
    bool need_continue;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AFTER_DIGESTS;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    if (!libspdm_x509_get_cert_from_cert_chain(
            (uint8_t *)data + sizeof(spdm_cert_chain_t) + hash_size,
            data_size - sizeof(spdm_cert_chain_t) - hash_size, 0, &root_cert, &root_cert_size)) {
        assert(false);
    }
    spdm_context->local_context.peer_root_cert_provision_size[0] = root_cert_size;
    spdm_context->local_context.peer_root_cert_provision[0] = root_cert;
    libspdm_reset_message_b(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;

    spdm_context->connection_info.algorithm.req_base_asym_alg =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;

    status = libspdm_process_encap_response_certificate(spdm_context,
                                                        m_spdm_get_certificate_response2_size,
                                                        &m_spdm_get_certificate_response2,
                                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_ERROR_PEER);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_b.buffer_size, 0);
#endif

    spdm_context->encap_context.payload_buffer_size = 0;
    free(data);
}

/**
 * Test 3: Fail case, request a certificate chain,
 * spdm_request.offset + spdm_response.portion_length + spdm_response.remainder_length !=
 * total_responder_cert_chain_buffer_length.
 * Expected Behavior:returns a status of RETURN_DEVICE_ERROR.
 **/
static void rsp_encap_get_certificate_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;
    const uint8_t *root_cert;
    size_t root_cert_size;
    bool need_continue;
    spdm_certificate_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t temp_buf_size;
    uint16_t portion_length;
    uint16_t remainder_length;
    static size_t calling_index = 0;
    size_t spdm_response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    if (!libspdm_x509_get_cert_from_cert_chain(
            (uint8_t *)data + sizeof(spdm_cert_chain_t) + hash_size,
            data_size - sizeof(spdm_cert_chain_t) - hash_size, 0, &root_cert, &root_cert_size)) {
        assert(false);
    }
    libspdm_dump_hex( root_cert, root_cert_size);
    spdm_context->local_context.peer_root_cert_provision_size[0] = root_cert_size;
    spdm_context->local_context.peer_root_cert_provision[0] = root_cert;
    libspdm_reset_message_b(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;


    spdm_context->connection_info.algorithm.req_base_asym_alg =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;

    if (m_libspdm_local_certificate_chain == NULL) {
        if (!libspdm_read_responder_public_certificate_chain(
                m_libspdm_use_hash_algo, m_libspdm_use_asym_algo,
                &m_libspdm_local_certificate_chain,
                &m_libspdm_local_certificate_chain_size, NULL, NULL)) {
            assert_true(false);
            return;
        }
    }

    portion_length = 0;
    /* Fail response: spdm_request.offset + spdm_response.portion_length + spdm_response.remainder_length !=
     * total_responder_cert_chain_buffer_length.*/
    remainder_length =
        (uint16_t)(m_libspdm_local_certificate_chain_size - 1 -
                   LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN * (calling_index + 1));

    temp_buf_size = sizeof(spdm_certificate_response_t) + portion_length;
    spdm_response_size = temp_buf_size;
    spdm_response = (void *)temp_buf;

    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;
    spdm_response->portion_length = portion_length;
    spdm_response->remainder_length = remainder_length;
    libspdm_copy_mem(spdm_response + 1,
                     sizeof(temp_buf) - sizeof(*spdm_response),
                     (uint8_t *)m_libspdm_local_certificate_chain +
                     LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN * calling_index,
                     portion_length);

    free(m_libspdm_local_certificate_chain);
    m_libspdm_local_certificate_chain = NULL;
    m_libspdm_local_certificate_chain_size = 0;

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    spdm_context->encap_context.payload_buffer_size = 0;
    free(data);
}

/**
 * Test 4: Fail case, request a certificate chain, responder return portion_length > spdm_request.length.
 * Expected Behavior:returns a status of RETURN_DEVICE_ERROR.
 **/
static void rsp_encap_get_certificate_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;
    const uint8_t *root_cert;
    size_t root_cert_size;
    bool need_continue;
    spdm_certificate_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t temp_buf_size;
    uint16_t portion_length;
    uint16_t remainder_length;
    static size_t calling_index = 0;
    size_t spdm_response_size;
    uint32_t original_max_spdm_msg_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;

    /* Set max_spdm_msg_size to small value to force responder to send portion_length
     * greater than request length */
    original_max_spdm_msg_size = spdm_context->local_context.capability.max_spdm_msg_size;
    spdm_context->local_context.capability.max_spdm_msg_size =
        LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN + sizeof(spdm_certificate_response_t);
    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    if (!libspdm_x509_get_cert_from_cert_chain(
            (uint8_t *)data + sizeof(spdm_cert_chain_t) + hash_size,
            data_size - sizeof(spdm_cert_chain_t) - hash_size, 0, &root_cert, &root_cert_size)) {
        assert(false);
    }
    libspdm_dump_hex( root_cert, root_cert_size);
    spdm_context->local_context.peer_root_cert_provision_size[0] = root_cert_size;
    spdm_context->local_context.peer_root_cert_provision[0] = root_cert;
    libspdm_reset_message_b(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;

    spdm_context->connection_info.algorithm.req_base_asym_alg =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;

    if (m_libspdm_local_certificate_chain == NULL) {
        if (!libspdm_read_responder_public_certificate_chain(
                m_libspdm_use_hash_algo, m_libspdm_use_asym_algo,
                &m_libspdm_local_certificate_chain,
                &m_libspdm_local_certificate_chain_size, NULL, NULL)) {
            assert_true(false);
            return;
        }
    }

    portion_length = LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN + 1; /* Fail response: responder return portion_length > spdm_request.length*/
    remainder_length =
        (uint16_t)(m_libspdm_local_certificate_chain_size - 1 -
                   LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN * (calling_index + 1));

    temp_buf_size = sizeof(spdm_certificate_response_t) + portion_length;
    spdm_response_size = temp_buf_size;
    spdm_response = (void *)temp_buf;

    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;
    spdm_response->portion_length = portion_length;
    spdm_response->remainder_length = remainder_length;
    libspdm_copy_mem(spdm_response + 1,
                     sizeof(temp_buf) - sizeof(*spdm_response),
                     (uint8_t *)m_libspdm_local_certificate_chain +
                     LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN * calling_index,
                     portion_length);

    free(m_libspdm_local_certificate_chain);
    m_libspdm_local_certificate_chain = NULL;
    m_libspdm_local_certificate_chain_size = 0;

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_context->local_context.capability.max_spdm_msg_size = original_max_spdm_msg_size;
    free(data);
}

/**
 * Test 5: check request attributes and response attributes ,
 * Set CertModel to determine whether it meets expectations
 * Expected Behavior: requester returns the status LIBSPDM_STATUS_SUCCESS
 * Expected Behavior: CertModel is GenericCert model and slot 0 , returns a status of RETURN_DEVICE_ERROR.
 * Expected Behavior: CertModel Value of 0 and certificate chain is valid, returns a status of RETURN_DEVICE_ERROR.
 **/
static void rsp_encap_get_certificate_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;
    const uint8_t *root_cert;
    size_t root_cert_size;
    bool need_continue;
    spdm_certificate_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t temp_buf_size;
    uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
    uint16_t portion_length;
    uint16_t remainder_length;
    size_t spdm_response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = m_libspdm_use_req_asym_algo;

    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    if (!libspdm_x509_get_cert_from_cert_chain(
            (uint8_t *)data + sizeof(spdm_cert_chain_t) + hash_size,
            data_size - sizeof(spdm_cert_chain_t) - hash_size, 0, &root_cert, &root_cert_size)) {
        assert(false);
    }

    spdm_context->local_context.peer_root_cert_provision_size[0] = root_cert_size;
    spdm_context->local_context.peer_root_cert_provision[0] = root_cert;

    if (!libspdm_read_responder_public_certificate_chain(
            m_libspdm_use_hash_algo, m_libspdm_use_asym_algo,
            &m_libspdm_local_certificate_chain,
            &m_libspdm_local_certificate_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    portion_length = LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN;
    remainder_length =
        (uint16_t)(m_libspdm_local_certificate_chain_size - LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    temp_buf_size = sizeof(spdm_certificate_response_t) + portion_length;
    spdm_response_size = temp_buf_size;
    spdm_response = (void *)temp_buf;

    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;
    spdm_response->portion_length = portion_length;
    spdm_response->remainder_length = remainder_length;
    libspdm_copy_mem(spdm_response + 1,
                     sizeof(temp_buf) - sizeof(*spdm_response),
                     (uint8_t *)m_libspdm_local_certificate_chain,
                     portion_length);

    /* Sub Case 1: CertModel Value of 1 , DeviceCert model*/
    spdm_context->connection_info.multi_key_conn_req = true;
    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->connection_info.peer_cert_info[0] = 0;
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_response->header.param2 = SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT;
    libspdm_reset_message_mut_b(spdm_context);

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    /* The certificate model is recorded with the chain, once the chain is complete. */
    assert_int_equal(spdm_context->encap_context.cert_model,
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT);
    assert_int_equal(spdm_context->connection_info.peer_cert_info[0],
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE);
    assert_int_equal(spdm_context->encap_context.payload_buffer_size,
                     LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);
    assert_memory_equal(spdm_context->encap_context.payload_buffer,
                        m_libspdm_local_certificate_chain,
                        LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    /* Sub Case 2: CertModel Value of 2 , AliasCert model*/
    spdm_context->connection_info.multi_key_conn_req = true;
    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->connection_info.peer_cert_info[0] = 0;
    spdm_response->header.param2 = SPDM_CERTIFICATE_INFO_CERT_MODEL_ALIAS_CERT;
    libspdm_reset_message_mut_b(spdm_context);
    libspdm_zero_mem(cert_chain, sizeof(cert_chain));
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_context->encap_context.payload_buffer = cert_chain;

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->encap_context.cert_model,
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_ALIAS_CERT);
    assert_int_equal(spdm_context->connection_info.peer_cert_info[0],
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE);
    assert_int_equal(spdm_context->encap_context.payload_buffer_size,
                     LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);
    assert_memory_equal(spdm_context->encap_context.payload_buffer,
                        m_libspdm_local_certificate_chain,
                        LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    /* Sub Case 3: CertModel Value of 3 GenericCert model , slot_id set 1
     * In all cases, the certificate model for slot 0 shall be either the device certificate model or the alias certificate model*/
    spdm_context->connection_info.multi_key_conn_req = true;
    spdm_context->encap_context.req_slot_id = 1;
    spdm_context->connection_info.peer_cert_info[1] = 0;
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_response->header.param1 = 1;
    spdm_response->header.param2 = SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT;
    libspdm_reset_message_mut_b(spdm_context);
    libspdm_zero_mem(cert_chain, sizeof(cert_chain));
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_context->encap_context.payload_buffer = cert_chain;

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->encap_context.cert_model,
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT);
    assert_int_equal(spdm_context->connection_info.peer_cert_info[1],
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE);
    assert_int_equal(spdm_context->encap_context.payload_buffer_size,
                     LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);
    assert_memory_equal(spdm_context->encap_context.payload_buffer,
                        m_libspdm_local_certificate_chain,
                        LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    /* Sub Case 4: CertModel Value of 3 , GenericCert model ,slot_id set 0
     * In all cases, the certificate model for slot 0 shall be either the device certificate model or the alias certificate model*/
    spdm_context->connection_info.multi_key_conn_req = true;
    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->connection_info.peer_cert_info[0] = 0;
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT;
    libspdm_reset_message_mut_b(spdm_context);
    libspdm_zero_mem(cert_chain, sizeof(cert_chain));
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_context->encap_context.payload_buffer = cert_chain;

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(spdm_context->connection_info.peer_cert_info[0], 0);

    /* Sub Case 5: CertModel Value of 0 , MULTI_KEY_CONN_REQ is true*/
    /* Value of 0 indicates either that the certificate slot does not contain any certificates or that the corresponding
     * MULTI_KEY_CONN_REQ or MULTI_KEY_CONN_RSP is false. */
    spdm_context->connection_info.multi_key_conn_req = true;
    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->connection_info.peer_cert_info[0] = 0;
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_response->header.param2 = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    libspdm_reset_message_mut_b(spdm_context);
    libspdm_zero_mem(cert_chain, sizeof(cert_chain));
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_context->encap_context.payload_buffer = cert_chain;

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(spdm_context->connection_info.peer_cert_info[0],
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE);

    /* Sub Case 6: CertModel Value of 0 , MULTI_KEY_CONN_REQ is false*/
    /* Value of 0 indicates either that the certificate slot does not contain any certificates or that the corresponding
     * MULTI_KEY_CONN_REQ or MULTI_KEY_CONN_RSP is false. */
    spdm_context->connection_info.multi_key_conn_req = false;
    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->connection_info.peer_cert_info[0] = 0;
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_response->header.param2 = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    libspdm_reset_message_mut_b(spdm_context);
    libspdm_zero_mem(cert_chain, sizeof(cert_chain));
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_context->encap_context.payload_buffer = cert_chain;

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.peer_cert_info[0],
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE);
    assert_int_equal(spdm_context->encap_context.payload_buffer_size,
                     LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);
    assert_memory_equal(spdm_context->encap_context.payload_buffer,
                        m_libspdm_local_certificate_chain,
                        LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    free(data);
    free(m_libspdm_local_certificate_chain);
    m_libspdm_local_certificate_chain = NULL;
    m_libspdm_local_certificate_chain_size = 0;
}

/**
 * Test 6: the Integrator supplies the certificate chain buffer at the call site, and reads the
 * retrieved size back with libspdm_get_encap_payload_size.
 * Expected Behavior: a NULL buffer or a zero size is rejected with
 * LIBSPDM_STATUS_INVALID_PARAMETER, an unknown session is rejected with
 * LIBSPDM_STATUS_INVALID_STATE_LOCAL, and the getter reports what was accumulated.
 **/
static void rsp_encap_get_certificate_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t encap_request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
    size_t encap_request_size;
    size_t cert_chain_size;
    uint32_t unknown_session_id;

    spdm_test_context = *state;
    spdm_test_context->case_id = 0x6;
    spdm_context = spdm_test_context->spdm_context;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->last_spdm_request_session_id_valid = false;

    /* The buffer is mandatory. */
    encap_request_size = sizeof(encap_request);
    status = libspdm_get_encap_request_get_certificate(
        spdm_context, NULL, 0, sizeof(cert_chain), NULL, &encap_request_size, encap_request);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    encap_request_size = sizeof(encap_request);
    status = libspdm_get_encap_request_get_certificate(
        spdm_context, NULL, 0, 0, cert_chain, &encap_request_size, encap_request);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    /* A successful call records the buffer and restarts the accumulation. */
    spdm_context->encap_context.payload_buffer_size = 0x1234;
    encap_request_size = sizeof(encap_request);
    status = libspdm_get_encap_request_get_certificate(
        spdm_context, NULL, 0, sizeof(cert_chain), cert_chain,
        &encap_request_size, encap_request);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_ptr_equal(spdm_context->encap_context.payload_buffer, cert_chain);
    assert_int_equal(spdm_context->encap_context.payload_buffer_max_size, sizeof(cert_chain));

    cert_chain_size = 0xFFFF;
    status = libspdm_get_encap_payload_size(spdm_context, NULL, &cert_chain_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(cert_chain_size, 0);

    /* The getter reports whatever has been accumulated so far. */
    spdm_context->encap_context.payload_buffer_size = 0x20;
    status = libspdm_get_encap_payload_size(spdm_context, NULL, &cert_chain_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(cert_chain_size, 0x20);

    /* A session that does not exist is rejected. */
    unknown_session_id = 0xDEADBEEF;
    status = libspdm_get_encap_payload_size(spdm_context, &unknown_session_id, &cert_chain_size);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    spdm_context->encap_context.payload_buffer_size = 0;
}

/**
 * Test 7: the slot of the Requester's certificate chain is bounds-checked.
 * Expected Behavior: a slot that is not less than SPDM_MAX_SLOT_COUNT is rejected with
 * LIBSPDM_STATUS_INVALID_PARAMETER before anything is recorded, as the CERTIFICATE response would
 * otherwise be recorded in per-slot state that has no such entry. GET_CERTIFICATE has no slot value
 * that designates a provisioned public key, so 0xFF is rejected too. The highest valid slot is
 * accepted and placed in the request.
 **/
static void rsp_encap_get_certificate_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    const spdm_get_certificate_request_t *spdm_request;
    uint8_t encap_request[LIBSPDM_MAX_SPDM_MSG_SIZE];
    uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
    size_t encap_request_size;
    size_t index;
    const uint8_t invalid_slot_id[] = { SPDM_MAX_SLOT_COUNT, 0xF, 0xFF };

    spdm_test_context = *state;
    spdm_test_context->case_id = 0x7;
    spdm_context = spdm_test_context->spdm_context;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->last_spdm_request_session_id_valid = false;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(invalid_slot_id); index++) {
        spdm_context->encap_context.req_slot_id = 0;
        spdm_context->encap_context.payload_buffer = NULL;

        encap_request_size = sizeof(encap_request);
        status = libspdm_get_encap_request_get_certificate(
            spdm_context, NULL, invalid_slot_id[index], sizeof(cert_chain), cert_chain,
            &encap_request_size, encap_request);
        assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

        /* Neither the slot nor the buffer was recorded. */
        assert_int_equal(spdm_context->encap_context.req_slot_id, 0);
        assert_null(spdm_context->encap_context.payload_buffer);
    }

    encap_request_size = sizeof(encap_request);
    status = libspdm_get_encap_request_get_certificate(
        spdm_context, NULL, SPDM_MAX_SLOT_COUNT - 1, sizeof(cert_chain), cert_chain,
        &encap_request_size, encap_request);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_request = (const void *)encap_request;
    assert_int_equal(spdm_request->header.param1, SPDM_MAX_SLOT_COUNT - 1);
    assert_int_equal(spdm_context->encap_context.req_slot_id, SPDM_MAX_SLOT_COUNT - 1);

    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->encap_context.payload_buffer = NULL;
    spdm_context->encap_context.payload_buffer_size = 0;
}

/**
 * Test 8: the certificate chain buffer supplied by the Integrator is smaller than the CERTIFICATE
 * response's PortionLength.
 * Expected Behavior: returns a status of LIBSPDM_STATUS_BUFFER_TOO_SMALL and the buffer is left
 *                    untouched.
 **/
static void rsp_encap_get_certificate_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    bool need_continue;
    spdm_certificate_response_t *spdm_response;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t temp_buf_size;
    uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
    uint16_t portion_length;
    uint16_t remainder_length;
    size_t spdm_response_size;
    void *saved_payload_buffer;
    size_t saved_payload_buffer_max_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = m_libspdm_use_req_asym_algo;

    if (!libspdm_read_responder_public_certificate_chain(
            m_libspdm_use_hash_algo, m_libspdm_use_asym_algo,
            &m_libspdm_local_certificate_chain,
            &m_libspdm_local_certificate_chain_size, NULL, NULL)) {
        assert(false);
    }

    portion_length = LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN;
    remainder_length =
        (uint16_t)(m_libspdm_local_certificate_chain_size - LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    temp_buf_size = sizeof(spdm_certificate_response_t) + portion_length;
    spdm_response_size = temp_buf_size;
    spdm_response = (void *)temp_buf;

    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    spdm_response->portion_length = portion_length;
    spdm_response->remainder_length = remainder_length;
    libspdm_copy_mem(spdm_response + 1,
                     sizeof(temp_buf) - sizeof(*spdm_response),
                     (uint8_t *)m_libspdm_local_certificate_chain,
                     portion_length);

    /* This is the configuration of rsp_encap_get_certificate_case5 Sub Case 6, which succeeds,
     * except that the supplied buffer cannot hold the first portion. */
    spdm_context->connection_info.multi_key_conn_req = false;
    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->connection_info.peer_cert_info[0] = 0;
    libspdm_reset_message_mut_b(spdm_context);
    libspdm_zero_mem(cert_chain, sizeof(cert_chain));

    saved_payload_buffer = spdm_context->encap_context.payload_buffer;
    saved_payload_buffer_max_size = spdm_context->encap_context.payload_buffer_max_size;
    spdm_context->encap_context.payload_buffer = cert_chain;
    spdm_context->encap_context.payload_buffer_max_size = portion_length - 1;
    spdm_context->encap_context.payload_buffer_size = 0;

    status = libspdm_process_encap_response_certificate(spdm_context, spdm_response_size,
                                                        spdm_response,
                                                        &need_continue);

    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
    assert_int_equal(spdm_context->encap_context.payload_buffer_size, 0);

    spdm_context->encap_context.payload_buffer = saved_payload_buffer;
    spdm_context->encap_context.payload_buffer_max_size = saved_payload_buffer_max_size;

    free(m_libspdm_local_certificate_chain);
    m_libspdm_local_certificate_chain = NULL;
    m_libspdm_local_certificate_chain_size = 0;
}

/* Deliver the portion of cert_chain at offset, as an SPDM 1.3 CERTIFICATE response for slot 0 with
 * the given certificate model. */
static libspdm_return_t deliver_cert_chain_portion(libspdm_context_t *spdm_context,
                                                   const void *cert_chain, size_t cert_chain_size,
                                                   size_t offset, uint8_t cert_model,
                                                   bool *need_continue)
{
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_certificate_response_t *spdm_response;
    uint16_t portion_length;

    portion_length = (uint16_t)LIBSPDM_MIN(LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN,
                                           cert_chain_size - offset);

    spdm_response = (void *)temp_buf;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = cert_model;
    spdm_response->portion_length = portion_length;
    spdm_response->remainder_length = (uint16_t)(cert_chain_size - offset - portion_length);
    libspdm_copy_mem(spdm_response + 1, sizeof(temp_buf) - sizeof(*spdm_response),
                     (const uint8_t *)cert_chain + offset, portion_length);

    return libspdm_process_encap_response_certificate(
        spdm_context, sizeof(spdm_certificate_response_t) + portion_length, spdm_response,
        need_continue);
}

/* Prepare an SPDM 1.3 connection with multiple key support, whose root certificate anchors the
 * sample Responder certificate chain, to retrieve that chain into slot 0. */
static void setup_multi_key_retrieval(libspdm_context_t *spdm_context, void **data,
                                      size_t *data_size, uint8_t *cert_chain,
                                      size_t cert_chain_size)
{
    void *hash;
    size_t hash_size;
    const uint8_t *root_cert;
    size_t root_cert_size;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    spdm_context->connection_info.multi_key_conn_req = true;
    spdm_context->last_spdm_request_session_id_valid = false;

    if (!libspdm_read_responder_public_certificate_chain(m_libspdm_use_hash_algo,
                                                         m_libspdm_use_asym_algo, data,
                                                         data_size, &hash, &hash_size)) {
        assert_true(false);
    }
    if (!libspdm_x509_get_cert_from_cert_chain(
            (uint8_t *)*data + sizeof(spdm_cert_chain_t) + hash_size,
            *data_size - sizeof(spdm_cert_chain_t) - hash_size, 0, &root_cert, &root_cert_size)) {
        assert_true(false);
    }
    spdm_context->local_context.peer_root_cert_provision_size[0] = root_cert_size;
    spdm_context->local_context.peer_root_cert_provision[0] = root_cert;

    libspdm_reset_message_mut_b(spdm_context);
    spdm_context->connection_info.peer_cert_info[0] = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->encap_context.payload_buffer = cert_chain;
    spdm_context->encap_context.payload_buffer_max_size = cert_chain_size;
    spdm_context->encap_context.payload_buffer_size = 0;
}

/* Undo setup_multi_key_retrieval, and discard the certificate chain recorded in slot 0. */
static void teardown_multi_key_retrieval(libspdm_context_t *spdm_context, void *data)
{
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
#else
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size = 0;
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    spdm_context->connection_info.peer_cert_info[0] = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    spdm_context->connection_info.multi_key_conn_req = false;
    spdm_context->local_context.peer_root_cert_provision_size[0] = 0;
    spdm_context->local_context.peer_root_cert_provision[0] = NULL;
    spdm_context->encap_context.payload_buffer = NULL;
    spdm_context->encap_context.payload_buffer_max_size = 0;
    spdm_context->encap_context.payload_buffer_size = 0;
    spdm_context->encap_context.recorded_cert_chain_slot_mask = 0;
    free(data);
}

/**
 * Test 9: with multiple key support, the Requester's certificate chain arrives in several
 * CERTIFICATE responses that all carry the device certificate model.
 * Expected Behavior: the certificate model is recorded for slot 0 only once the chain is complete
 * and recorded, together with the chain.
 **/
static void rsp_encap_get_certificate_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    bool need_continue;
    void *data;
    size_t data_size;
    uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
    size_t offset;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;
    setup_multi_key_retrieval(spdm_context, &data, &data_size, cert_chain, sizeof(cert_chain));
    assert_true(data_size > LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    for (offset = 0; offset < data_size; offset += LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN) {
        assert_int_equal(spdm_context->connection_info.peer_cert_info[0],
                         SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE);
        status = deliver_cert_chain_portion(spdm_context, data, data_size, offset,
                                            SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT,
                                            &need_continue);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    }

    assert_false(need_continue);
    assert_int_equal(spdm_context->encap_context.recorded_cert_chain_slot_mask, 1 << 0);
    assert_int_equal(spdm_context->connection_info.peer_cert_info[0],
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT);

    teardown_multi_key_retrieval(spdm_context, data);
}

/**
 * Test 10: with multiple key support, the first CERTIFICATE response of the Requester's certificate
 * chain carries the device certificate model, but a later one carries the alias certificate model.
 * Expected Behavior: returns LIBSPDM_STATUS_INVALID_MSG_FIELD, and no certificate model is
 * recorded for slot 0.
 **/
static void rsp_encap_get_certificate_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    bool need_continue;
    void *data;
    size_t data_size;
    uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;
    setup_multi_key_retrieval(spdm_context, &data, &data_size, cert_chain, sizeof(cert_chain));
    assert_true(data_size > LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN);

    status = deliver_cert_chain_portion(spdm_context, data, data_size, 0,
                                        SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT,
                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(need_continue);

    status = deliver_cert_chain_portion(spdm_context, data, data_size,
                                        LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN,
                                        SPDM_CERTIFICATE_INFO_CERT_MODEL_ALIAS_CERT,
                                        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(spdm_context->connection_info.peer_cert_info[0],
                     SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE);

    teardown_multi_key_retrieval(spdm_context, data);
}

/**
 * Test 11: with LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT, the Responder records the Requester's
 * certificate chain in a buffer of LIBSPDM_MAX_CERT_CHAIN_SIZE bytes. In an SPDM 1.4 connection the
 * first CERTIFICATE response sets LargeCertChain and gives a certificate chain one byte larger than
 * that, which the Integrator's buffer can hold.
 * Expected Behavior: returns LIBSPDM_STATUS_BUFFER_FULL, and neither the Integrator's buffer nor
 * MutB receives the response. Skipped without LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT.
 **/
static void rsp_encap_get_certificate_case11(void **state)
{
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    bool need_continue;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_certificate_large_response_t *spdm_response;
    static uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE + 1];
    uint32_t portion_length;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = m_libspdm_use_req_asym_algo;
    spdm_context->connection_info.multi_key_conn_req = false;
    spdm_context->connection_info.peer_cert_info[0] = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = 0;
    spdm_context->last_spdm_request_session_id_valid = false;
    spdm_context->encap_context.req_slot_id = 0;
    spdm_context->encap_context.use_large_cert_chain = true;
    spdm_context->encap_context.payload_buffer = cert_chain;
    spdm_context->encap_context.payload_buffer_max_size = sizeof(cert_chain);
    spdm_context->encap_context.payload_buffer_size = 0;
    libspdm_reset_message_mut_b(spdm_context);

    portion_length = LIBSPDM_MAX_CERT_CHAIN_BLOCK_LEN;
    spdm_response = (void *)temp_buf;
    libspdm_zero_mem(temp_buf, sizeof(temp_buf));
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_14;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->header.param1 = SPDM_CERTIFICATE_RESPONSE_LARGE_CERT_CHAIN;
    spdm_response->header.param2 = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    spdm_response->large_portion_length = portion_length;
    spdm_response->large_remainder_length =
        (uint32_t)(LIBSPDM_MAX_CERT_CHAIN_SIZE + 1 - portion_length);

    status = libspdm_process_encap_response_certificate(
        spdm_context, sizeof(spdm_certificate_large_response_t) + portion_length, spdm_response,
        &need_continue);

    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_FULL);
    assert_int_equal(spdm_context->encap_context.payload_buffer_size, 0);
    assert_int_equal(spdm_context->transcript.message_mut_b.buffer_size, 0);
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_size, 0);

    spdm_context->encap_context.use_large_cert_chain = false;
    spdm_context->encap_context.payload_buffer = NULL;
    spdm_context->encap_context.payload_buffer_max_size = 0;
#else
    skip();
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
}

/**
 * Test 12: without chunking, the Responder's DataTransferSize is smaller than its
 * max_spdm_msg_size.
 * Expected Behavior: the encapsulated GET_CERTIFICATE asks for no more of the certificate chain
 *                    than a DELIVER_ENCAPSULATED_RESPONSE to the Responder can carry, and a
 *                    CERTIFICATE response with a longer portion is rejected.
 **/
static void rsp_encap_get_certificate_case12(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    bool need_continue;
    uint8_t temp_buf[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t encap_request_size;
    spdm_get_certificate_large_request_t *spdm_request;
    spdm_certificate_large_response_t *spdm_response;
    static uint8_t cert_chain[LIBSPDM_MAX_CERT_CHAIN_SIZE];
    uint32_t data_transfer_size;
    uint32_t length;
    const uint32_t transfer_size = 0x200;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    data_transfer_size = spdm_context->local_context.capability.data_transfer_size;
    spdm_context->local_context.capability.data_transfer_size = transfer_size;
    assert_true(spdm_context->local_context.capability.max_spdm_msg_size > transfer_size);
    spdm_context->connection_info.algorithm.base_hash_algo = m_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = m_libspdm_use_req_asym_algo;
    spdm_context->connection_info.multi_key_conn_req = false;
    spdm_context->connection_info.peer_cert_info[0] = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    spdm_context->last_spdm_request_session_id_valid = false;
    libspdm_reset_message_mut_b(spdm_context);

    encap_request_size = sizeof(temp_buf);
    status = libspdm_get_encap_request_get_certificate(spdm_context, NULL, 0, sizeof(cert_chain),
                                                       cert_chain, &encap_request_size, temp_buf);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_request = (void *)temp_buf;
    length = transfer_size - sizeof(spdm_deliver_encapsulated_response_request_t) -
             sizeof(spdm_certificate_large_response_t);
    assert_int_equal(spdm_request->header.param1 & SPDM_GET_CERTIFICATE_REQUEST_LARGE_CERT_CHAIN,
                     SPDM_GET_CERTIFICATE_REQUEST_LARGE_CERT_CHAIN);
    assert_int_equal(spdm_request->large_length, length);

    /* The portion may not be longer than the Length asked for. */
    spdm_response = (void *)temp_buf;
    libspdm_zero_mem(temp_buf, sizeof(temp_buf));
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_14;
    spdm_response->header.request_response_code = SPDM_CERTIFICATE;
    spdm_response->header.param1 = SPDM_CERTIFICATE_RESPONSE_LARGE_CERT_CHAIN;
    spdm_response->header.param2 = SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE;
    spdm_response->large_portion_length = length + 1;
    spdm_response->large_remainder_length = length;
    status = libspdm_process_encap_response_certificate(
        spdm_context, sizeof(spdm_certificate_large_response_t) + length + 1, spdm_response,
        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    spdm_response->large_portion_length = length;
    status = libspdm_process_encap_response_certificate(
        spdm_context, sizeof(spdm_certificate_large_response_t) + length, spdm_response,
        &need_continue);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(need_continue);

    spdm_context->local_context.capability.data_transfer_size = data_transfer_size;
    spdm_context->encap_context.use_large_cert_chain = false;
    spdm_context->encap_context.payload_buffer = NULL;
    spdm_context->encap_context.payload_buffer_max_size = 0;
    spdm_context->encap_context.payload_buffer_size = 0;
}

int libspdm_rsp_encap_get_certificate_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Success Case*/
        cmocka_unit_test(rsp_encap_get_certificate_case1),
        /* Bad request size ,remaining length is 0*/
        cmocka_unit_test(rsp_encap_get_certificate_case2),
        /* Error response: SPDM_ERROR_CODE_INVALID_REQUEST*/
        cmocka_unit_test(rsp_encap_get_certificate_case2),
        /* Fail response: spdm_request.offset + spdm_response.portion_length + spdm_response.remainder_length !=
         * total_responder_cert_chain_buffer_length.*/
        cmocka_unit_test(rsp_encap_get_certificate_case3),
        /* Fail response: responder return portion_length > spdm_request.length*/
        cmocka_unit_test(rsp_encap_get_certificate_case4),
        /* check request attributes and response attributes*/
        cmocka_unit_test(rsp_encap_get_certificate_case5),
        /* Integrator-supplied certificate chain buffer and its size getter */
        cmocka_unit_test(rsp_encap_get_certificate_case6),
        /* The slot of the Requester's certificate chain is bounds-checked */
        cmocka_unit_test(rsp_encap_get_certificate_case7),
        /* The Integrator's certificate chain buffer is too small */
        cmocka_unit_test(rsp_encap_get_certificate_case8),
        /* The certificate model is recorded with the certificate chain */
        cmocka_unit_test(rsp_encap_get_certificate_case9),
        /* The certificate model changes partway through the certificate chain */
        cmocka_unit_test(rsp_encap_get_certificate_case10),
        /* The certificate chain is larger than LIBSPDM_MAX_CERT_CHAIN_SIZE */
        cmocka_unit_test(rsp_encap_get_certificate_case11),
        /* Without chunking, no request for more than fits in the DataTransferSize */
        cmocka_unit_test(rsp_encap_get_certificate_case12),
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
