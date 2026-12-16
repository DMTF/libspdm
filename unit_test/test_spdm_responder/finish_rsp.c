/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "platform_lib/watchdog.h"
#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_secured_message_lib.h"

extern uint8_t g_key_exchange_start_mut_auth;

#pragma pack(1)

typedef struct {
    spdm_message_header_t header;
    uint8_t signature[LIBSPDM_MAX_ASYM_SIG_SIZE];
    uint8_t verify_data[LIBSPDM_MAX_HASH_SIZE];
} libspdm_finish_request_mine_t;

typedef struct {
    spdm_message_header_t header;
    uint16_t opaque_data_size;
    uint8_t opaque_data[8];
    uint8_t signature[LIBSPDM_MAX_ASYM_SIG_SIZE];
    uint8_t verify_data[LIBSPDM_MAX_HASH_SIZE];
} libspdm_finish_request_mine_14_t;

#pragma pack()

#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
static libspdm_finish_request_mine_t m_libspdm_finish_request1 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_FINISH, 0, 0 },
};
static size_t m_libspdm_finish_request1_size = sizeof(m_libspdm_finish_request1);
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP)
#if LIBSPDM_CERT_PARSE_SUPPORT
static libspdm_finish_request_mine_t m_libspdm_finish_request3 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_FINISH, 1, 0 },
};
static size_t m_libspdm_finish_request3_size = sizeof(m_libspdm_finish_request3);
#endif /* LIBSPDM_CERT_PARSE_SUPPORT */

static libspdm_finish_request_mine_t m_libspdm_finish_request4 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_FINISH, 1, 0xFF },
};
static size_t m_libspdm_finish_request4_size = sizeof(m_libspdm_finish_request4);
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) */

#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
static libspdm_finish_request_mine_t m_libspdm_finish_request5 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_FINISH, 1, 10 },
};
static size_t m_libspdm_finish_request5_size = sizeof(m_libspdm_finish_request5);

static libspdm_finish_request_mine_t m_libspdm_finish_request6 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_FINISH, 6, 10 },
};
static size_t m_libspdm_finish_request6_size = sizeof(m_libspdm_finish_request6);

static libspdm_finish_request_mine_t m_libspdm_finish_request7 = {
    { SPDM_MESSAGE_VERSION_11, SPDM_FINISH, 1, 3 },
};
static size_t m_libspdm_finish_request7_size = sizeof(m_libspdm_finish_request7);

static libspdm_finish_request_mine_14_t m_libspdm_finish_request8 = {
    { SPDM_MESSAGE_VERSION_14, SPDM_FINISH, 0, 0 },
};
static size_t m_libspdm_finish_request8_size = sizeof(m_libspdm_finish_request8);

static libspdm_finish_request_mine_14_t m_libspdm_finish_request9 = {
    { SPDM_MESSAGE_VERSION_14, SPDM_FINISH, 0, 10 },
};
static size_t m_libspdm_finish_request9_size = sizeof(m_libspdm_finish_request9);

static uint8_t m_placeholder_buffer[LIBSPDM_MAX_HASH_SIZE];

static libspdm_th_managed_buffer_t m_th_curr;

extern size_t libspdm_secret_lib_finish_opaque_data_size;
extern bool g_generate_finish_opaque_data;
extern uint8_t g_finish_opaque_data_req_slot_id;

static void libspdm_secured_message_set_request_finished_key(
    void *spdm_secured_message_context, const void *key, size_t key_size)
{
    libspdm_secured_message_context_t *secured_message_context;

    secured_message_context = spdm_secured_message_context;
    LIBSPDM_ASSERT(key_size == secured_message_context->hash_size);
    libspdm_copy_mem(secured_message_context->handshake_secret.request_finished_key,
                     sizeof(secured_message_context->handshake_secret.request_finished_key),
                     key, secured_message_context->hash_size);
}

/**
 * Test 1: receiving a correct FINISH message from the requester with a
 * correct MAC, no signature (no mutual authentication), and 'handshake in
 * the clear'.
 * Expected behavior: the responder accepts the request and produces a valid
 * FINISH_RSP response message.
 **/
static void rsp_finish_rsp_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    free(data1);
}

/**
 * Test 2:
 * Expected behavior:
 **/
static void rsp_finish_rsp_case2(void **state)
{
}

/**
 * Test 3: receiving a correct FINISH from the requester, but the
 * responder is in a Busy state.
 * Expected behavior: the responder accepts the request, but produces an
 * ERROR message indicating the Busy state.
 **/
static void rsp_finish_rsp_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_BUSY;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_BUSY);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_BUSY);
    free(data1);
}

/**
 * Test 4: receiving a correct FINISH from the requester, but the responder
 * requires resynchronization with the requester.
 * Expected behavior: the responder accepts the request, but produces an
 * ERROR message indicating the NeedResynch state.
 **/
static void rsp_finish_rsp_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NEED_RESYNC;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_REQUEST_RESYNCH);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NEED_RESYNC);
    free(data1);
}

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/**
 * Test 5: receiving a correct FINISH from the requester, but the responder
 * could not produce the response in time.
 * Expected behavior: the responder accepts the request, but produces an
 * ERROR message indicating the ResponseNotReady state.
 **/
static void rsp_finish_rsp_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    spdm_error_data_response_not_ready_t *error_data;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NOT_READY;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_error_response_t) +
                     sizeof(spdm_error_data_response_not_ready_t));
    spdm_response = (void *)response;
    error_data = (spdm_error_data_response_not_ready_t *)(spdm_response + 1);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_RESPONSE_NOT_READY);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NOT_READY);
    assert_int_equal(error_data->request_code, SPDM_FINISH);
    free(data1);
}
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

/**
 * Test 6: receiving a correct FINISH from the requester, but the responder
 * is not set no receive a FINISH message because previous messages (namely,
 * GET_CAPABILITIES, NEGOTIATE_ALGORITHMS or GET_DIGESTS) have not been
 * received.
 * Expected behavior: the responder rejects the request, and produces an
 * ERROR message indicating the UnexpectedRequest.
 **/
static void rsp_finish_rsp_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NOT_STARTED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
    free(data1);
}

static void rsp_finish_rsp_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    session_info->session_transcript.message_m.buffer_size =
        session_info->session_transcript.message_m.max_buffer_size;
    spdm_context->transcript.message_b.buffer_size =
        spdm_context->transcript.message_b.max_buffer_size;
    spdm_context->transcript.message_c.buffer_size =
        spdm_context->transcript.message_c.max_buffer_size;
    spdm_context->transcript.message_mut_b.buffer_size =
        spdm_context->transcript.message_mut_b.max_buffer_size;
    spdm_context->transcript.message_mut_c.buffer_size =
        spdm_context->transcript.message_mut_c.max_buffer_size;
#endif

    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(session_info->session_transcript.message_m.buffer_size, 0);
    assert_int_equal(spdm_context->transcript.message_b.buffer_size, 0);
    assert_int_equal(spdm_context->transcript.message_c.buffer_size, 0);
    assert_int_equal(spdm_context->transcript.message_mut_b.buffer_size, 0);
    assert_int_equal(spdm_context->transcript.message_mut_c.buffer_size, 0);
#endif

    free(data1);
}

/**
 * Test 8: receiving a correct FINISH message from the requester with
 * correct MAC and signature (with mutual authentication), and 'handshake in
 * the clear'.
 * Expected behavior: the responder accepts the request and produces a valid
 * FINISH_RSP response message.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_CERT_PARSE_SUPPORT is disabled, as
 * the case verifies the Requester's signature with the leaf key of its certificate chain.
 **/
static void rsp_finish_rsp_case8(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data2,
        data_size2,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = 1;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request3.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t *)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request3,
                                  sizeof(spdm_finish_request_t));

    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request3.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);
    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request3_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request3_size,
                                         &m_libspdm_finish_request3,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT) */
}

/**
 * Test 9: receiving a correct FINISH message from the requester, but the
 * responder has no capabilities for key exchange.
 * Expected behavior: the responder refuses the FINISH message and produces
 * an ERROR message indicating the UnsupportedRequest.
 **/
static void rsp_finish_rsp_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    /* no key exchange capabilities (responder)*/
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, SPDM_FINISH);
    free(data1);
}

/**
 * Test 10: receiving a correct FINISH message from the requester, but the
 * responder is not correctly setup by not initializing a session during
 * KEY_EXCHANGE.
 * Expected behavior: the responder refuses the FINISH message and produces
 * an ERROR message indicating the UnsupportedRequest.
 **/
static void rsp_finish_rsp_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_NOT_STARTED);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
    free(data1);
}

/**
 * Test 11: receiving a FINISH message from the requester with an incorrect
 * MAC (all-zero).
 * Expected behavior: the responder refuses the FINISH message and produces
 * an ERROR message indicating the DecryptError.
 **/
static void rsp_finish_rsp_case11(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_set_mem(ptr, hmac_size, (uint8_t)(0x00)); /*all-zero MAC*/
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_DECRYPT_ERROR);
    assert_int_equal(spdm_response->header.param2, 0);
    free(data1);
}

/**
 * Test 12: receiving a FINISH message from the requester with an incorrect
 * MAC (arbitrary).
 * Expected behavior: the responder refuses the FINISH message and produces
 * an ERROR message indicating the DecryptError.
 **/
static void rsp_finish_rsp_case12(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    uint8_t zero_data[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    /*arbitrary MAC*/
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_set_mem(zero_data, hash_size, (uint8_t)(0x00));
    libspdm_hmac_all(g_libspdm_use_hash_algo, zero_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_DECRYPT_ERROR);
    assert_int_equal(spdm_response->header.param2, 0);
    free(data1);
}

/**
 * Test 13:
 * Expected behavior:
 **/
static void rsp_finish_rsp_case13(void **state)
{
}

/**
 * Test 14: receiving a FINISH message from the requester with an incorrect
 * MAC size (only the correct first half of the MAC).
 * Expected behavior: the responder refuses the FINISH message and produces
 * an ERROR message indicating the InvalidRequest.
 **/
static void rsp_finish_rsp_case14(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xE;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    libspdm_set_mem(ptr + hmac_size/2, hmac_size/2, (uint8_t) 0x00); /* half HMAC size*/
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size/2;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
    free(data1);
}

/**
 * Test 15: receiving a FINISH message from the requester with an incorrect
 * signature (all-zero), but a correct MAC.
 * Expected behavior: the responder refuses the FINISH message and produces
 * an ERROR message indicating the DecryptError.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_CERT_PARSE_SUPPORT is disabled, as
 * the case verifies the Requester's signature with the leaf key of its certificate chain.
 **/
static void rsp_finish_rsp_case15(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xF;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = 1;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request3.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t *)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request3,
                                  sizeof(spdm_finish_request_t));

    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request3.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);

    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    libspdm_set_mem(m_libspdm_finish_request3.signature,
                    req_asym_signature_size, (uint8_t) 0x00); /*zero signature*/
    m_libspdm_finish_request3_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request3_size,
                                         &m_libspdm_finish_request3,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_DECRYPT_ERROR);
    assert_int_equal(spdm_response->header.param2, 0);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT) */
}

/**
 * Test 16: receiving a FINISH message from the requester with an incorrect
 * signature (arbitrary), but a correct MAC.
 * Expected behavior: the responder refuses the FINISH message and produces
 * an ERROR message indicating the DecryptError.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_CERT_PARSE_SUPPORT is disabled, as
 * the case verifies the Requester's signature with the leaf key of its certificate chain.
 **/
static void rsp_finish_rsp_case16(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t random_buffer[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x10;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = 1;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request3.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t *)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request3,
                                  sizeof(spdm_finish_request_t));
    /*randomize signature*/
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), random_buffer);

    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request3.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, random_buffer, hash_size, ptr, &req_asym_signature_size);

    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request3_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request3_size,
                                         &m_libspdm_finish_request3,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_DECRYPT_ERROR);
    assert_int_equal(spdm_response->header.param2, 0);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT) */
}

/**
 * Test 17: receiving a correct FINISH from the requester.
 * Expected behavior: the responder accepts the request and produces a valid FINISH
 * response message, and buffer F receives the exchanged FINISH and FINISH_RSP messages.
 **/
static void rsp_finish_rsp_case17(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x11;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer, hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context, LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(
        spdm_context, m_libspdm_finish_request1_size, &m_libspdm_finish_request1,
        &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->session_info[0].session_transcript.message_f.buffer_size,
                     m_libspdm_finish_request1_size + response_size);
    assert_memory_equal(spdm_context->session_info[0].session_transcript.message_f.buffer,
                        &m_libspdm_finish_request1, m_libspdm_finish_request1_size);
    assert_memory_equal(spdm_context->session_info[0].session_transcript.message_f.buffer +
                        m_libspdm_finish_request1_size,
                        response, response_size);
#endif

    free(data1);
}

/**
 * Test 18: receiving a correct FINISH message from the requester with
 * correct MAC and signature (with mutual authentication), and 'handshake in
 * the clear'. The slot_id for requester mutual authentication is 0xFF.
 * Expected behavior: the responder accepts the request and produces a valid
 * FINISH_RSP response message.
 **/
static void rsp_finish_rsp_case18(void **state)
{
#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x12;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PUB_KEY_ID_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PUB_KEY_ID_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_key(g_libspdm_use_asym_algo, &data1, &data_size1)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_public_key_provision = data1;
    spdm_context->local_context.local_public_key_provision_size = data_size1;
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_key(g_libspdm_use_req_asym_algo, &data2, &data_size2)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.peer_public_key_provision = data2;
    spdm_context->local_context.peer_public_key_provision_size = data_size2;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = 1;
    session_info->local_used_cert_chain_slot_id = 0xFF;
    session_info->peer_used_cert_chain_slot_id = 0xFF;

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request4.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t *)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request4,
                                  sizeof(spdm_finish_request_t));

    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request4.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);

    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;

    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request4_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request4_size,
                                         &m_libspdm_finish_request4,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#endif /* LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP */
}

/**
 * Test 19: receiving a invalid FINISH request message, enable mutual authentication without using the encapsulated request flow,
 * that is KEY_EXCHANGE_RSP.MutAuthRequested equals 0x01.
 * SlotID in FINISH request message is 10, but it shall be 0xFF or between 0 and 7 inclusive.
 * Expected behavior: generate an ERROR_RESPONSE with code SPDM_ERROR_CODE_INVALID_REQUEST.
 **/
static void rsp_finish_rsp_case19(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x13;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request5.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t *)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request5,
                                  sizeof(spdm_finish_request_t));
#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request5.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);
#endif
    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request5_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request5_size,
                                         &m_libspdm_finish_request5,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
}

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
/**
 * Test 20: receiving a invalid FINISH request message, enable mutual authentication with using the encapsulated request flow,
 * that is KEY_EXCHANGE_RSP.MutAuthRequested equals 0x02.
 * SlotID in FINISH request message is 3, but it shall match the value 0 in final ENCAPSULATED_RESPONSE_ACK.EncapsulatedRequest.
 * Expected behavior: generate an ERROR_RESPONSE with code SPDM_ERROR_CODE_INVALID_REQUEST.
 **/
static void rsp_finish_rsp_case20(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x14;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t *)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));
#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);
#endif
    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

/**
 * Test 21: receiving a valid FINISH request message, due to disable mutual authentication,
 * although SlotID in FINISH request message is 10, it shall be ignored when read.
 * Expected behavior: the responder accepts the request and produces a valid
 * FINISH_RSP response message.
 **/
static void rsp_finish_rsp_case21(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x15;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = 0;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request6.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request6,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request6_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request6_size,
                                         &m_libspdm_finish_request6,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);
    free(data1);
}

/**
 * Test 22: receiving a valid FINISH request message, enable mutual authentication without using the encapsulated request flow,
 * that is KEY_EXCHANGE_RSP.MutAuthRequested equals 0x01.
 * although SlotID in FINISH request message is 3, it no need match the value 0 in final ENCAPSULATED_RESPONSE_ACK.EncapsulatedRequest.
 * Expected behavior: the responder accepts the request and produces a valid
 * FINISH_RSP response message.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_CERT_PARSE_SUPPORT is disabled, as
 * the case verifies the Requester's signature with the leaf key of its certificate chain.
 **/
static void rsp_finish_rsp_case22(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x16;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data2,
        data_size2,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t *)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));

    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);

    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT) */
}

/**
 * Test 23: Same as test case 22 but test signature endianness.
 * Big-Endian Sign. Little-Endian Verify.
 * Expecting signature to fail.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void rsp_finish_rsp_case23(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t* spdm_response;
    void* data1;
    size_t data_size1;
    void* data2;
    size_t data_size2;
    uint8_t* ptr;
    uint8_t* cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t* session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 23;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_LITTLE_ONLY;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data2,
        data_size2,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t*)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t*)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t*)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));
#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);
#endif
    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void*)response;

    /* Expecting failure on little-endian signature */
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif
}

/**
 * Test 24: Same as test case 22 but test signature endianness.
 * Big-Endian Sign. Big-Endian Verify.
 * Expecting signature to PASS.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_CERT_PARSE_SUPPORT is disabled, as
 * the case verifies the Requester's signature with the leaf key of its certificate chain.
 **/
static void rsp_finish_rsp_case24(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t* spdm_response;
    void* data1;
    size_t data_size1;
    void* data2;
    size_t data_size2;
    uint8_t* ptr;
    uint8_t* cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t* session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 24;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_BIG_ONLY;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data2,
        data_size2,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t*)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t*)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t*)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));

    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);

    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void*)response;

    /* Expecting pass on big-endian signature */
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT) */
}

/**
 * Test 25: Same as test case 22, but test signature endianness.
 * Big Endian Sign. Big or Little Endian Verify.
 * Expecting signature to PASS.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_CERT_PARSE_SUPPORT is disabled, as
 * the case verifies the Requester's signature with the leaf key of its certificate chain.
 **/
static void rsp_finish_rsp_case25(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t* spdm_response;
    void* data1;
    size_t data_size1;
    void* data2;
    size_t data_size2;
    uint8_t* ptr;
    uint8_t* cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t* session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 25;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_BIG_OR_LITTLE;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data2,
        data_size2,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t*)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t*)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t*)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));

    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);

    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT) */
}

/**
 * Test 26: Same as test case 22, but test endian verification.
 * Sign as Little Endian, Verify as Little.
 * Expecting signature to PASS.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_CERT_PARSE_SUPPORT is disabled, as
 * the case verifies the Requester's signature with the leaf key of its certificate chain.
 **/
static void rsp_finish_rsp_case26(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t* spdm_response;
    void* data1;
    size_t data_size1;
    void* data2;
    size_t data_size2;
    uint8_t* ptr;
    uint8_t* cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t* session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 26;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_LITTLE_ONLY;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data2,
        data_size2,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t*)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t*)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t*)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));

    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);

    /* Switch signature to little endian */
    libspdm_copy_signature_swap_endian(
        g_libspdm_use_req_asym_algo,
        ptr, req_asym_signature_size,
        ptr, req_asym_signature_size);

    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT) */
}

/**
 * Test 27: Same as test case 22, but test endian verification.
 * Sign as Little Endian, Verify as Big.
 * Expecting signature to FAIL.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void rsp_finish_rsp_case27(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t* spdm_response;
    void* data1;
    size_t data_size1;
    void* data2;
    size_t data_size2;
    uint8_t* ptr;
    uint8_t* cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t* session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 27;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_BIG_ONLY;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data2,
        data_size2,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t*)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t*)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t*)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));
#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);

    /* Switch signature to little endian */
    libspdm_copy_signature_swap_endian(
        g_libspdm_use_req_asym_algo,
        ptr, req_asym_signature_size,
        ptr, req_asym_signature_size);
#endif
    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif
}

/**
 * Test 28: Same as test case 22, but test endian verification.
 * Sign as Little Endian, Verify as Big Or Little.
 * Expecting signature to PASS.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP or LIBSPDM_CERT_PARSE_SUPPORT is disabled, as
 * the case verifies the Requester's signature with the leaf key of its certificate chain.
 **/
static void rsp_finish_rsp_case28(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t* spdm_test_context;
    libspdm_context_t* spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t* spdm_response;
    void* data1;
    size_t data_size1;
    void* data2;
    size_t data_size2;
    uint8_t* ptr;
    uint8_t* cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t* session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 28;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;
    spdm_context->spdm_10_11_verify_signature_endian =
        LIBSPDM_SPDM_10_11_VERIFY_SIGNATURE_ENDIAN_LITTLE_ONLY;

    libspdm_reset_message_a(spdm_context);
    g_key_exchange_start_mut_auth = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data2, data_size2);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size2;
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data2, data_size2,
        spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        data2,
        data_size2,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t*)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    cert_buffer = (uint8_t*)data2;
    cert_buffer_size = data_size2;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t*)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));

    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);

    /* Switch signature to little endian */
    libspdm_copy_signature_swap_endian(
        g_libspdm_use_req_asym_algo,
        ptr, req_asym_signature_size,
        ptr, req_asym_signature_size);

    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void*)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);

    g_key_exchange_start_mut_auth = 0;
    free(data1);
    free(data2);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_CERT_PARSE_SUPPORT) */
}

/**
 * Test 29: Receive the correct FINISH from the requester, and
 * the requester and responder have not set HANDSHAKE_IN_THE_CLEAR.
 * Expected behavior: the responder accepts the request and produces a valid
 * FINISH_RSP response message, and The ResponderVerifyData field is absent.
 **/
static void rsp_finish_rsp_case29(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 29;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    /* The requester and responder have not set HANDSHAKE_IN_THE_CLEAR*/
    spdm_context->connection_info.capability.flags &=
        ~SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);

    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    /* The ResponderVerifyData field shall be absent.*/
    assert_int_equal(response_size, sizeof(spdm_finish_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    free(data1);
}

/**
 * Test 30: SPDM version 1.4, with OpaqueData.
 * Expected behavior: the responder accepts the request and produces a valid
 * FINISH_RSP response message.
 **/
static void rsp_finish_rsp_case30(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 30;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    /* The requester and responder have not set HANDSHAKE_IN_THE_CLEAR*/
    spdm_context->connection_info.capability.flags &=
        ~SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);

    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);

    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    m_libspdm_finish_request8.opaque_data_size = sizeof(m_libspdm_finish_request8.opaque_data);

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request8.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request8,
                                  sizeof(spdm_finish_request_t) + sizeof(uint16_t) +
                                  m_libspdm_finish_request8.opaque_data_size);
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request8_size = sizeof(spdm_finish_request_t) + hmac_size +
                                     sizeof(uint16_t) + m_libspdm_finish_request8.opaque_data_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request8_size,
                                         &m_libspdm_finish_request8,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    /* The ResponderVerifyData field shall be absent.*/
    ptr = (uint8_t *)response + sizeof(spdm_finish_response_t);
    assert_int_equal(response_size,
                     sizeof(spdm_finish_response_t) + sizeof(uint16_t) +
                     libspdm_read_uint16(ptr));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    free(data1);
}

/**
 * Test 31: SPDM version 1.4, with OpaqueData.
 * Expected behavior: the responder accepts the request and produces a valid
 * FINISH_RSP response message with integrator defined opaque data in the response.
 **/
static void rsp_finish_rsp_case31(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 31;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state =
        LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo =
        g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo =
        g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec =
        g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group =
        g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite =
        g_libspdm_use_aead_algo;
    spdm_context->connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    g_generate_finish_opaque_data = true;
    libspdm_secret_lib_finish_opaque_data_size = 8;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] =
        data_size1;

    libspdm_reset_message_a(spdm_context);

    /* The requester and responder have not set HANDSHAKE_IN_THE_CLEAR*/
    spdm_context->connection_info.capability.flags &=
        ~SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);

    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);

    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    m_libspdm_finish_request8.opaque_data_size = sizeof(m_libspdm_finish_request8.opaque_data);

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request8.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size,
                     cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request8,
                                  sizeof(spdm_finish_request_t) + sizeof(uint16_t) +
                                  m_libspdm_finish_request8.opaque_data_size);
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request8_size = sizeof(spdm_finish_request_t) + hmac_size +
                                     sizeof(uint16_t) + m_libspdm_finish_request8.opaque_data_size;
    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request8_size,
                                         &m_libspdm_finish_request8,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    /* The ResponderVerifyData field shall be absent.*/
    ptr = (uint8_t *)response + sizeof(spdm_finish_response_t);
    assert_int_equal(libspdm_read_uint16(ptr),
                     libspdm_secret_lib_finish_opaque_data_size);
    assert_int_equal(response_size,
                     sizeof(spdm_finish_response_t) + sizeof(uint16_t) +
                     libspdm_read_uint16(ptr));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code,
                     SPDM_FINISH_RSP);
    g_generate_finish_opaque_data = false;
    free(data1);
}

#if (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && \
    (LIBSPDM_CERT_PARSE_SUPPORT)
/* Record cert_chain as the Requester's certificate chain in the given slot, as retrieving it
 * through the encapsulated GET_CERTIFICATE flow would. */
static bool record_peer_cert_chain(libspdm_context_t *spdm_context, uint8_t slot_id,
                                   void *cert_chain, size_t cert_chain_size)
{
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer),
                     cert_chain, cert_chain_size);
    spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer_size = cert_chain_size;

    return true;
#else
    if (!libspdm_hash_all(
            spdm_context->connection_info.algorithm.base_hash_algo, cert_chain, cert_chain_size,
            spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer_hash)) {
        return false;
    }
    spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);

    libspdm_free_peer_leaf_cert_public_key(spdm_context, slot_id);
    return libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.req_base_asym_alg,
        cert_chain, cert_chain_size,
        &spdm_context->connection_info.peer_used_cert_chain[slot_id].leaf_cert_public_key);
#endif
}

/**
 * Test 32: receiving a valid FINISH after session-based mutual authentication through the
 * encapsulated request flow, in which the Integrator designated Requester certificate slot 3
 * with LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID rather than the slot 0 that KEY_EXCHANGE_RSP had
 * to carry. Slot 0 holds a chain with a different key, so verification against the wrong slot
 * cannot succeed by accident.
 * Expected behavior: FINISH.Param2 is 3 and the signature is made with slot 3's key, as the final
 * ENCAPSULATED_RESPONSE_ACK told the Requester to do, and the responder accepts it and produces a
 * valid FINISH_RSP.
 **/
static void rsp_finish_rsp_case32(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    void *data3;
    size_t data_size3;
    uint8_t *ptr;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    libspdm_data_parameter_t parameter;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;
    uint8_t slot_id;
    bool result;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x20;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;
    libspdm_reset_message_a(spdm_context);

    /* The Requester's certificate chain, whose key signs FINISH, was retrieved from slot 3. Slot 0
     * holds a chain of the same algorithm but with a different key. */
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
    }
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data3,
                                                         &data_size3, NULL, NULL)) {
        assert_true(false);
    }
    result = record_peer_cert_chain(spdm_context, 3, data2, data_size2);
    assert_true(result);
    result = record_peer_cert_chain(spdm_context, 0, data3, data_size3);
    assert_true(result);

    /* The session as KEY_EXCHANGE_RSP leaves it: the encapsulated flows require SlotIDParam to be
     * 0, so both the peer slot and the slot to be designated start at 0. */
    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
    session_info->encap_context.mut_auth_req_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer, hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context, LIBSPDM_SESSION_STATE_HANDSHAKING);

    /* Having retrieved the chain, the Integrator designates slot 3, and the flow then ends with the
     * final ENCAPSULATED_RESPONSE_ACK conveying that slot. */
    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_SESSION;
    libspdm_write_uint32(parameter.additional_data, session_id);
    slot_id = 3;
    status = libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID, &parameter,
                              &slot_id, sizeof(slot_id));
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(session_info->encap_context.mut_auth_req_slot_id, 3);
    assert_int_equal(session_info->peer_used_cert_chain_slot_id, 3);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;

    /* FINISH with Param2 of 3, signed with slot 3's key over a transcript that includes slot 3's
     * chain. */
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    libspdm_hash_all(g_libspdm_use_hash_algo, data1, data_size1, cert_buffer_hash);
    libspdm_hash_all(g_libspdm_use_hash_algo, data2, data_size2, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));
    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);
    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;

    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);

    free(data1);
    free(data2);
    free(data3);
}

/**
 * Test 33: the same as test 32, but the Requester signs FINISH with the key of slot 0 rather than
 * of the designated slot 3, while still claiming slot 3 in FINISH.Param2. Slot 0 holds the chain
 * that KEY_EXCHANGE_RSP could not help but name, so this is what verifying against the slot from
 * KEY_EXCHANGE_RSP instead of the designated slot would wrongly accept.
 * Expected behavior: the responder verifies against slot 3, the signature does not match, and it
 * generates an ERROR_RESPONSE with code SPDM_ERROR_CODE_DECRYPT_ERROR.
 **/
static void rsp_finish_rsp_case33(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_error_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    void *data3;
    size_t data_size3;
    uint8_t *ptr;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t req_cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    libspdm_data_parameter_t parameter;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;
    size_t req_asym_signature_size;
    uint8_t slot_id;
    bool result;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x21;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;
    libspdm_reset_message_a(spdm_context);

    /* The chain whose key signs FINISH sits in slot 0. Slot 3, which will be designated, holds a
     * chain of the same algorithm but with a different key. */
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
    }
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data3,
                                                         &data_size3, NULL, NULL)) {
        assert_true(false);
    }
    result = record_peer_cert_chain(spdm_context, 0, data2, data_size2);
    assert_true(result);
    result = record_peer_cert_chain(spdm_context, 3, data3, data_size3);
    assert_true(result);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->local_used_cert_chain_slot_id = 0;
    session_info->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_ENCAP_REQUEST;
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH;
    session_info->encap_context.mut_auth_req_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer, hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context, LIBSPDM_SESSION_STATE_HANDSHAKING);

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_SESSION;
    libspdm_write_uint32(parameter.additional_data, session_id);
    slot_id = 3;
    status = libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID, &parameter,
                              &slot_id, sizeof(slot_id));
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    session_info->encap_context.flow_type = LIBSPDM_ENCAP_FLOW_NONE;

    /* FINISH with Param2 of 3, but signed with slot 0's key over a transcript that includes
     * slot 0's chain. */
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    req_asym_signature_size = libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo);
    ptr = m_libspdm_finish_request7.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    libspdm_hash_all(g_libspdm_use_hash_algo, data1, data_size1, cert_buffer_hash);
    libspdm_hash_all(g_libspdm_use_hash_algo, data2, data_size2, req_cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, req_cert_buffer_hash, hash_size);
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request7,
                                  sizeof(spdm_finish_request_t));
    libspdm_requester_data_sign(
        spdm_context,
        m_libspdm_finish_request7.header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
            0, SPDM_FINISH,
            g_libspdm_use_req_asym_algo, g_libspdm_use_req_pqc_asym_algo, g_libspdm_use_hash_algo,
            false, libspdm_get_managed_buffer(&m_th_curr),
            libspdm_get_managed_buffer_size(&m_th_curr),
            ptr, &req_asym_signature_size);
    libspdm_append_managed_buffer(&m_th_curr, ptr, req_asym_signature_size);
    ptr += req_asym_signature_size;
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request7_size = sizeof(spdm_finish_request_t) +
                                     req_asym_signature_size + hmac_size;

    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request7_size,
                                         &m_libspdm_finish_request7,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_DECRYPT_ERROR);
    assert_int_equal(spdm_response->header.param2, 0);

    free(data1);
    free(data2);
    free(data3);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (..) */

#if LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP
/**
 * Test 34: receiving a correct FINISH from the Requester when both endpoints support Heartbeat
 * and the Responder's HeartbeatPeriod is non-zero.
 * Expected behavior: the Responder produces a FINISH_RSP and starts the session watchdog.
 **/
static void rsp_finish_rsp_case34(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x22;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    /* Both endpoints support Heartbeat and the Responder offers a non-zero HeartbeatPeriod, so
     * the Responder starts the session watchdog. */
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HBEAT_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP;
    spdm_context->local_context.heartbeat_period = 2;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    libspdm_watchdog_clear_stats();

    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);

    assert_int_equal(libspdm_watchdog_get_stats()->start_count, 1);
    assert_int_equal(libspdm_watchdog_get_stats()->start_session_id, session_id);
    assert_int_equal(libspdm_watchdog_get_stats()->start_timeout,
                     spdm_context->local_context.heartbeat_period * 2);
    assert_int_equal(libspdm_watchdog_get_stats()->stop_count, 0);
    assert_int_equal(libspdm_watchdog_get_stats()->reset_count, 0);

    free(data1);
}

/**
 * Test 35: receiving a correct FINISH from the Requester when both endpoints support
 * Heartbeat but the Responder's HeartbeatPeriod is zero.
 * Expected behavior: the Responder produces a FINISH_RSP and does not start a watchdog, as a
 * session on which a heartbeat is not desired does not time out.
 **/
static void rsp_finish_rsp_case35(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x23;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    /* Both endpoints support Heartbeat but the Responder offers a HeartbeatPeriod of zero,
     * which means that a heartbeat is not desired on this session. */
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HBEAT_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP;
    spdm_context->local_context.heartbeat_period = 0;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    ptr = m_libspdm_finish_request1.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request1,
                                  sizeof(spdm_finish_request_t));
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request1_size = sizeof(spdm_finish_request_t) + hmac_size;
    libspdm_watchdog_clear_stats();

    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request1_size,
                                         &m_libspdm_finish_request1,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + hmac_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);

    assert_int_equal(libspdm_watchdog_get_stats()->start_count, 0);
    assert_int_equal(libspdm_watchdog_get_stats()->stop_count, 0);
    assert_int_equal(libspdm_watchdog_get_stats()->reset_count, 0);

    free(data1);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP */

/**
 * Test 36: receiving a correct SPDM 1.4 FINISH without a signature whose Param2 is 10, when an
 * OpaqueData format is selected. Param2 is only valid if Param1 is 0x01, otherwise it is reserved,
 * and a reserved field is ignored when read.
 * Expected behavior: the Responder produces a FINISH_RSP and passes a req_slot_id of 0 to
 * libspdm_finish_rsp_opaque_data.
 **/
static void rsp_finish_rsp_case36(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_finish_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    uint8_t *ptr;
    uint8_t *cert_buffer;
    size_t cert_buffer_size;
    uint8_t cert_buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
    uint8_t request_finished_key[LIBSPDM_MAX_HASH_SIZE];
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint32_t hash_size;
    uint32_t hmac_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x24;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.measurement_spec = g_libspdm_use_measurement_spec;
    spdm_context->connection_info.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        return;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = data1;
    spdm_context->local_context.local_cert_chain_provision_size[0] = data_size1;

    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer,
        hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    hmac_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    m_libspdm_finish_request9.opaque_data_size = sizeof(m_libspdm_finish_request9.opaque_data);
    ptr = m_libspdm_finish_request9.signature;
    libspdm_init_managed_buffer(&m_th_curr, sizeof(m_th_curr.buffer));
    cert_buffer = (uint8_t *)data1;
    cert_buffer_size = data_size1;
    libspdm_hash_all(g_libspdm_use_hash_algo, cert_buffer, cert_buffer_size, cert_buffer_hash);
    /* transcript.message_a size is 0*/
    libspdm_append_managed_buffer(&m_th_curr, cert_buffer_hash, hash_size);
    /* session_transcript.message_k is 0*/
    libspdm_append_managed_buffer(&m_th_curr, (uint8_t *)&m_libspdm_finish_request9,
                                  sizeof(spdm_finish_request_t) + sizeof(uint16_t) +
                                  m_libspdm_finish_request9.opaque_data_size);
    libspdm_set_mem(request_finished_key, LIBSPDM_MAX_HASH_SIZE, (uint8_t)(0xFF));
    libspdm_hash_all(g_libspdm_use_hash_algo, libspdm_get_managed_buffer(&m_th_curr),
                     libspdm_get_managed_buffer_size(&m_th_curr), hash_data);
    libspdm_hmac_all(g_libspdm_use_hash_algo, hash_data, hash_size,
                     request_finished_key, hash_size, ptr);
    m_libspdm_finish_request9_size = sizeof(spdm_finish_request_t) + sizeof(uint16_t) +
                                     m_libspdm_finish_request9.opaque_data_size + hmac_size;
    g_finish_opaque_data_req_slot_id = 0xFF;

    response_size = sizeof(response);
    status = libspdm_get_response_finish(spdm_context,
                                         m_libspdm_finish_request9_size,
                                         &m_libspdm_finish_request9,
                                         &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_finish_response_t) + sizeof(uint16_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_FINISH_RSP);
    assert_int_equal(g_finish_opaque_data_req_slot_id, 0);

    free(data1);
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
/* Set up a handshaking session in which KEY_EXCHANGE_RSP requested mutual authentication with the
 * Requester's certificate chain in slot 0, without recording that chain, and then send a FINISH
 * with a signature. The signature is never checked against a key, so it is all zeros. */
static void send_signed_finish(libspdm_context_t *spdm_context, void *local_cert_chain,
                               size_t local_cert_chain_size, size_t *response_size,
                               void *response)
{
    libspdm_return_t status;
    libspdm_session_info_t *session_info;
    libspdm_finish_request_mine_t request;
    size_t request_size;
    uint32_t session_id;
    uint32_t hash_size;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->local_context.local_cert_chain_provision[0] = local_cert_chain;
    spdm_context->local_context.local_cert_chain_provision_size[0] = local_cert_chain_size;
    libspdm_reset_message_a(spdm_context);

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, false);
    session_info->local_used_cert_chain_slot_id = 0;
    session_info->peer_used_cert_chain_slot_id = 0;
    session_info->mut_auth_requested = SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED;
    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    libspdm_set_mem(m_placeholder_buffer, hash_size, (uint8_t)(0xFF));
    libspdm_secured_message_set_request_finished_key(
        session_info->secured_message_context, m_placeholder_buffer, hash_size);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context, LIBSPDM_SESSION_STATE_HANDSHAKING);

    libspdm_zero_mem(&request, sizeof(request));
    request.header.spdm_version = SPDM_MESSAGE_VERSION_11;
    request.header.request_response_code = SPDM_FINISH;
    request.header.param1 = SPDM_FINISH_REQUEST_ATTRIBUTES_SIGNATURE_INCLUDED;
    request.header.param2 = 0;
    request_size = sizeof(spdm_finish_request_t) +
                   libspdm_get_req_asym_signature_size(g_libspdm_use_req_asym_algo) + hash_size;

    status = libspdm_get_response_finish(spdm_context, request_size, &request,
                                         response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT) */

/**
 * Test 37: KEY_EXCHANGE_RSP requested mutual authentication with slot 0, but the Responder has no
 * certificate chain recorded for that slot, as after an encapsulated flow that did not retrieve
 * one. The Requester then sends a signed FINISH.
 * Expected behavior: the FINISH transcript cannot include the hash of the Requester's certificate
 * chain, so the Responder generates an ERROR_RESPONSE with code SPDM_ERROR_CODE_UNSPECIFIED rather
 * than asserting.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP is not set or
 * LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT is set, as the recorded certificate chain then provides the
 * transcript.
 **/
static void rsp_finish_rsp_case37(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_error_response_t *spdm_response;
    void *data1;
    size_t data_size1;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x25;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
    }
    assert_int_equal(spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size, 0);

    response_size = sizeof(response);
    send_signed_finish(spdm_context, data1, data_size1, &response_size, response);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSPECIFIED);
    assert_int_equal(spdm_response->header.param2, 0);

    free(data1);
#else
    skip();
#endif
}

/**
 * Test 38: KEY_EXCHANGE_RSP requested mutual authentication with slot 0. The Responder recorded
 * the hash of the Requester's certificate chain for that slot but not its public key, as when the
 * key of the leaf certificate could not be retrieved. The Requester then sends a signed FINISH.
 * Expected behavior: the signature cannot be verified, so the Responder generates an
 * ERROR_RESPONSE with code SPDM_ERROR_CODE_DECRYPT_ERROR rather than asserting.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP is not set or
 * LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT is set, as the public key is then taken from the recorded
 * certificate chain.
 **/
static void rsp_finish_rsp_case38(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_error_response_t *spdm_response;
    void *data1;
    size_t data_size1;
    void *data2;
    size_t data_size2;
    bool result;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x26;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data1,
                                                         &data_size1, NULL, NULL)) {
        assert_true(false);
    }
    if (!libspdm_read_requester_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_req_asym_algo, &data2,
                                                         &data_size2, NULL, NULL)) {
        assert_true(false);
    }
    result = libspdm_hash_all(g_libspdm_use_hash_algo, data2, data_size2,
                              spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    assert_true(result);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(g_libspdm_use_hash_algo);
    assert_null(spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);

    response_size = sizeof(response);
    send_signed_finish(spdm_context, data1, data_size1, &response_size, response);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_DECRYPT_ERROR);
    assert_int_equal(spdm_response->header.param2, 0);

    free(data1);
    free(data2);
#else
    skip();
#endif
}

int libspdm_rsp_finish_rsp_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Success Case*/
        cmocka_unit_test(rsp_finish_rsp_case1),
        /* Can be populated with new test.*/
        cmocka_unit_test(rsp_finish_rsp_case2),
        /* response_state: SPDM_RESPONSE_STATE_BUSY*/
        cmocka_unit_test(rsp_finish_rsp_case3),
        /* response_state: SPDM_RESPONSE_STATE_NEED_RESYNC*/
        cmocka_unit_test(rsp_finish_rsp_case4),
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        /* response_state: LIBSPDM_RESPONSE_STATE_NOT_READY*/
        cmocka_unit_test(rsp_finish_rsp_case5),
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
        /* connection_state Check*/
        cmocka_unit_test(rsp_finish_rsp_case6),
        /* Buffer reset*/
        cmocka_unit_test(rsp_finish_rsp_case7),
        /* Success Case*/
        cmocka_unit_test(rsp_finish_rsp_case8),
        /* Unsupported KEY_EX capabilities*/
        cmocka_unit_test(rsp_finish_rsp_case9),
        /* Uninitialized session*/
        cmocka_unit_test(rsp_finish_rsp_case10),
        /* Incorrect MAC*/
        cmocka_unit_test(rsp_finish_rsp_case11),
        cmocka_unit_test(rsp_finish_rsp_case12),
        /* Can be populated with new test.*/
        cmocka_unit_test(rsp_finish_rsp_case13),
        cmocka_unit_test(rsp_finish_rsp_case14),
        /* Incorrect signature*/
        cmocka_unit_test(rsp_finish_rsp_case15),
        cmocka_unit_test(rsp_finish_rsp_case16),
        /* Buffer verification*/
        cmocka_unit_test(rsp_finish_rsp_case17),
        /* Success Case, enable mutual authentication and use slot_id 0xFF */
        cmocka_unit_test(rsp_finish_rsp_case18),
        /* Invalid SlotID in FINISH request message when mutual authentication */
        cmocka_unit_test_setup(rsp_finish_rsp_case19, libspdm_unit_test_reset_context),
        #if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
        cmocka_unit_test_setup(rsp_finish_rsp_case20, libspdm_unit_test_reset_context),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */
        /* If FINISH.Param1 != 0x01, then FINISH.Param2 is reserved, shall be ignored when read */
        cmocka_unit_test_setup(rsp_finish_rsp_case21, libspdm_unit_test_reset_context),
        /* If KEY_EXCHANGE_RSP.MutAuthRequested equals neither 0x02 nor 0x04, FINISH.Param2 no need match ENCAPSULATED_RESPONSE_ACK.EncapsulatedRequest */
        cmocka_unit_test_setup(rsp_finish_rsp_case22, libspdm_unit_test_reset_context),
        /* Big Endian Sign - Little Endian Verify */
        cmocka_unit_test_setup(rsp_finish_rsp_case23, libspdm_unit_test_reset_context),
        /* Big Endian Sign - Big Endian Verify */
        cmocka_unit_test_setup(rsp_finish_rsp_case24, libspdm_unit_test_reset_context),
        /* Big Endian Sign - Big or Little Endian Verify */
        cmocka_unit_test_setup(rsp_finish_rsp_case25, libspdm_unit_test_reset_context),
        /* Little Endian Sign - Little Endian Verify*/
        cmocka_unit_test_setup(rsp_finish_rsp_case26, libspdm_unit_test_reset_context),
        /* Little Endian Sign - Big Endian Verify */
        cmocka_unit_test_setup(rsp_finish_rsp_case27, libspdm_unit_test_reset_context),
        /* Little Endian Sign - Big or Little Endian Verify */
        cmocka_unit_test_setup(rsp_finish_rsp_case28, libspdm_unit_test_reset_context),
        /* The requester and responder have not set HANDSHAKE_IN_THE_CLEAR*/
        cmocka_unit_test(rsp_finish_rsp_case29),
        /* SPDM 1.4 with OpaqueData */
        cmocka_unit_test(rsp_finish_rsp_case30),
        /* SPDM 1.4, the Responder using integrator defined opaque data */
        cmocka_unit_test(rsp_finish_rsp_case31),
        #if (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && \
        (LIBSPDM_CERT_PARSE_SUPPORT)
        /* FINISH is verified against the slot designated in the final ENCAPSULATED_RESPONSE_ACK */
        cmocka_unit_test_setup(rsp_finish_rsp_case32, libspdm_unit_test_reset_context),
        /* FINISH signed with the key of a slot other than the designated one */
        cmocka_unit_test_setup(rsp_finish_rsp_case33, libspdm_unit_test_reset_context),
        #endif /* (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (..) */
        #if LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP
        /* Heartbeat is supported and HeartbeatPeriod is non-zero */
        cmocka_unit_test_setup(rsp_finish_rsp_case34, libspdm_unit_test_reset_context),
        /* Heartbeat is supported and HeartbeatPeriod is zero */
        cmocka_unit_test_setup(rsp_finish_rsp_case35, libspdm_unit_test_reset_context),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP */
        /* SPDM 1.4, a reserved FINISH.Param2 is not passed to libspdm_finish_rsp_opaque_data */
        cmocka_unit_test_setup(rsp_finish_rsp_case36, libspdm_unit_test_reset_context),
        /* No certificate chain is recorded for the Requester's slot */
        cmocka_unit_test_setup(rsp_finish_rsp_case37, libspdm_unit_test_reset_context),
        /* The Requester's certificate chain is recorded without its public key */
        cmocka_unit_test_setup(rsp_finish_rsp_case38, libspdm_unit_test_reset_context),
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

#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP*/
