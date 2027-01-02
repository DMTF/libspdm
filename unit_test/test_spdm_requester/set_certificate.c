/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_secured_message_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP

static const uint32_t m_session_id = 0xFFFFFFFF;
static uint8_t m_spdm_request_buffer[LIBSPDM_SENDER_BUFFER_SIZE];
static size_t m_request_count;

/* Check that a request of cases 13 and 14 is sent in the session. */
static libspdm_return_t send_message_in_session(
    void *spdm_context, size_t request_size, const void *request, uint32_t case_id)
{
    libspdm_return_t status;
    libspdm_session_info_t *session_info;
    uint32_t *session_id;
    bool is_app_message;
    const spdm_message_header_t *spdm_request;
    void *request_buffer;
    size_t request_buffer_size;
    uint8_t message_buffer[LIBSPDM_SENDER_BUFFER_SIZE];

    /* Workaround request being const. */
    libspdm_copy_mem(message_buffer, sizeof(message_buffer), request, request_size);

    session_info = libspdm_get_session_info_via_session_id(spdm_context, m_session_id);
    assert_non_null(session_info);

    /* Workaround: Use single context to encode message and then decode message. */
    ((libspdm_secured_message_context_t *)(session_info->secured_message_context))->
    application_secret.request_data_sequence_number--;

    session_id = NULL;
    request_buffer = m_spdm_request_buffer;
    request_buffer_size = sizeof(m_spdm_request_buffer);
    status = libspdm_transport_test_decode_message(spdm_context, &session_id,
                                                   &is_app_message, true,
                                                   request_size, message_buffer,
                                                   &request_buffer_size, &request_buffer);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    /* Every request, including RESPOND_IF_READY, is sent in the session. */
    assert_non_null(session_id);
    assert_int_equal(libspdm_read_uint32((const uint8_t *)session_id), m_session_id);

    spdm_request = request_buffer;
    if (m_request_count == 1) {
        assert_int_equal(spdm_request->request_response_code, SPDM_SET_CERTIFICATE);
    } else {
        assert_int_equal(case_id, 0xD);
        assert_int_equal(spdm_request->request_response_code, SPDM_RESPOND_IF_READY);
        assert_int_equal(spdm_request->param1, SPDM_SET_CERTIFICATE);
        assert_int_equal(spdm_request->param2, 1);
    }

    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;
    uint32_t *session_id;
    libspdm_session_info_t *session_info;
    bool is_app_message;
    uint8_t *app_message;
    size_t app_message_size;
    uint8_t message_buffer[LIBSPDM_SENDER_BUFFER_SIZE];
    spdm_set_certificate_request_t *spdm_request;

    m_request_count++;

    spdm_test_context = libspdm_get_test_context();
    if ((spdm_test_context->case_id == 0xD) || (spdm_test_context->case_id == 0xE)) {
        return send_message_in_session(spdm_context, request_size, request,
                                       spdm_test_context->case_id);
    }

    memcpy(message_buffer, request, request_size);
    libspdm_transport_test_decode_message(spdm_context, &session_id, &is_app_message, true,
                                          request_size, message_buffer, &app_message_size,
                                          (void **)&app_message);

    switch (spdm_test_context->case_id) {
    case 0x1:
        return LIBSPDM_STATUS_SEND_FAIL;
    case 0x2:
        spdm_request = (spdm_set_certificate_request_t *)app_message;

        assert_int_equal(spdm_request->header.spdm_version, SPDM_MESSAGE_VERSION_12);
        assert_int_equal(spdm_request->header.request_response_code, SPDM_SET_CERTIFICATE);
        assert_int_equal(spdm_request->header.param1 & SPDM_SET_CERTIFICATE_REQUEST_SLOT_ID_MASK,
                         0);
        assert_int_equal(spdm_request->header.param2, 0);

        return LIBSPDM_STATUS_SUCCESS;
    case 0x4:
        return LIBSPDM_STATUS_SUCCESS;
    case 0x5:
    case 0xB:
        session_id = NULL;
        session_info = libspdm_get_session_info_via_session_id(spdm_context, 0xFFFFFFFF);
        if (session_info == NULL) {
            return LIBSPDM_STATUS_SEND_FAIL;
        }
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "Request (0x%zx):\n", request_size));
        libspdm_dump_hex(request, request_size);

        libspdm_get_scratch_buffer (spdm_context, (void **)&app_message, &app_message_size);
        libspdm_transport_test_decode_message(
            spdm_context, &session_id, &is_app_message,
            false, request_size, message_buffer,
            &app_message_size, (void **)&app_message);

        /* WALKAROUND: If just use single context to encode
         * message and then decode message */
        ((libspdm_secured_message_context_t
          *)(session_info->secured_message_context))
        ->application_secret.request_data_sequence_number--;

        return LIBSPDM_STATUS_SUCCESS;
    case 0x6:
        spdm_request = (spdm_set_certificate_request_t *)app_message;

        assert_int_equal(spdm_request->header.spdm_version, SPDM_MESSAGE_VERSION_12);
        assert_int_equal(spdm_request->header.request_response_code, SPDM_SET_CERTIFICATE);
        assert_int_equal(spdm_request->header.param1 & SPDM_SET_CERTIFICATE_REQUEST_SLOT_ID_MASK,
                         0);
        assert_int_equal(spdm_request->header.param2, 0);

        return LIBSPDM_STATUS_SUCCESS;
    case 0x7:
        spdm_request = (spdm_set_certificate_request_t *)app_message;

        assert_int_equal(spdm_request->header.spdm_version, SPDM_MESSAGE_VERSION_13);
        assert_int_equal(spdm_request->header.request_response_code, SPDM_SET_CERTIFICATE);
        assert_int_equal(spdm_request->header.param1 & SPDM_SET_CERTIFICATE_REQUEST_SLOT_ID_MASK,
                         0);
        assert_int_equal((spdm_request->header.param1 &
                          SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_MASK) >>
                         SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET,
                         SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE);
        assert_int_equal(spdm_request->header.param1 &
                         SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_ERASE,
                         SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_ERASE);
        assert_int_equal(spdm_request->header.param2, 0);

        return LIBSPDM_STATUS_SUCCESS;
    case 0x9:
        spdm_request = (spdm_set_certificate_request_t *)app_message;

        assert_int_equal(spdm_request->header.spdm_version, SPDM_MESSAGE_VERSION_13);
        assert_int_equal(spdm_request->header.request_response_code, SPDM_SET_CERTIFICATE);
        assert_int_equal(spdm_request->header.param1 & SPDM_SET_CERTIFICATE_REQUEST_SLOT_ID_MASK,
                         3);
        assert_int_equal((spdm_request->header.param1 &
                          SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_MASK) >>
                         SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET,
                         SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT);
        assert_int_equal(spdm_request->header.param2, 1);

        return LIBSPDM_STATUS_SUCCESS;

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
        return LIBSPDM_STATUS_RECEIVE_FAIL;

    case 0x2: {
        spdm_set_certificate_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_set_certificate_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_SET_CERTIFICATE_RSP;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x3: {
        spdm_set_certificate_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_set_certificate_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_SET_CERTIFICATE_RSP;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x4: {
        spdm_set_certificate_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_set_certificate_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_SET_CERTIFICATE_RSP;
        spdm_response->header.param1 = 1;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x05:
    case 0x0B: {
        spdm_set_certificate_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint32_t session_id;
        libspdm_session_info_t *session_info;
        uint8_t *scratch_buffer;
        size_t scratch_buffer_size;

        session_id = 0xFFFFFFFF;

        spdm_response_size = sizeof(spdm_set_certificate_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_SET_CERTIFICATE_RSP;
        /*slot id is 1*/
        spdm_response->header.param1 = 1;
        spdm_response->header.param2 = 0;

        /* For a secured message, copy the message from the sender buffer to the scratch buffer.
         * transport_message is always in sender buffer. */
        libspdm_get_scratch_buffer (spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);
        libspdm_copy_mem (scratch_buffer + transport_header_size,
                          scratch_buffer_size - transport_header_size,
                          spdm_response, spdm_response_size);
        spdm_response = (void *)(scratch_buffer + transport_header_size);
        libspdm_transport_test_encode_message(spdm_context, &session_id, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
        session_info = libspdm_get_session_info_via_session_id( spdm_context, session_id);
        if (session_info == NULL) {
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        /* WALKAROUND: If just use single context to encode message and then decode message */
        ((libspdm_secured_message_context_t
          *)(session_info->secured_message_context))
        ->application_secret.response_data_sequence_number--;
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x6: {
        spdm_set_certificate_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_set_certificate_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_ERROR;
        spdm_response->header.param1 = SPDM_ERROR_CODE_RESET_REQUIRED;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x7: {
        spdm_set_certificate_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_set_certificate_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_SET_CERTIFICATE_RSP;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x9: {
        spdm_set_certificate_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_set_certificate_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_SET_CERTIFICATE_RSP;
        spdm_response->header.param1 = 3;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0xD:
    case 0xE: {
        spdm_error_response_t *spdm_response;
        spdm_error_data_response_not_ready_t *error_data;
        size_t spdm_response_size;
        size_t transport_header_size;
        libspdm_session_info_t *session_info;
        uint8_t *scratch_buffer;
        size_t scratch_buffer_size;

        session_info = libspdm_get_session_info_via_session_id(spdm_context, m_session_id);
        assert_non_null(session_info);

        /* The response of a secured message is built in the scratch buffer.
         * transport_message is always in the receiver buffer. */
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);
        spdm_response = (void *)(scratch_buffer + transport_header_size);
        spdm_response_size = sizeof(spdm_error_response_t);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.param2 = 0;
        if (spdm_test_context->case_id == 0xE) {
            spdm_response->header.request_response_code = SPDM_ERROR;
            spdm_response->header.param1 = SPDM_ERROR_CODE_DECRYPT_ERROR;
        } else if (m_request_count == 1) {
            spdm_response->header.request_response_code = SPDM_ERROR;
            spdm_response->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
            error_data = (void *)(spdm_response + 1);
            error_data->rd_exponent = 1;
            error_data->request_code = SPDM_SET_CERTIFICATE;
            error_data->token = 1;
            error_data->rd_tm = 2;
            spdm_response_size += sizeof(spdm_error_data_response_not_ready_t);
        } else {
            spdm_response->header.request_response_code = SPDM_SET_CERTIFICATE_RSP;
            /* slot id is 1 */
            spdm_response->header.param1 = 1;
        }

        libspdm_transport_test_encode_message(spdm_context, &m_session_id, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);

        /* Workaround: Use single context to encode message and then decode message. */
        ((libspdm_secured_message_context_t *)(session_info->secured_message_context))->
        application_secret.response_data_sequence_number--;
    }
        return LIBSPDM_STATUS_SUCCESS;

    default:
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    }
}


/**
 * Test 1: message could not be sent
 * Expected Behavior: get a RETURN_DEVICE_ERROR return code
 **/
static void req_set_certificate_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo,
                                                         &data, &data_size, NULL, NULL)) {
        fail();
    }

    status = libspdm_set_certificate(spdm_context, NULL, 0, data, data_size);

    assert_int_equal(status, LIBSPDM_STATUS_SEND_FAIL);
    free(data);
}

/**
 * Test 2: Successful response to set certificate for slot 0
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void req_set_certificate_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo,
                                                         &data, &data_size, NULL, NULL)) {
        fail();
    }

    status = libspdm_set_certificate(spdm_context, NULL, 0, data, data_size);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    free(data);
}

/**
 * Test 3: Unsuccessful response to set certificate for slot 0, because cert_chain is NULL.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_PARAMETER return code
 **/
static void req_set_certificate_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;

    m_request_count = 0;

    status = libspdm_set_certificate(spdm_context, NULL, 0, NULL, 0);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(m_request_count, 0);
}

/**
 * Test 5: Successful response to set certificate for slot 1 in secure session
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void req_set_certificate_case5(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x05;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }

    session_id = 0xFFFFFFFF;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    /* slot id is 1*/
    status = libspdm_set_certificate(spdm_context, &session_id, 1, data, data_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    free(data);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 6: Successful response to set certificate for slot 0 with a reset required
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void req_set_certificate_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo,
                                                         &data, &data_size, NULL, NULL)) {
        fail();
    }

    status = libspdm_set_certificate(spdm_context, NULL, 0, data, data_size);

    assert_int_equal(status, LIBSPDM_STATUS_RESET_REQUIRED_PEER);
    free(data);
}

/**
 * Test 7: Successful response to erase certificate for slot 0
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void req_set_certificate_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;

    status = libspdm_set_certificate_ex(spdm_context, NULL, 0, NULL, 0,
                                        SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_ERASE, 0);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
}

/**
 * Test 8: Illegal combination of MULTI_KEY_CONN_RSP = true, Erase = false, and SetCertModel = 0.
 * Expected Behavior: function returns LIBSPDM_STATUS_INVALID_PARAMETER.
 **/
static void req_set_certificate_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.multi_key_conn_rsp = true;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo,
                                                         &data, &data_size, NULL, NULL)) {
        fail();
    }

    m_request_count = 0;

    status = libspdm_set_certificate_ex(spdm_context, NULL, 0, data, data_size,
                                        (SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE <<
                                         SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET),
                                        1);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
    assert_int_equal(m_request_count, 0);

    free(data);
}

/**
 * Test 9: Set MULTI_KEY_CONN_RSP = true, Erase = false, and SetCertModel = DeviceCert.
 * Expected Behavior: function returns LIBSPDM_STATUS_SUCCESS.
 **/
static void req_set_certificate_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.multi_key_conn_rsp = true;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo,
                                                         &data, &data_size, NULL, NULL)) {
        fail();
    }

    status = libspdm_set_certificate_ex(spdm_context, NULL, 3, data, data_size,
                                        (SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT <<
                                         SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET),
                                        1);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    free(data);
}

/**
 * Test 10: Set MULTI_KEY_CONN_RSP = true, Erase = false, and SetCertModel = GenericCert for slot 0.
 * The generic certificate model applies only to slots greater than slot 0.
 * Expected Behavior: function returns LIBSPDM_STATUS_INVALID_PARAMETER.
 **/
static void req_set_certificate_case10(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.multi_key_conn_rsp = true;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo,
                                                         &data, &data_size, NULL, NULL)) {
        fail();
    }

    status = libspdm_set_certificate_ex(spdm_context, NULL, 0, data, data_size,
                                        (SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT <<
                                         SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET),
                                        1);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);

    free(data);
}

/**
 * Test 11: Successful response to set certificate for slot 1 in a secure session when the L1/L2
 * transcripts of the session and of the connection are not empty.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, and the L1/L2 transcript of the
 * session is reset, but not that of the connection.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled or LIBSPDM_AEAD_AES_256_GCM_SUPPORT is disabled, as the case runs in a session that
 * uses AES-256-GCM.
 **/
static void req_set_certificate_case11(void **state)
{
#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) && \
    (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    libspdm_session_info_t *session_info;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }

    session_id = 0xFFFFFFFF;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_unit_test_append_message_m(spdm_context, NULL);
    libspdm_unit_test_append_message_m(spdm_context, session_info);

    status = libspdm_set_certificate(spdm_context, &session_id, 1, data, data_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, session_info));
    assert_false(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));

    free(data);
#else
    skip();
#endif
}

/**
 * Test 12: Set certificate with an invalid session ID.
 * Expected Behavior: returns LIBSPDM_STATUS_INVALID_STATE_LOCAL.
 **/
static void req_set_certificate_case12(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }

    session_id = 0xFFFFFFFF;
    status = libspdm_set_certificate(spdm_context, &session_id, 1, data, data_size);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);

    free(data);
}

#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) && \
    (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
/* Set the certificate of slot 1 in an established session. */
static libspdm_return_t set_certificate_in_session(libspdm_context_t *spdm_context)
{
    libspdm_return_t status;
    libspdm_session_info_t *session_info;
    void *data;
    size_t data_size;

    m_request_count = 0;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        fail();
    }

    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, m_session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    status = libspdm_set_certificate(spdm_context, &m_session_id, 1, data, data_size);

    free(data);
    return status;
}
#endif

/**
 * Test 13: The Responder answers SET_CERTIFICATE in a secure session with ResponseNotReady, and
 * then RESPOND_IF_READY with SET_CERTIFICATE_RSP.
 * Expected Behavior: RESPOND_IF_READY is sent in the same session, and the Requester returns
 * LIBSPDM_STATUS_SUCCESS.
 * Skipped if sessions, AES-256-GCM or RESPOND_IF_READY are not supported.
 **/
static void req_set_certificate_case13(void **state)
{
#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) && \
    (LIBSPDM_AEAD_AES_256_GCM_SUPPORT) && (LIBSPDM_RESPOND_IF_READY_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = *state;
    spdm_test_context->case_id = 0xD;

    status = set_certificate_in_session(spdm_test_context->spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_request_count, 2);
#else
    skip();
#endif
}

/**
 * Test 14: The Responder answers SET_CERTIFICATE in a secure session with DecryptError.
 * Expected Behavior: the Requester returns LIBSPDM_STATUS_SESSION_MSG_ERROR and frees the session.
 * Skipped if sessions or AES-256-GCM are not supported.
 **/
static void req_set_certificate_case14(void **state)
{
#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) && \
    (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xE;

    status = set_certificate_in_session(spdm_context);
    assert_int_equal(status, LIBSPDM_STATUS_SESSION_MSG_ERROR);
    assert_int_equal(m_request_count, 1);
    assert_int_equal(spdm_context->session_info[0].session_id, INVALID_SESSION_ID);
#else
    skip();
#endif
}

int libspdm_req_set_certificate_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* SendRequest failed*/
        cmocka_unit_test(req_set_certificate_case1),
        /* Successful response to set certificate*/
        cmocka_unit_test(req_set_certificate_case2),
        /* Set null cert_chain for slot 0*/
        cmocka_unit_test(req_set_certificate_case3),
        /* Successful response to set certificate for slot 1 in secure session*/
        cmocka_unit_test(req_set_certificate_case5),
        /* Successful response to set certificate with a reset required */
        cmocka_unit_test(req_set_certificate_case6),
        /* Successful response to erase certificate*/
        cmocka_unit_test(req_set_certificate_case7),
        cmocka_unit_test(req_set_certificate_case8),
        cmocka_unit_test(req_set_certificate_case9),
        /* SetCertModel = GenericCert for slot 0 */
        cmocka_unit_test(req_set_certificate_case10),
        /* Successful response in a secure session resets the session's L1/L2 */
        cmocka_unit_test_setup(req_set_certificate_case11, libspdm_unit_test_reset_context),
        /* Set certificate with an invalid session ID */
        cmocka_unit_test_setup(req_set_certificate_case12, libspdm_unit_test_reset_context),
        /* ResponseNotReady in a secure session */
        cmocka_unit_test_setup(req_set_certificate_case13, libspdm_unit_test_reset_context),
        /* DecryptError in a secure session */
        cmocka_unit_test_setup(req_set_certificate_case14, libspdm_unit_test_reset_context),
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

#endif /* LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP*/
