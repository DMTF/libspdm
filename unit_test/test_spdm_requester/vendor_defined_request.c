/**
 *  Copyright Notice:
 *  Copyright 2023-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_responder_lib.h"

#if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES

#define VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE  16
#define VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE  64

#pragma pack(1)
typedef struct {
    spdm_message_header_t header;
    uint16_t standard_id;
    uint8_t vendor_id_len;
    uint8_t vendor_id[SPDM_MAX_VENDOR_ID_LENGTH];
} libspdm_vendor_request_test;

typedef struct {
    spdm_message_header_t header;
    uint16_t standard_id;
    uint8_t vendor_id_len;
    uint8_t vendor_id[SPDM_MAX_VENDOR_ID_LENGTH];
} libspdm_vendor_response_test;
#pragma pack()

static size_t m_libspdm_local_buffer_size;
static uint8_t m_libspdm_local_buffer[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];

static uint8_t m_large_request_data[LIBSPDM_MAX_SPDM_MSG_SIZE];

static const uint32_t m_session_id = 0xFFFFFFFF;
static uint8_t m_spdm_request_buffer[0x1000];

static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = libspdm_get_test_context();
    switch (spdm_test_context->case_id) {
    case 0x3: {
        libspdm_return_t status;
        libspdm_session_info_t *session_info;
        uint32_t *message_session_id;
        bool is_app_message;
        void *spdm_request_buffer;
        size_t spdm_request_size;
        uint8_t request_buffer[0x1000];
        spdm_message_header_t *spdm_request;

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
        assert_int_equal(spdm_request->request_response_code, SPDM_VENDOR_DEFINED_REQUEST);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x1: {
        const uint8_t *ptr = (const uint8_t *)request;

        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), ptr, request_size);
        m_libspdm_local_buffer_size += request_size;
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x2:
    case 0x4:
    case 0x5: {
        const uint8_t *ptr = (const uint8_t *)request;

        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), ptr, request_size);
        m_libspdm_local_buffer_size += request_size;
    }
        return LIBSPDM_STATUS_SUCCESS;
    default:
        return LIBSPDM_STATUS_SEND_FAIL;
    }
}

/* Acts as the Responder Integration */
static libspdm_return_t receive_message(
    void *spdm_context, size_t *response_size, void **response, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_return_t status = LIBSPDM_STATUS_SUCCESS;

    uint32_t* session_id = NULL;
    bool is_app_message = false;
    size_t transport_message_size = sizeof(libspdm_vendor_request_test)
                                    + sizeof(uint16_t) + sizeof(uint32_t)
                                    + VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE;

    spdm_test_context = libspdm_get_test_context();
    switch (spdm_test_context->case_id) {
    case 0x1: {
        libspdm_vendor_response_test *spdm_response;
        libspdm_vendor_request_test* spdm_request = NULL;
        uint8_t *response_ptr;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint32_t response_data_len;

        status = libspdm_transport_test_decode_message(
            spdm_context, &session_id, &is_app_message, true,
            m_libspdm_local_buffer_size, m_libspdm_local_buffer,
            &transport_message_size, (void **)(&spdm_request));
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

        spdm_response_size = sizeof(libspdm_vendor_response_test);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        libspdm_zero_mem(spdm_response, spdm_response_size);
        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_10;
        spdm_response->header.request_response_code = SPDM_VENDOR_DEFINED_RESPONSE;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;

        spdm_response->standard_id = spdm_request->standard_id;
        spdm_response->vendor_id_len = spdm_request->vendor_id_len;
        /* usually 2 bytes for vendor id */
        assert_int_equal(spdm_response->vendor_id_len, sizeof(uint16_t));
        libspdm_copy_mem(spdm_response->vendor_id, spdm_request->vendor_id_len,
                         spdm_request->vendor_id, spdm_request->vendor_id_len);
        response_ptr = (uint8_t *)&spdm_response->vendor_id_len + sizeof(uint8_t) + spdm_response->vendor_id_len;
        response_data_len = VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;
        libspdm_copy_mem(response_ptr, sizeof(uint16_t), &response_data_len, sizeof(uint16_t));
        response_ptr += sizeof(uint16_t);
        libspdm_set_mem(response_ptr, VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE, 0xff);
        spdm_response_size = sizeof(spdm_vendor_defined_response_msg_t) +
                             spdm_response->vendor_id_len + sizeof(uint16_t) +
                             VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;

        status = libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                                       false, spdm_response_size,
                                                       spdm_response,
                                                       response_size, response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x2:
    case 0x4:
    case 0x5: {
        libspdm_vendor_response_test *spdm_response;
        libspdm_vendor_request_test* spdm_request = NULL;
        uint8_t *response_ptr;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint32_t response_data_len;

        status = libspdm_transport_test_decode_message(
            spdm_context, &session_id, &is_app_message, true,
            m_libspdm_local_buffer_size, m_libspdm_local_buffer,
            &transport_message_size, (void **)(&spdm_request));
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
        /* ReqLength is reserved when LargeReq is set. */
        assert_int_equal(libspdm_read_uint16((const uint8_t *)spdm_request +
                                             sizeof(spdm_vendor_defined_request_msg_t) +
                                             spdm_request->vendor_id_len), 0);

        spdm_response_size = sizeof(libspdm_vendor_response_test);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        libspdm_zero_mem(spdm_response, spdm_response_size);
        spdm_response->header.spdm_version = spdm_request->header.spdm_version;
        spdm_response->header.request_response_code = SPDM_VENDOR_DEFINED_RESPONSE;
        spdm_response->header.param1 = spdm_request->header.param1 & SPDM_VENDOR_DEFINED_REQUEST_LARGE_REQ;
        spdm_response->header.param2 = 0;

        spdm_response->standard_id = spdm_request->standard_id;
        spdm_response->vendor_id_len = spdm_request->vendor_id_len;
        /* usually 2 bytes for vendor id */
        assert_int_equal(spdm_response->vendor_id_len, sizeof(uint16_t));
        libspdm_copy_mem(spdm_response->vendor_id, spdm_request->vendor_id_len,
                         spdm_request->vendor_id, spdm_request->vendor_id_len);
        response_ptr = (uint8_t *)&spdm_response->vendor_id_len + sizeof(uint8_t) + spdm_response->vendor_id_len;
        libspdm_set_mem(response_ptr, sizeof(uint16_t), 0);
        response_ptr += sizeof(uint16_t);
        response_data_len = VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;
        if (spdm_test_context->case_id == 0x5) {
            /* The declared length is far larger than the payload. */
            response_data_len = 0xFFFFFFF8;
        }
        libspdm_copy_mem(response_ptr, sizeof(uint32_t), &response_data_len, sizeof(uint32_t));
        response_ptr += sizeof(uint32_t);
        libspdm_set_mem(response_ptr, VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE, 0xff);
        spdm_response_size = sizeof(spdm_vendor_defined_response_msg_t) +
                             spdm_response->vendor_id_len + sizeof(uint16_t) + sizeof(uint32_t) +
                             VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;

        status = libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                                       false, spdm_response_size,
                                                       spdm_response,
                                                       response_size, response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x3: {
        libspdm_vendor_response_test *spdm_response;
        uint8_t *response_ptr;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint32_t secured_session_id;
        libspdm_session_info_t *session_info;
        uint8_t *scratch_buffer;
        size_t scratch_buffer_size;

        secured_session_id = m_session_id;
        session_info = libspdm_get_session_info_via_session_id(spdm_context, secured_session_id);
        assert_non_null(session_info);

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        libspdm_zero_mem(spdm_response, sizeof(libspdm_vendor_response_test));
        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_VENDOR_DEFINED_RESPONSE;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;
        spdm_response->standard_id = 6;
        spdm_response->vendor_id_len = 2;
        libspdm_set_mem(spdm_response->vendor_id, spdm_response->vendor_id_len, 0xAA);
        response_ptr = spdm_response->vendor_id + spdm_response->vendor_id_len;
        libspdm_write_uint16(response_ptr, VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE);
        response_ptr += sizeof(uint16_t);
        libspdm_set_mem(response_ptr, VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE, 0xff);
        spdm_response_size = sizeof(spdm_vendor_defined_response_msg_t) +
                             spdm_response->vendor_id_len + sizeof(uint16_t) +
                             VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE;

        /* For a secured message, copy the message from the sender buffer to the scratch buffer.
         * transport_message is always in sender buffer. */
        libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);
        libspdm_copy_mem(scratch_buffer + transport_header_size,
                         scratch_buffer_size - transport_header_size,
                         spdm_response, spdm_response_size);
        spdm_response = (void *)(scratch_buffer + transport_header_size);

        status = libspdm_transport_test_encode_message(spdm_context, &secured_session_id, false,
                                                       false, spdm_response_size,
                                                       spdm_response,
                                                       response_size, response);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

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
 * Test 1: Sending a vendor defined request
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS and expected response
 **/
static void req_vendor_defined_request_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_vendor_request_test request;
    libspdm_vendor_response_test response = {0};
    uint32_t request_data_len;
    uint8_t request_data[VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE];
    uint32_t response_data_len;
    uint8_t response_data[VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE];
    response.vendor_id_len = sizeof(response.vendor_id);
    response_data_len = sizeof(response_data);

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_10 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.is_requester = true;

    request.standard_id = 6;
    request.vendor_id_len = 2;
    request.vendor_id[0] = 0xAA;
    request.vendor_id[1] = 0xAA;
    request_data_len = sizeof(request_data);
    libspdm_set_mem(request_data, sizeof(request_data), 0xAA);

    status = libspdm_vendor_send_request_receive_response(spdm_context, NULL,
                                                          request.standard_id,
                                                          request.vendor_id_len,
                                                          request.vendor_id, request_data_len,
                                                          request_data,
                                                          &response.standard_id,
                                                          &response.vendor_id_len,
                                                          response.vendor_id, &response_data_len,
                                                          response_data);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(
        spdm_context->connection_info.version >> SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_10);

    printf("case 1 %d\n", response_data[0]);
}

/**
 * Test 2: Sending a vendor defined request with LargeReq supported, built over stale data
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS and expected response, and
 * the reserved ReqLength field is zero
 **/
static void req_vendor_defined_request_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_vendor_request_test request;
    libspdm_vendor_response_test response = {0};
    uint32_t request_data_len;
    uint8_t request_data[VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE];
    uint32_t response_data_len;
    uint8_t response_data[VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE];
    uint8_t *sender_buffer;
    size_t sender_buffer_size;
    response.vendor_id_len = sizeof(response.vendor_id);
    response_data_len = sizeof(response_data);

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.is_requester = true;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;

    request.standard_id = 6;
    request.vendor_id_len = 2;
    request.vendor_id[0] = 0xAA;
    request.vendor_id[1] = 0xAA;
    request_data_len = sizeof(request_data);
    libspdm_set_mem(request_data, sizeof(request_data), 0xAA);

    /* Leave stale data in the buffer that the request is built in. */
    assert_int_equal(libspdm_acquire_sender_buffer(spdm_context, &sender_buffer_size,
                                                   (void **)&sender_buffer),
                     LIBSPDM_STATUS_SUCCESS);
    libspdm_set_mem(sender_buffer, sender_buffer_size, 0xA5);
    libspdm_release_sender_buffer(spdm_context);

    status = libspdm_vendor_send_request_receive_response(spdm_context, NULL,
                                                          request.standard_id,
                                                          request.vendor_id_len,
                                                          request.vendor_id, request_data_len,
                                                          request_data,
                                                          &response.standard_id,
                                                          &response.vendor_id_len,
                                                          response.vendor_id, &response_data_len,
                                                          response_data);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(
        spdm_context->connection_info.version >> SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_MESSAGE_VERSION_14);

    printf("case 2 %d\n", response_data[0]);
}

/**
 * Test 3: Sending a vendor defined request in a session when the L1/L2 transcripts of the session
 * and of the connection are not empty.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS, and the L1/L2 transcript of
 * the session is reset, but not that of the connection.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled or LIBSPDM_AEAD_AES_256_GCM_SUPPORT is disabled, as the case runs in a session that
 * uses AES-256-GCM.
 **/
static void req_vendor_defined_request_case3(void **state)
{
#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) && \
    (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_vendor_request_test request;
    libspdm_vendor_response_test response = {0};
    uint32_t request_data_len;
    uint8_t request_data[VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE];
    uint32_t response_data_len;
    uint8_t response_data[VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE];
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    response.vendor_id_len = sizeof(response.vendor_id);
    response_data_len = sizeof(response_data);

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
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

    request.standard_id = 6;
    request.vendor_id_len = 2;
    request.vendor_id[0] = 0xAA;
    request.vendor_id[1] = 0xAA;
    request_data_len = sizeof(request_data);
    libspdm_set_mem(request_data, sizeof(request_data), 0xAA);

    status = libspdm_vendor_send_request_receive_response(spdm_context, &session_id,
                                                          request.standard_id,
                                                          request.vendor_id_len,
                                                          request.vendor_id, request_data_len,
                                                          request_data,
                                                          &response.standard_id,
                                                          &response.vendor_id_len,
                                                          response.vendor_id, &response_data_len,
                                                          response_data);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_data_len, VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, session_info));
    assert_false(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
#else
    skip();
#endif
}

/**
 * Test 4: Sending a large vendor defined request whose payload fills max_spdm_msg_size once the
 * 4-byte LargeReqLength field is counted.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 **/
static void req_vendor_defined_request_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_vendor_request_test request;
    libspdm_vendor_response_test response = {0};
    uint32_t request_data_len;
    uint32_t response_data_len;
    uint8_t response_data[VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE];
    response.vendor_id_len = sizeof(response.vendor_id);
    response_data_len = sizeof(response_data);

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.is_requester = true;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;

    request.standard_id = 6;
    request.vendor_id_len = 2;
    request.vendor_id[0] = 0xAA;
    request.vendor_id[1] = 0xAA;
    request_data_len = (uint32_t)(spdm_context->local_context.capability.max_spdm_msg_size -
                                  sizeof(spdm_vendor_defined_request_msg_t) -
                                  request.vendor_id_len - sizeof(uint16_t) -
                                  sizeof(uint32_t));
    libspdm_set_mem(m_large_request_data, request_data_len, 0xAA);

    status = libspdm_vendor_send_request_receive_response(spdm_context, NULL,
                                                          request.standard_id,
                                                          request.vendor_id_len,
                                                          request.vendor_id, request_data_len,
                                                          m_large_request_data,
                                                          &response.standard_id,
                                                          &response.vendor_id_len,
                                                          response.vendor_id, &response_data_len,
                                                          response_data);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
}

/**
 * Test 5: A large response whose length is far larger than the response.
 * Expected behavior: client returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 * With a 32-bit size_t, the sum of the sizes wraps for the length 0xFFFFFFF8.
 **/
static void req_vendor_defined_request_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_vendor_request_test request;
    libspdm_vendor_response_test response = {0};
    uint8_t request_data[VENDOR_DEFINED_REQUEST_PAYLOAD_SIZE];
    uint32_t response_data_len;
    uint8_t response_data[VENDOR_DEFINED_RESPONSE_PAYLOAD_SIZE];
    response.vendor_id_len = sizeof(response.vendor_id);
    response_data_len = sizeof(response_data);

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_LARGE_RESP_CAP;
    spdm_context->local_context.is_requester = true;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP;

    request.standard_id = 6;
    request.vendor_id_len = 2;
    request.vendor_id[0] = 0xAA;
    request.vendor_id[1] = 0xAA;
    libspdm_set_mem(request_data, sizeof(request_data), 0xAA);

    status = libspdm_vendor_send_request_receive_response(spdm_context, NULL,
                                                          request.standard_id,
                                                          request.vendor_id_len,
                                                          request.vendor_id,
                                                          sizeof(request_data), request_data,
                                                          &response.standard_id,
                                                          &response.vendor_id_len,
                                                          response.vendor_id, &response_data_len,
                                                          response_data);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
}

int libspdm_req_vendor_defined_request_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(req_vendor_defined_request_case1),
        cmocka_unit_test(req_vendor_defined_request_case2),
        cmocka_unit_test_setup(req_vendor_defined_request_case3, libspdm_unit_test_reset_context),
        cmocka_unit_test_setup(req_vendor_defined_request_case4, libspdm_unit_test_reset_context),
        cmocka_unit_test_setup(req_vendor_defined_request_case5, libspdm_unit_test_reset_context),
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

#endif /* LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES */
