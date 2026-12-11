/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_secured_message_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_CSR_CAP

#define LIBSPDM_MAX_CSR_SIZE 0x1000

/*refer to https://github.com/Mbed-TLS/mbedtls/blob/3048c8c90654eb116a6b17c0d2d27c3ccbe6782c/programs/x509/cert_req.c#L119-L129*/
#define LIBSPDM_MAX_REQ_INFO_BUFFER_SIZE 4096

uint8_t m_csr_pointer[LIBSPDM_MAX_CSR_SIZE] = {0};
uint8_t *m_csr_data_pointer = m_csr_pointer;
size_t m_csr_len;

uint8_t m_csr_opaque_data[8] = "libspdm";
uint16_t m_csr_opaque_data_size = sizeof(m_csr_opaque_data);

/*ECC 256 req_info(include right req_info attribute)*/
uint8_t m_req_info_sequence[] = {0x30, 0x81, 0xBF,};
uint8_t m_req_info_version[] = {0x02, 0x01, 0x00,};
uint8_t m_req_info_subject[] = {
    0x30, 0x45, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x41, 0x55, 0x31,
    0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0C, 0x0A, 0x53, 0x6F, 0x6D, 0x65, 0x2D, 0x53,
    0x74, 0x61, 0x74, 0x65, 0x31, 0x21, 0x30, 0x1F, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x18, 0x49,
    0x6E, 0x74, 0x65, 0x72, 0x6E, 0x65, 0x74, 0x20, 0x57, 0x69, 0x64, 0x67, 0x69, 0x74, 0x73, 0x20,
    0x50, 0x74, 0x79, 0x20, 0x4C, 0x74, 0x64,
};
uint8_t m_req_info_right_attributes[] = {
    /*[0]: attributes*/
    0xA0, 0x18, 0x30, 0x16,
    /*OID*/
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x07,
    /*attributes*/
    0x31, 0x09, 0x0C, 0x07, 0x74, 0x65, 0x73, 0x74, 0x31, 0x32, 0x33
};

/*the unique attribute from m_right_req_info*/
char m_right_req_info_string[] = {0x74, 0x65, 0x73, 0x74, 0x31, 0x32, 0x33};

static uint8_t m_right_req_info[LIBSPDM_MAX_REQ_INFO_BUFFER_SIZE];
static uint16_t m_right_req_info_size;

/*gen m_right_req_info*/
static void libspdm_gen_req_info() {
    uint8_t *req_info_p;
    void *req_info_pkinfo;
    size_t req_info_pkinfo_len;

    libspdm_zero_mem(m_right_req_info, sizeof(m_right_req_info));

    req_info_p = m_right_req_info;
    m_right_req_info_size = sizeof(m_right_req_info);

    if (!libspdm_read_responder_public_key(g_libspdm_use_asym_algo,
                                           &req_info_pkinfo, &req_info_pkinfo_len)) {
        assert_true(false);
        return;
    }

    /*concat m_right_req_info*/
    libspdm_copy_mem(req_info_p, m_right_req_info_size, m_req_info_sequence, sizeof(m_req_info_sequence));
    req_info_p += sizeof(m_req_info_sequence);
    m_right_req_info_size -= sizeof(m_req_info_sequence);

    libspdm_copy_mem(req_info_p, m_right_req_info_size, m_req_info_version, sizeof(m_req_info_version));
    req_info_p += sizeof(m_req_info_version);
    m_right_req_info_size -= sizeof(m_req_info_version);

    libspdm_copy_mem(req_info_p, m_right_req_info_size, m_req_info_subject, sizeof(m_req_info_subject));
    req_info_p += sizeof(m_req_info_subject);
    m_right_req_info_size -= sizeof(m_req_info_subject);

    libspdm_copy_mem(req_info_p, m_right_req_info_size, req_info_pkinfo, req_info_pkinfo_len);
    req_info_p += req_info_pkinfo_len;
    m_right_req_info_size = (uint16_t)(m_right_req_info_size - req_info_pkinfo_len);

    libspdm_copy_mem(req_info_p, m_right_req_info_size,
                     m_req_info_right_attributes, sizeof(m_req_info_right_attributes));
    req_info_p += sizeof(m_req_info_right_attributes);
    m_right_req_info_size -= sizeof(m_req_info_right_attributes);

    m_right_req_info_size = sizeof(m_right_req_info) - m_right_req_info_size;

    free(req_info_pkinfo);
}

static bool libspdm_read_requester_gen_csr(void *csr_data, size_t *csr_len)
{
    char *file;
    void *file_data;
    bool res;

    file = "test_csr/cached.csr";
    res = libspdm_read_input_file(file, &file_data, csr_len);
    if (!res) {
        return res;
    }

    libspdm_copy_mem(csr_data, LIBSPDM_MAX_CSR_SIZE, file_data, *csr_len);
    free(file_data);

    return res;
}

/*ensure that cached.csr exists in test_csr at the beginning*/
static void libspdm_clear_cached_csr()
{
    char *new_name = "test_csr/cached.csr";
    char *file_name = "test_csr/cached.staging";

    (void)rename(file_name, new_name);
}

#if LIBSPDM_ENABLE_MSG_LOG
static uint8_t m_msg_log_buffer[LIBSPDM_MAX_MESSAGE_L1L2_BUFFER_SIZE * 2];
#endif /* LIBSPDM_ENABLE_MSG_LOG */

static const uint32_t m_session_id = 0xFFFFFFFF;
static uint8_t m_spdm_request_buffer[0x1000];
/* The Requester does not parse the CSR, so the session test returns placeholder bytes. */
static const uint8_t m_session_csr[16] = {
    0x30, 0x0E, 0x04, 0x0C, 0x00, 0x01, 0x02, 0x03,
    0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
};

static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = libspdm_get_test_context();
    switch (spdm_test_context->case_id) {
    case 0x1:
        return LIBSPDM_STATUS_SEND_FAIL;
    case 0x2:
        return LIBSPDM_STATUS_SUCCESS;
    case 0x3:
        return LIBSPDM_STATUS_SUCCESS;
    case 0x4: {
        const spdm_get_csr_request_t *spdm_request;
        uint16_t requester_info_length;
        uint16_t opaque_data_length;
        uint8_t *opaque_data;
        uint8_t *requester_info;

        /* Obtain the real spdm_request */
        spdm_request =
            (const spdm_get_csr_request_t *)((const uint8_t *)request +
                                             sizeof(libspdm_test_message_header_t));

        requester_info_length = spdm_request->requester_info_length;
        opaque_data_length = spdm_request->opaque_data_length;

        requester_info = (void*)((size_t)(spdm_request + 1));
        assert_memory_equal(requester_info, m_right_req_info, requester_info_length);
        opaque_data = (void *)(requester_info + requester_info_length);
        assert_memory_equal(opaque_data, m_csr_opaque_data, opaque_data_length);
        return LIBSPDM_STATUS_SUCCESS;
    }
    case 0x5:
        return LIBSPDM_STATUS_SUCCESS;
    case 0x6:
        return LIBSPDM_STATUS_SUCCESS;
    case 0x7:
        assert_true(false);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x8: {
        const spdm_get_csr_request_t *spdm_request;

        spdm_request =
            (const spdm_get_csr_request_t *)((const uint8_t *)request +
                                             sizeof(libspdm_test_message_header_t));

        /* The opaque data is dropped since no opaque data format was negotiated. */
        assert_int_equal(spdm_request->opaque_data_length, 0);
        assert_int_equal(spdm_request->requester_info_length, m_right_req_info_size);
        assert_memory_equal(spdm_request + 1, m_right_req_info, m_right_req_info_size);
        return LIBSPDM_STATUS_SUCCESS;
    }
    case 0x9: {
        libspdm_return_t status;
        libspdm_session_info_t *session_info;
        uint32_t *message_session_id;
        bool is_app_message;
        void *spdm_request_buffer;
        size_t spdm_request_size;
        uint8_t request_buffer[0x1000];
        const spdm_get_csr_request_t *spdm_request;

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
        assert_int_equal(spdm_request->header.request_response_code, SPDM_GET_CSR);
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
    libspdm_context_t *context;

    spdm_test_context = libspdm_get_test_context();
    switch (spdm_test_context->case_id) {
    case 0x1:
        return LIBSPDM_STATUS_RECEIVE_FAIL;

    case 0x2: {
        spdm_csr_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        libspdm_read_requester_gen_csr(m_csr_data_pointer, &m_csr_len);

        spdm_response_size = sizeof(spdm_csr_response_t) + m_csr_len;
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_CSR;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;
        spdm_response->csr_length = (uint16_t)m_csr_len;
        spdm_response->reserved = 0;

        libspdm_copy_mem(spdm_response + 1, m_csr_len, m_csr_data_pointer, m_csr_len);

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x3: {
        spdm_csr_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        libspdm_read_requester_gen_csr(m_csr_data_pointer, &m_csr_len);

        spdm_response_size = sizeof(spdm_csr_response_t) + m_csr_len;
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.param2 = 0;
        spdm_response->csr_length = (uint16_t)m_csr_len;
        spdm_response->reserved = 0;

        context = spdm_context;

        if (context->connection_info.capability.flags &
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP) {
            spdm_response->header.request_response_code = SPDM_ERROR;
            spdm_response->header.param1 = SPDM_ERROR_CODE_RESET_REQUIRED;
        } else {
            spdm_response->header.request_response_code = SPDM_CSR;
            spdm_response->header.param1 = 0;

            libspdm_copy_mem(spdm_response + 1, m_csr_len, m_csr_data_pointer, m_csr_len);
        }

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x4:
    case 0x8: {
        spdm_csr_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        libspdm_read_requester_gen_csr(m_csr_data_pointer, &m_csr_len);
        spdm_response_size = sizeof(spdm_csr_response_t) + m_csr_len;
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_CSR;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;
        spdm_response->csr_length = (uint16_t)m_csr_len;
        spdm_response->reserved = 0;
        libspdm_copy_mem(spdm_response + 1, m_csr_len, m_csr_data_pointer, m_csr_len);

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x5: {
        spdm_csr_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        libspdm_read_requester_gen_csr(m_csr_data_pointer, &m_csr_len);

        spdm_response_size = sizeof(spdm_csr_response_t) + m_csr_len;
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_ERROR;
        spdm_response->header.param1 = SPDM_ERROR_CODE_RESET_REQUIRED;
        spdm_response->header.param2 = 1;
        spdm_response->csr_length = (uint16_t)m_csr_len;
        spdm_response->reserved = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x6: {
        spdm_error_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_error_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_ERROR;
        spdm_response->header.param1 = SPDM_ERROR_CODE_RESET_REQUIRED;
        spdm_response->header.param2 = 1;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x7:
        assert_true(false);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x9: {
        spdm_csr_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint32_t session_id;
        libspdm_session_info_t *session_info;
        uint8_t *scratch_buffer;
        size_t scratch_buffer_size;

        session_id = m_session_id;
        session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
        assert_non_null(session_info);

        spdm_response_size = sizeof(spdm_csr_response_t) + sizeof(m_session_csr);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_CSR;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0;
        spdm_response->csr_length = (uint16_t)sizeof(m_session_csr);
        spdm_response->reserved = 0;
        libspdm_copy_mem(spdm_response + 1, sizeof(m_session_csr),
                         m_session_csr, sizeof(m_session_csr));

        /* For a secured message, copy the message from the sender buffer to the scratch buffer.
         * transport_message is always in sender buffer. */
        libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);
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
static void req_get_csr_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE] = {0};
    size_t csr_len;

    csr_len = LIBSPDM_MAX_CSR_SIZE;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP;

    /*init req_info*/
    libspdm_gen_req_info();

    status = libspdm_get_csr(spdm_context, NULL, NULL, 0, NULL, 0, (void *)&csr_form_get, &csr_len,
                             0, 0, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_SEND_FAIL);
}

/**
 * Test 2: Successful response to get csr
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void req_get_csr_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    #if LIBSPDM_ENABLE_MSG_LOG
    size_t msg_log_size;
    const spdm_message_header_t *logged_response;
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE] = {0};
    size_t csr_len;

    csr_len = LIBSPDM_MAX_CSR_SIZE;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP;

    #if LIBSPDM_ENABLE_MSG_LOG
    libspdm_init_msg_log(spdm_context, m_msg_log_buffer, sizeof(m_msg_log_buffer));
    libspdm_set_msg_log_mode(spdm_context, LIBSPDM_MSG_LOG_MODE_ENABLE);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    status = libspdm_get_csr(spdm_context, NULL, NULL, 0, NULL, 0, (void *)&csr_form_get, &csr_len,
                             0, 0, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(csr_len, m_csr_len);
    assert_memory_equal(csr_form_get, m_csr_data_pointer, m_csr_len);
    #if LIBSPDM_ENABLE_MSG_LOG
    /* The request is logged when it is sent and the response when it is validated, so the
     * SPDM_CSR response begins where the GET_CSR request ends. The response is located from the
     * start of the log rather than from its end because the test transport pads a message up to
     * LIBSPDM_TEST_ALIGNMENT, making the logged response longer than the CSR it carries. */
    msg_log_size = libspdm_get_msg_log_size(spdm_context);
    assert_int_equal(libspdm_get_msg_log_status(spdm_context), 0);
    assert_true(msg_log_size > sizeof(spdm_get_csr_request_t));
    logged_response =
        (const spdm_message_header_t *)(m_msg_log_buffer + sizeof(spdm_get_csr_request_t));
    assert_int_equal(logged_response->request_response_code, SPDM_CSR);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
}

/**
 * Test 3: Successful response to get csr,
 * with a reset required
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code
 **/
static void req_get_csr_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE] = {0};
    size_t csr_len;

    csr_len = LIBSPDM_MAX_CSR_SIZE;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;

    status = libspdm_get_csr(spdm_context, NULL, NULL, 0, NULL, 0, (void *)&csr_form_get, &csr_len,
                             0, 0, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_RESET_REQUIRED_PEER);

    /* Reset the Responder and send the request again */
    spdm_context->connection_info.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;

    status = libspdm_get_csr(spdm_context, NULL, NULL, 0, NULL, 0, (void *)&csr_form_get, &csr_len,
                             0, 0, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(csr_len, m_csr_len);
    assert_memory_equal(csr_form_get, m_csr_data_pointer, m_csr_len);
}

/**
 * Test 4: Send correct req_info and opaque_data
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code and determine if req_info and opaque_data are correct
 **/
static void req_get_csr_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE] = {0};
    size_t csr_len;

    csr_len = LIBSPDM_MAX_CSR_SIZE;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_0;

    status = libspdm_get_csr(spdm_context, NULL,
                             m_right_req_info, m_right_req_info_size,
                             m_csr_opaque_data, m_csr_opaque_data_size,
                             (void *)&csr_form_get, &csr_len,
                             0, 0, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(csr_len, m_csr_len);
    assert_memory_equal(csr_form_get, m_csr_data_pointer, m_csr_len);
}

/**
 * Test 5: Successful response to libspdm_get_csr,
 * with a reset required
 * Expected Behavior: get a LIBSPDM_STATUS_RESET_REQUIRED_PEER return code and available csr_tracking_tag
 **/
static void req_get_csr_case5(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_return_t status;
    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE] = {0};
    size_t csr_len;
    uint8_t reset_csr_tracking_tag;

    csr_len = LIBSPDM_MAX_CSR_SIZE;
    reset_csr_tracking_tag = 0;
    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;

    status = libspdm_get_csr(spdm_context, NULL, NULL, 0, NULL, 0, (void *)&csr_form_get,
                             &csr_len, 0, 0, &reset_csr_tracking_tag);

    assert_int_equal(status, LIBSPDM_STATUS_RESET_REQUIRED_PEER);
    assert_int_equal(reset_csr_tracking_tag, 1);
}

/**
 * Test 6: A 1.3 Responder returns ResetRequired when its CERT_INSTALL_RESET_CAP is 0.
 * Expected Behavior: libspdm returns LIBSPDM_STATUS_ERROR_PEER since Responder should
 *                    not produce that error message unless CERT_INSTALL_RESET_CAP is 1.
 **/
static void req_get_csr_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE] = {0};
    size_t csr_len;

    csr_len = LIBSPDM_MAX_CSR_SIZE;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags = 0;
    /* Don't set CERT_INSTALL_RESET_CAP. */
    spdm_context->connection_info.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_0;

    status = libspdm_get_csr(spdm_context, NULL,
                             m_right_req_info, m_right_req_info_size,
                             m_csr_opaque_data, m_csr_opaque_data_size,
                             (void *)&csr_form_get, &csr_len,
                             0, 0, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_ERROR_PEER);
}

/**
 * Test 7: Illegal combination of MULTI_KEY_CONN_RSP = true and CSRCertModel = 0.
 * Expected Behavior: returns LIBSPDM_STATUS_INVALID_PARAMETER.
 **/
static void req_get_csr_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE] = {0};
    size_t csr_len;
    uint8_t tracking_tag;

    csr_len = LIBSPDM_MAX_CSR_SIZE;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->connection_info.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP;
    spdm_context->connection_info.multi_key_conn_rsp = true;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_0;

    status = libspdm_get_csr(spdm_context, NULL, NULL, 0, NULL, 0, (void *)&csr_form_get,
                             &csr_len, SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE, 1, &tracking_tag);

    assert_int_equal(status, LIBSPDM_STATUS_INVALID_PARAMETER);
}

/**
 * Test 8: The Integrator passes opaque data but no opaque data format was negotiated.
 * Expected Behavior: the request is sent without the opaque data, and the successful response
 * returns the warning LIBSPDM_STATUS_OVERRIDDEN_PARAMETER.
 **/
static void req_get_csr_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE] = {0};
    size_t csr_len;

    csr_len = LIBSPDM_MAX_CSR_SIZE;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags = 0;
    spdm_context->connection_info.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    /* No opaque data format was negotiated. */
    spdm_context->connection_info.algorithm.other_params_support = 0;

    status = libspdm_get_csr(spdm_context, NULL,
                             m_right_req_info, m_right_req_info_size,
                             m_csr_opaque_data, m_csr_opaque_data_size,
                             (void *)&csr_form_get, &csr_len,
                             0, 0, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_OVERRIDDEN_PARAMETER);
    assert_int_equal(csr_len, m_csr_len);
    assert_memory_equal(csr_form_get, m_csr_data_pointer, m_csr_len);
}

/**
 * Test 9: Successful response to get csr in a session when the L1/L2 transcripts of the session
 * and of the connection are not empty.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, and the L1/L2 transcript of the
 * session is reset, but not that of the connection.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled or LIBSPDM_AEAD_AES_256_GCM_SUPPORT is disabled, as the case runs in a session that
 * uses AES-256-GCM.
 **/
static void req_get_csr_case9(void **state)
{
#if ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)) && \
    (LIBSPDM_AEAD_AES_256_GCM_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t csr_form_get[LIBSPDM_MAX_CSR_SIZE] = {0};
    size_t csr_len;
    uint32_t session_id;
    libspdm_session_info_t *session_info;

    csr_len = LIBSPDM_MAX_CSR_SIZE;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CSR_CAP;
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

    status = libspdm_get_csr(spdm_context, &session_id, NULL, 0, NULL, 0,
                             (void *)&csr_form_get, &csr_len, 0, 0, NULL);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(csr_len, sizeof(m_session_csr));
    assert_memory_equal(csr_form_get, m_session_csr, sizeof(m_session_csr));
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, session_info));
    assert_false(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));
#else
    skip();
#endif
}

int libspdm_req_get_csr_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* SendRequest failed*/
        cmocka_unit_test(req_get_csr_case1),
        /* Successful response to get csr*/
        cmocka_unit_test(req_get_csr_case2),
        /* Successful response to get csr with a reset required */
        cmocka_unit_test(req_get_csr_case3),
        /* Send req_info and opaque_data Successful response to get csr */
        cmocka_unit_test(req_get_csr_case4),
        /* Successful response to libspdm_get_csr with a reset required */
        cmocka_unit_test(req_get_csr_case5),
        /* Illegal ResetRequired error response. */
        cmocka_unit_test(req_get_csr_case6),
        cmocka_unit_test(req_get_csr_case7),
        /* Opaque data without a negotiated opaque data format. */
        cmocka_unit_test(req_get_csr_case8),
        /* Successful response in a session resets the session's L1/L2 */
        cmocka_unit_test_setup(req_get_csr_case9, libspdm_unit_test_reset_context),
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        true,
        send_message,
        receive_message,
    };

    libspdm_setup_test_context(&test_context);

    /*ensure that cached.csr exists in test_csr at the beginning*/
    libspdm_clear_cached_csr();

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /*LIBSPDM_ENABLE_CAPABILITY_CSR_CAP*/
