/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP

/**
 * Test 1: the Requester erases a slot that holds no certificate chain.
 * Expected Behavior: the Responder returns ERROR(InvalidRequest).
 **/
static void rsp_set_certificate_rsp_err_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_set_certificate_request_t spdm_request;
    spdm_error_response_t *spdm_response;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    /* {ERROR} Slot 0 holds no certificate chain, and none awaits a reset. */
    spdm_context->local_context.local_cert_chain_provision[0] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[0] = 0;
    spdm_context->local_context.cert_slot_reset_mask = 0;

    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_request.header.request_response_code = SPDM_SET_CERTIFICATE;
    spdm_request.header.param1 = SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_ERASE;
    spdm_request.header.param2 = 0;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context, sizeof(spdm_request),
                                                  &spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 2: the Requester sets a certificate chain larger than 0xFFFF bytes, and the Responder does
 * not set LARGE_RESP_CAP. DSP0274 1.4 gives ErrorCode=DataTooLarge for a SET_CERTIFICATE whose
 * certificate chain "requires large fields but LARGE_RESP_CAP=0b".
 * Expected Behavior: the Responder returns ERROR(DataTooLarge) with the size of the certificate
 * chain as the ActualSize in its extended error data.
 **/
static void rsp_set_certificate_rsp_err_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t request[sizeof(spdm_set_certificate_request_t) + SPDM_MAX_CERTIFICATE_CHAIN_SIZE + 1];
    spdm_set_certificate_request_t *spdm_request;
    spdm_cert_chain_t *cert_chain_header;
    spdm_error_response_cert_chain_too_large_t *spdm_response;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_LARGE_RESP_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    libspdm_zero_mem(request, sizeof(request));
    spdm_request = (void *)request;
    spdm_request->header.spdm_version = SPDM_MESSAGE_VERSION_14;
    spdm_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    spdm_request->header.param1 = 0;
    spdm_request->header.param2 = 0;

    /* {ERROR} The certificate chain is larger than 0xFFFF bytes. */
    cert_chain_header = (void *)(spdm_request + 1);
    cert_chain_header->length = SPDM_MAX_CERTIFICATE_CHAIN_SIZE + 1;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context, sizeof(request), spdm_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_cert_chain_too_large_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.spdm_version, SPDM_MESSAGE_VERSION_14);
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_DATA_TOO_LARGE);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_response->extend_error_data.cert_chain_length,
                     SPDM_MAX_CERTIFICATE_CHAIN_SIZE + 1);
}

int libspdm_rsp_set_certificate_rsp_error_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Erase of a slot that holds no certificate chain */
        cmocka_unit_test(rsp_set_certificate_rsp_err_case1),
        /* Certificate chain larger than 0xFFFF bytes without LARGE_RESP_CAP */
        cmocka_unit_test(rsp_set_certificate_rsp_err_case2),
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

#endif /* LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP */
