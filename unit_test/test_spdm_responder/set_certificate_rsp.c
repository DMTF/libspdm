/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"

#if defined(_WIN32) || (defined(__clang__) && (defined (LIBSPDM_CPU_AARCH64) || \
    defined(LIBSPDM_CPU_ARM)))
#else
    #include <fcntl.h>
    #include <unistd.h>
    #include <sys/stat.h>
#endif

#if LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP

extern bool g_in_trusted_environment;
extern bool g_set_cert_is_busy;

/**
 * Test 1: receives a valid SET_CERTIFICATE request message from Requester to set cert in slot_id:0 with device_cert model
 * Expected Behavior: produces a valid SET_CERTIFICATE_RSP response message
 **/
static void rsp_set_certificate_rsp_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;

    void *cert_chain_slot_1;
    uint8_t *new_cert_chain;
    size_t new_cert_chain_size;
    size_t root_cert_hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 0;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_set_certificate_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_SET_CERTIFICATE_RSP);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);

    /*test overwrite same slot_id cert*/

    /*read a different cert_chain*/
    if (!libspdm_read_responder_public_certificate_chain_per_slot(1, g_libspdm_use_hash_algo,
                                                                  g_libspdm_use_asym_algo,
                                                                  &cert_chain_slot_1,
                                                                  &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    /*write the same slot_id 0*/
    m_libspdm_set_certificate_request->header.param1 = 0;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain_slot_1, cert_chain_size);

    m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                             cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_set_certificate_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_SET_CERTIFICATE_RSP);

    /*check that the cert_chain is overwritten*/
    libspdm_read_input_file("slot_id_0_cert_chain.der",
                            (void **)&new_cert_chain, &new_cert_chain_size);

    /*get actual cert_chain size*/
    root_cert_hash_size = libspdm_get_hash_size(
        spdm_context->local_context.algorithm.base_hash_algo);
    cert_chain_size = cert_chain_size - sizeof(spdm_cert_chain_t) - root_cert_hash_size;

    /*point to actual cert_chain*/
    cert_chain_slot_1 = (void*)((uint8_t *)cert_chain_slot_1
                                + sizeof(spdm_cert_chain_t) + root_cert_hash_size);

    assert_memory_equal(cert_chain_slot_1, new_cert_chain, cert_chain_size);

    free(new_cert_chain);

    /*point to total cert_chain_slot_1: it is important*/
    cert_chain_slot_1 = (void*)((uint8_t *)cert_chain_slot_1
                                - sizeof(spdm_cert_chain_t) - root_cert_hash_size);
    free(cert_chain_slot_1);
    free(m_libspdm_set_certificate_request);
}

/**
 * Test 2: Wrong SET_CERTIFICATE message size (larger than expected)
 * Expected Behavior: generate an ERROR_RESPONSE with code SPDM_ERROR_CODE_INVALID_REQUEST
 **/
static void rsp_set_certificate_rsp_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;
    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 0;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    /* Bad request size: only have header size*/
    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t);

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
}


/**
 * Test 3: Force response_state = LIBSPDM_RESPONSE_STATE_BUSY when asked SET_CERTIFICATE
 * Expected Behavior: generate an ERROR_RESPONSE with code SPDM_ERROR_CODE_BUSY
 **/
static void rsp_set_certificate_rsp_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_BUSY;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;
    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 0;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    /* Bad request size: right request size + 1*/
    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size + 1;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_BUSY);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_BUSY);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
}


/**
 * Test 4: Force response_state = LIBSPDM_RESPONSE_STATE_NEED_RESYNC when asked SET_CERTIFICATE
 * Expected Behavior: generate an ERROR_RESPONSE with code SPDM_ERROR_CODE_REQUEST_RESYNCH
 **/
static void rsp_set_certificate_rsp_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NEED_RESYNC;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 0;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_REQUEST_RESYNCH);
    assert_int_equal(spdm_response->header.param2, 0);
    assert_int_equal(spdm_context->response_state, LIBSPDM_RESPONSE_STATE_NEED_RESYNC);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
}

/**
 * Test 5: receives a valid SET_CERTIFICATE request message from Requester to set cert in slot_id:1 with session
 * Expected Behavior: produces a valid SET_CERTIFICATE_RSP response message
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_set_certificate_rsp_case5(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;

    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    /*responset_state need to set normal*/
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 1;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_set_certificate_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_SET_CERTIFICATE_RSP);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 6: receives a valid SET_CERTIFICATE request message from Requester with need_reset
 * Expected Behavior: The Responder return need reset
 **/
static void rsp_set_certificate_rsp_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 0;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_RESET_REQUIRED);
    assert_int_equal(spdm_response->header.param2, 0);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
}

/**
 * Test 7: receives a valid SET_CERTIFICATE request message from Requester to set cert in slot_id:0 with alias_cert model
 * Expected Behavior: produces a valid SET_CERTIFICATE_RSP response message
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the sample then installs no alias
 * certificate chain.
 **/
static void rsp_set_certificate_rsp_case7(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    /*set alias cert mode*/
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP;
    /*read alias cert(alias cert chain is partial)*/
    if (!libspdm_read_responder_public_certificate_chain_alias_cert_till_dev_cert_ca(
            g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
            &cert_chain, &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 0;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_set_certificate_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_SET_CERTIFICATE_RSP);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
#else
    skip();
#endif
}

/**
 * Test 8: receives a SET_CERTIFICATE request message to set cert in slot_id:1 without session and with trusted environment
 * Expected Behavior: produces a valid SET_CERTIFICATE_RSP response message
 **/
static void rsp_set_certificate_rsp_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    /*responset_state need to set normal*/
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->last_spdm_request_session_id_valid = false;
    g_in_trusted_environment = true;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 1;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_set_certificate_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_SET_CERTIFICATE_RSP);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
}

/**
 * Test 9: receives a SET_CERTIFICATE request message to set cert in slot_id:1 without session and without trusted environment
 * Expected Behavior: produces a valid ERROR response message
 **/
static void rsp_set_certificate_rsp_case9(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    /*responset_state need to set normal*/
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ALIAS_CERT_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->last_spdm_request_session_id_valid = false;
    g_in_trusted_environment = false;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 1;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
}

/**
 * Test 10: receives a valid SET_CERTIFICATE request message from Requester to erase cert in slot_id:1 with session
 * Expected Behavior: produces a valid SET_CERTIFICATE_RSP response message
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_set_certificate_rsp_case10(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;

    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t slot_id;
#if defined(_WIN32) || (defined(__clang__) && (defined (LIBSPDM_CPU_AARCH64) || \
    defined(LIBSPDM_CPU_ARM)))
    FILE *fp_out;
#else
    int64_t fp_out;
    struct stat file_stat;
#endif
    size_t cert_file_size;

    char file_name[] = "slot_id_0_cert_chain.der";
    slot_id = 1;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    /*responset_state need to set normal*/
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t));

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = slot_id |
                                                       SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_ERASE;
    m_libspdm_set_certificate_request->header.param2 = 0;

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t);

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_set_certificate_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_SET_CERTIFICATE_RSP);
    assert_int_equal(spdm_response->header.param1, slot_id);

    /*change the file name, for example: slot_id_1_cert_chain.der*/
    file_name[8] = (char)(slot_id + '0');

#if defined(_WIN32) || (defined(__clang__) && (defined (LIBSPDM_CPU_AARCH64) || \
    defined(LIBSPDM_CPU_ARM)))
    if ((fp_out = fopen(file_name, "r")) == NULL) {
        printf("Unable to open file %s\n", file_name);
        assert_false(true);
    }

    /*check the cert is erased*/
    fseek(fp_out, 0, SEEK_END);
    cert_file_size = ftell(fp_out);
    assert_int_equal(cert_file_size, 0);

    fclose(fp_out);
#else
    if ((fp_out = open(file_name, O_RDONLY)) == -1) {
        printf("Unable to open file %s\n", file_name);
        assert_false(true);
    }

    if (fstat(fp_out, &file_stat) != 0) {
        assert_false(true);
    }

    cert_file_size = file_stat.st_size;
    assert_int_equal(cert_file_size, 0);

    close(fp_out);
#endif

    free(m_libspdm_set_certificate_request);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 11: receives a valid SET_CERTIFICATE request message from Requester to set cert in slot_id:1 with key_pair_id
 * Expected Behavior: produces a valid SET_CERTIFICATE_RSP response message, and the Integrator
 * receives KeyPairID, which the sample associates with SlotID.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_set_certificate_rsp_case11(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;
    uint8_t slot_id;
    uint8_t key_pair_id;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    slot_id = 1;
    key_pair_id = 3;
    spdm_context->local_context.local_key_pair_id[slot_id] = 0;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.multi_key_conn_rsp = true;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    /* Slot 1 can only be provisioned in a session or a trusted environment. */
    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 =
        slot_id | (SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT <<
                   SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET);
    m_libspdm_set_certificate_request->header.param2 = key_pair_id;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_set_certificate_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_SET_CERTIFICATE_RSP);
    assert_int_equal(spdm_context->local_context.local_key_pair_id[slot_id], key_pair_id);

    spdm_context->local_context.local_key_pair_id[slot_id] = 0;
    free(cert_chain);
    free(m_libspdm_set_certificate_request);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 12: Illegal combination of MULTI_KEY_CONN_RSP = true, Erase = false, and SetCertModel = 0.
 * Expected Behavior: produces SPDM_ERROR_CODE_INVALID_REQUEST message.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_set_certificate_rsp_case12(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;
    uint8_t slot_id;
    uint8_t key_pair_id;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xc;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    slot_id = 1;
    key_pair_id = 1;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.multi_key_conn_rsp = true;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    /* Slot 1 can only be provisioned in a session or a trusted environment. */
    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              LIBSPDM_SESSION_STATE_ESTABLISHED);

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 =
        slot_id | (SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE <<
                   SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET);
    m_libspdm_set_certificate_request->header.param2 = key_pair_id;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 13: The Responder cannot complete request due to busy response when writing to NVM.
 * Expected Behavior: The Responder returns a Busy error response.
 **/
static void rsp_set_certificate_rsp_case13(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xd;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    m_libspdm_set_certificate_request->header.param1 = 0;
    m_libspdm_set_certificate_request->header.param2 = 0;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     LIBSPDM_MAX_CERT_CHAIN_SIZE,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    /* Unable to write to NVM due to busy condition. */
    g_set_cert_is_busy = true;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_BUSY);
    assert_int_equal(spdm_response->header.param2, 0);

    g_set_cert_is_busy = false;

    free(cert_chain);
    free(m_libspdm_set_certificate_request);
}

#if LIBSPDM_CERT_PARSE_SUPPORT
static size_t rsp_set_certificate_nvm_file_size(uint8_t slot_id)
{
    char file_name[] = "slot_id_0_cert_chain.der";
    FILE *fp;
    long size;

    file_name[8] = (char)(slot_id + '0');
    fp = fopen(file_name, "rb");
    if (fp == NULL) {
        return 0;
    }
    fseek(fp, 0, SEEK_END);
    size = ftell(fp);
    fclose(fp);
    return (size_t)size;
}
#endif /* LIBSPDM_CERT_PARSE_SUPPORT */

/**
 * Test 14: directly exercises libspdm_update_local_cert_chain to verify the
 * HAL replaces the in-memory local cert chain for both DEVICE_CERT and
 * ALIAS_CERT models.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the sample then installs no alias
 * certificate chain.
 **/
static void rsp_set_certificate_rsp_case14(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t hash_size;
    bool is_busy;

    void *cert_chain_a;
    size_t cert_chain_a_size, tmp_cert_size;
    void *cert_chain_b;
    size_t cert_chain_b_size;
    void *alias_chain;
    size_t alias_chain_size;

    const void *installed_chain;
    size_t installed_chain_size;
    void *orig_alias_chain;
    size_t orig_alias_chain_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xe;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);

    spdm_context->local_context.local_cert_chain_provision[0] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[0] = 0;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo,
                                                         &cert_chain_a, &cert_chain_a_size,
                                                         NULL, NULL)) {
        assert_true(false);
        return;
    }
    if (!libspdm_read_responder_public_certificate_chain_per_slot(1, g_libspdm_use_hash_algo,
                                                                  g_libspdm_use_asym_algo,
                                                                  &cert_chain_b,
                                                                  &cert_chain_b_size,
                                                                  NULL, NULL)) {
        free(cert_chain_a);
        return;
    }

    /* Out-of-range slot id. */
    tmp_cert_size = cert_chain_a_size;
    assert_false(libspdm_update_local_cert_chain(spdm_context, NULL, SPDM_MAX_SLOT_COUNT, 0,
                                                 g_libspdm_use_hash_algo,
                                                 g_libspdm_use_asym_algo,
                                                 0,
                                                 hash_size,
                                                 NULL, 0,
                                                 cert_chain_a, &tmp_cert_size,
                                                 SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT,
                                                 NULL, NULL));
    /* cert_chain_size smaller than the spdm_cert_chain_t header + root hash. The sample is busy,
     * so it sets is_busy if it tries to write the chain before checking the size. */
    g_set_cert_is_busy = true;
    is_busy = false;
    tmp_cert_size = sizeof(spdm_cert_chain_t) + hash_size - 1;
    assert_false(libspdm_update_local_cert_chain(spdm_context, NULL, 0, 0,
                                                 g_libspdm_use_hash_algo,
                                                 g_libspdm_use_asym_algo,
                                                 0,
                                                 hash_size,
                                                 NULL, 0,
                                                 cert_chain_a,
                                                 &tmp_cert_size,
                                                 SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT,
                                                 NULL, &is_busy));
    g_set_cert_is_busy = false;
    assert_false(is_busy);
    /* Unsupported cert_model. */
    tmp_cert_size = cert_chain_a_size;
    assert_false(libspdm_update_local_cert_chain(spdm_context, NULL, 0, 0,
                                                 g_libspdm_use_hash_algo,
                                                 g_libspdm_use_asym_algo,
                                                 0,
                                                 hash_size,
                                                 NULL, 0,
                                                 cert_chain_a, &tmp_cert_size,
                                                 SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE,
                                                 NULL, NULL));
    assert_null(spdm_context->local_context.local_cert_chain_provision[0]);
    assert_int_equal(spdm_context->local_context.local_cert_chain_provision_size[0], 0);

    /* Device Cert, empty slot*/
    tmp_cert_size = cert_chain_a_size;
    assert_true(libspdm_update_local_cert_chain(spdm_context, NULL, 0, 0,
                                                g_libspdm_use_hash_algo,
                                                g_libspdm_use_asym_algo,
                                                0,
                                                hash_size,
                                                NULL, 0,
                                                cert_chain_a, &tmp_cert_size,
                                                SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT,
                                                NULL, NULL));

    installed_chain = spdm_context->local_context.local_cert_chain_provision[0];
    installed_chain_size = spdm_context->local_context.local_cert_chain_provision_size[0];
    assert_non_null(installed_chain);
    /* Assert it's an allocated buffer */
    assert_ptr_not_equal(installed_chain, cert_chain_a);
    /* These should be an exact copy */
    assert_int_equal(installed_chain_size, cert_chain_a_size);
    assert_memory_equal(installed_chain, cert_chain_a, cert_chain_a_size);

    /* Device Cert, replace chain*/
    tmp_cert_size = cert_chain_b_size;
    assert_true(libspdm_update_local_cert_chain(spdm_context, NULL, 0, 0,
                                                g_libspdm_use_hash_algo,
                                                g_libspdm_use_asym_algo,
                                                0,
                                                hash_size,
                                                installed_chain, installed_chain_size,
                                                cert_chain_b, &tmp_cert_size,
                                                SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT,
                                                NULL, NULL));
    /* The sample frees the chain that it installed before, so the test does not. */

    installed_chain = spdm_context->local_context.local_cert_chain_provision[0];
    installed_chain_size = spdm_context->local_context.local_cert_chain_provision_size[0];
    assert_non_null(installed_chain);
    /* Ensure it's a newly alloced buffer */
    assert_ptr_not_equal(installed_chain, cert_chain_b);
    /* Again an exact copy */
    assert_memory_equal(installed_chain, cert_chain_b, cert_chain_b_size);

    /* A rejected cert_model must not modify the NVM contents. */
    assert_int_equal(rsp_set_certificate_nvm_file_size(0),
                     cert_chain_b_size - sizeof(spdm_cert_chain_t) - hash_size);
    tmp_cert_size = cert_chain_a_size;
    assert_false(libspdm_update_local_cert_chain(spdm_context, NULL, 0, 0,
                                                 g_libspdm_use_hash_algo,
                                                 g_libspdm_use_asym_algo,
                                                 0,
                                                 hash_size,
                                                 NULL, 0,
                                                 cert_chain_a, &tmp_cert_size,
                                                 SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE,
                                                 NULL, NULL));
    assert_int_equal(rsp_set_certificate_nvm_file_size(0),
                     cert_chain_b_size - sizeof(spdm_cert_chain_t) - hash_size);
    assert_ptr_equal(spdm_context->local_context.local_cert_chain_provision[0], installed_chain);

    /* A shorter chain must not leave the tail of the old chain in NVM. */
    tmp_cert_size = sizeof(spdm_cert_chain_t) + hash_size + 16;
    assert_true(libspdm_update_local_cert_chain(spdm_context, NULL, 0, 0,
                                                g_libspdm_use_hash_algo,
                                                g_libspdm_use_asym_algo,
                                                0,
                                                hash_size,
                                                NULL, 0,
                                                cert_chain_a, &tmp_cert_size,
                                                SPDM_CERTIFICATE_INFO_CERT_MODEL_DEVICE_CERT,
                                                NULL, NULL));
    assert_int_equal(rsp_set_certificate_nvm_file_size(0), 16);
    installed_chain = spdm_context->local_context.local_cert_chain_provision[0];
    installed_chain_size = spdm_context->local_context.local_cert_chain_provision_size[0];

    /* Alias Cert, existing slot*/

    /* Read in the entire chain */
    assert_true(libspdm_read_responder_public_certificate_chain_alias_cert(
                    g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
                    &orig_alias_chain, &orig_alias_chain_size, NULL, NULL));

    /* Read in the new SET_CERTIFICATE chain */
    assert_true(libspdm_read_responder_public_certificate_chain_alias_cert_till_dev_cert_ca(
                    g_libspdm_use_hash_algo, g_libspdm_use_asym_algo,
                    &alias_chain, &alias_chain_size, NULL, NULL));

    tmp_cert_size = alias_chain_size;
    assert_true(libspdm_update_local_cert_chain(spdm_context, NULL, 0, 0,
                                                g_libspdm_use_hash_algo,
                                                g_libspdm_use_asym_algo,
                                                0,
                                                hash_size,
                                                orig_alias_chain, orig_alias_chain_size,
                                                alias_chain, &tmp_cert_size,
                                                SPDM_CERTIFICATE_INFO_CERT_MODEL_ALIAS_CERT,
                                                NULL, NULL));

    installed_chain = spdm_context->local_context.local_cert_chain_provision[0];
    installed_chain_size = spdm_context->local_context.local_cert_chain_provision_size[0];
    assert_non_null(installed_chain);
    /* Ensure it's a newly alloced buffer */
    assert_ptr_not_equal(installed_chain, orig_alias_chain);
    assert_ptr_not_equal(installed_chain, alias_chain);
    /* At this point the test has loaded the alias chain over the installed chain.
     * This test sends `SET_CERTIFICATE` with the same immutable chain, so the new
     * buffer should be the same as the original one.
     */
    assert_memory_equal(installed_chain, orig_alias_chain, orig_alias_chain_size);

    free(alias_chain);

    /* The sample still owns the installed chain, and frees it when slot 0 is next written. */
    free((void *)(uintptr_t)orig_alias_chain);
    spdm_context->local_context.local_cert_chain_provision[0] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[0] = 0;

    free(cert_chain_a);
    free(cert_chain_b);
#else
    skip();
#endif
}

/**
 * Test 15: MULTI_KEY_CONN_RSP = true, Erase = false, and SetCertModel = GenericCert for slot 0. The
 * generic certificate model applies only to slots greater than slot 0.
 * Expected Behavior: produces SPDM_ERROR_CODE_INVALID_REQUEST message.
 **/
static void rsp_set_certificate_rsp_case15(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *m_libspdm_set_certificate_request;
    const void *old_cert_chain;
    size_t old_cert_chain_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xf;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.multi_key_conn_rsp = true;

    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    old_cert_chain = spdm_context->local_context.local_cert_chain_provision[0];
    old_cert_chain_size = spdm_context->local_context.local_cert_chain_provision_size[0];

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    m_libspdm_set_certificate_request = malloc(sizeof(spdm_set_certificate_request_t) +
                                               cert_chain_size);

    m_libspdm_set_certificate_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    m_libspdm_set_certificate_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    /* SlotID 0, KeyPairID 1. */
    m_libspdm_set_certificate_request->header.param1 =
        SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT <<
            SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_CERT_MODEL_OFFSET;
    m_libspdm_set_certificate_request->header.param2 = 1;

    libspdm_copy_mem(m_libspdm_set_certificate_request + 1,
                     cert_chain_size,
                     (uint8_t *)cert_chain, cert_chain_size);

    size_t m_libspdm_set_certificate_request_size = sizeof(spdm_set_certificate_request_t) +
                                                    cert_chain_size;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  m_libspdm_set_certificate_request_size,
                                                  m_libspdm_set_certificate_request,
                                                  &response_size, response);

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);

    /* Slot 0 is unchanged. */
    assert_ptr_equal(spdm_context->local_context.local_cert_chain_provision[0], old_cert_chain);
    assert_int_equal(spdm_context->local_context.local_cert_chain_provision_size[0],
                     old_cert_chain_size);

    spdm_context->connection_info.multi_key_conn_rsp = false;
    free(cert_chain);
    free(m_libspdm_set_certificate_request);
}

/**
 * Test 16: the Requester erases a slot whose certificate chain awaits a reset and is not yet
 * installed.
 * Expected Behavior: the slot counts as populated, so the erase is processed, and the Responder
 * again requires a reset.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_set_certificate_rsp_case16(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    spdm_set_certificate_request_t *spdm_request;
    size_t spdm_request_size;
    void *cert_chain;
    size_t cert_chain_size;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x10;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->response_state = LIBSPDM_RESPONSE_STATE_NORMAL;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.multi_key_conn_rsp = false;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    slot_id = 3;
    spdm_context->local_context.cert_slot_reset_mask &= (uint8_t) ~(1 << slot_id);

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    spdm_request_size = sizeof(spdm_set_certificate_request_t) + cert_chain_size;
    spdm_request = malloc(spdm_request_size);
    assert_non_null(spdm_request);

    /* Install a certificate chain in the slot, which requires a reset. */
    spdm_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    spdm_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    spdm_request->header.param1 = slot_id;
    spdm_request->header.param2 = 0;
    libspdm_copy_mem(spdm_request + 1, cert_chain_size, cert_chain, cert_chain_size);

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context, spdm_request_size,
                                                  spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_RESET_REQUIRED);
    assert_int_not_equal(spdm_context->local_context.cert_slot_reset_mask & (1 << slot_id), 0);

    /* The sample installs the chain at once; an Integrator that waits for the reset has not. */
    assert_non_null(spdm_context->local_context.local_cert_chain_provision[slot_id]);
    spdm_context->local_context.local_cert_chain_provision[slot_id] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[slot_id] = 0;

    /* Erase the slot before the reset. */
    spdm_request->header.param1 = slot_id | SPDM_SET_CERTIFICATE_REQUEST_ATTRIBUTES_ERASE;

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context,
                                                  sizeof(spdm_set_certificate_request_t),
                                                  spdm_request, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_error_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_RESET_REQUIRED);
    assert_int_equal(spdm_response->header.param2, 0);

    spdm_context->local_context.cert_slot_reset_mask &= (uint8_t) ~(1 << slot_id);
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_INSTALL_RESET_CAP;
    spdm_context->last_spdm_request_session_id_valid = false;
    free(cert_chain);
    free(spdm_request);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 17: receives a valid SET_CERTIFICATE request message in a session when the L1/L2
 * transcripts of the session and of the connection are not empty.
 * Expected Behavior: produces a valid SET_CERTIFICATE_RSP response message and resets the L1/L2
 * transcript of the session, but not that of the connection.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void rsp_set_certificate_rsp_case17(void **state)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_set_certificate_response_t *spdm_response;
    void *cert_chain;
    size_t cert_chain_size;
    spdm_set_certificate_request_t *spdm_request;
    size_t spdm_request_size;
    libspdm_session_info_t *session_info;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x11;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_SET_CERT_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    session_id = 0xFFFFFFFF;
    spdm_context->latest_session_id = session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_unit_test_append_message_m(spdm_context, NULL);
    libspdm_unit_test_append_message_m(spdm_context, session_info);

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &cert_chain,
                                                         &cert_chain_size, NULL, NULL)) {
        assert_true(false);
        return;
    }

    spdm_request_size = sizeof(spdm_set_certificate_request_t) + cert_chain_size;
    spdm_request = malloc(spdm_request_size);
    spdm_request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request->header.request_response_code = SPDM_SET_CERTIFICATE;
    spdm_request->header.param1 = 1;
    spdm_request->header.param2 = 0;
    libspdm_copy_mem(spdm_request + 1, cert_chain_size, cert_chain, cert_chain_size);

    response_size = sizeof(response);
    status = libspdm_get_response_set_certificate(spdm_context, spdm_request_size, spdm_request,
                                                  &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_set_certificate_response_t));
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_SET_CERTIFICATE_RSP);
    assert_true(libspdm_unit_test_is_message_m_empty(spdm_context, session_info));
    assert_false(libspdm_unit_test_is_message_m_empty(spdm_context, NULL));

    free(cert_chain);
    free(spdm_request);
#else
    skip();
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

int libspdm_rsp_set_certificate_rsp_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Success Case for set_certificate to slot_id:0 with device_cert mode*/
        cmocka_unit_test(rsp_set_certificate_rsp_case1),
        /* Bad request size*/
        cmocka_unit_test(rsp_set_certificate_rsp_case2),
        /* response_state: LIBSPDM_RESPONSE_STATE_BUSY*/
        cmocka_unit_test(rsp_set_certificate_rsp_case3),
        /* response_state: LIBSPDM_RESPONSE_STATE_NEED_RESYNC*/
        cmocka_unit_test(rsp_set_certificate_rsp_case4),
        /* Success Case for set_certificate to slot_id:1 with session*/
        cmocka_unit_test(rsp_set_certificate_rsp_case5),
        /* Responder requires a reset to complete the SET_CERTIFICATE request */
        cmocka_unit_test(rsp_set_certificate_rsp_case6),
        /* Success Case for set_certificate to slot_id:0 with alias_cert mode*/
        cmocka_unit_test(rsp_set_certificate_rsp_case7),
        /* Success Case for set_certificate to slot_id:1 without session and with trusted environment */
        cmocka_unit_test(rsp_set_certificate_rsp_case8),
        /* Error Case for set_certificate to slot_id:1 without session and without trusted environment */
        cmocka_unit_test(rsp_set_certificate_rsp_case9),
        /* Success Case for erase certificate to slot_id:1 with session*/
        cmocka_unit_test(rsp_set_certificate_rsp_case10),
        /* Success Case for set_certificate to slot_id:1 with key_pair_id*/
        cmocka_unit_test(rsp_set_certificate_rsp_case11),
        cmocka_unit_test(rsp_set_certificate_rsp_case12),
        cmocka_unit_test(rsp_set_certificate_rsp_case13),
        cmocka_unit_test(rsp_set_certificate_rsp_case14),
        /* SetCertModel = GenericCert for slot 0 */
        cmocka_unit_test(rsp_set_certificate_rsp_case15),
        /* Erase of a slot whose certificate chain awaits a reset */
        cmocka_unit_test(rsp_set_certificate_rsp_case16),
        /* Success Case in a session resets the session's L1/L2 */
        cmocka_unit_test_setup(rsp_set_certificate_rsp_case17, libspdm_unit_test_reset_context),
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

#endif /* LIBSPDM_ENABLE_CAPABILITY_SET_CERT_CAP*/
