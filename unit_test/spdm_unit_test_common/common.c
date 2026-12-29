/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "scratch_guard.h"

static libspdm_test_context_t *m_spdm_test_context;

static uint8_t m_send_receive_buffer[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];

static bool m_sender_buffer_acquired = false;
static bool m_receiver_buffer_acquired = false;

static bool m_error_acquire_sender_buffer = false;
static bool m_error_acquire_receiver_buffer = false;

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
static uint8_t m_cert_chain_buffer[SPDM_MAX_CERTIFICATE_CHAIN_SIZE];
#endif

libspdm_return_t spdm_device_acquire_sender_buffer (
    void *context, void **msg_buf_ptr)
{
    assert_true (!m_sender_buffer_acquired && !m_receiver_buffer_acquired);
    if (m_error_acquire_sender_buffer) {
        return LIBSPDM_STATUS_ACQUIRE_FAIL;
    } else {
        *msg_buf_ptr = m_send_receive_buffer;
        libspdm_zero_mem (m_send_receive_buffer, sizeof(m_send_receive_buffer));
        m_sender_buffer_acquired = true;

        return LIBSPDM_STATUS_SUCCESS;
    }
}

void spdm_device_release_sender_buffer (void *context, const void *msg_buf_ptr)
{
    assert_true (m_sender_buffer_acquired && !m_receiver_buffer_acquired);
    assert_ptr_equal (msg_buf_ptr, m_send_receive_buffer);

    m_sender_buffer_acquired = false;
}

libspdm_return_t spdm_device_acquire_receiver_buffer (
    void *context, void **msg_buf_ptr)
{
    assert_true (!m_sender_buffer_acquired && !m_receiver_buffer_acquired);

    if (m_error_acquire_receiver_buffer) {
        return LIBSPDM_STATUS_ACQUIRE_FAIL;
    } else {
        *msg_buf_ptr = m_send_receive_buffer;
        libspdm_zero_mem (m_send_receive_buffer, sizeof(m_send_receive_buffer));
        m_receiver_buffer_acquired = true;

        return LIBSPDM_STATUS_SUCCESS;
    }
}

void spdm_device_release_receiver_buffer (void *context, const void *msg_buf_ptr)
{
    assert_true (!m_sender_buffer_acquired && m_receiver_buffer_acquired);
    assert_ptr_equal (msg_buf_ptr, m_send_receive_buffer);

    m_receiver_buffer_acquired = false;
}

libspdm_test_context_t *libspdm_get_test_context(void)
{
    return m_spdm_test_context;
}

void libspdm_setup_test_context(libspdm_test_context_t *spdm_test_context)
{
    m_spdm_test_context = spdm_test_context;
}

void libspdm_unit_test_resize_scratch_buffer(libspdm_test_context_t *spdm_test_context)
{
    scratch_guard_remove();
    free(spdm_test_context->scratch_buffer);

    spdm_test_context->scratch_buffer_size =
        libspdm_get_sizeof_required_scratch_buffer(spdm_test_context->spdm_context) +
        SCRATCH_GUARD_EXTRA_SIZE;
    spdm_test_context->scratch_buffer = (void *)malloc(spdm_test_context->scratch_buffer_size);
    libspdm_set_scratch_buffer (spdm_test_context->spdm_context,
                                spdm_test_context->scratch_buffer,
                                spdm_test_context->scratch_buffer_size);
    scratch_guard_install(spdm_test_context->spdm_context);
}

int libspdm_unit_test_group_setup(void **state)
{
    libspdm_test_context_t *spdm_test_context;
    void *spdm_context;
    libspdm_data_parameter_t parameter;

    spdm_test_context = m_spdm_test_context;
    spdm_test_context->spdm_context = (void *)malloc(libspdm_get_context_size());
    if (spdm_test_context->spdm_context == NULL) {
        return -1;
    }
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xFFFFFFFF;

    libspdm_init_context(spdm_context);

    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    libspdm_set_data(spdm_context, LIBSPDM_DATA_IS_REQUESTER, &parameter,
                     &spdm_test_context->is_requester, sizeof(bool));

    libspdm_register_device_io_func(spdm_context,
                                    spdm_test_context->send_message,
                                    spdm_test_context->receive_message);
    libspdm_register_transport_layer_func(spdm_context,
                                          LIBSPDM_MAX_SPDM_MSG_SIZE,
                                          LIBSPDM_TEST_TRANSPORT_HEADER_SIZE,
                                          LIBSPDM_TEST_TRANSPORT_TAIL_SIZE,
                                          libspdm_transport_test_encode_message,
                                          libspdm_transport_test_decode_message);
    libspdm_register_device_buffer_func(spdm_context,
                                        LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE,
                                        LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE,
                                        spdm_device_acquire_sender_buffer,
                                        spdm_device_release_sender_buffer,
                                        spdm_device_acquire_receiver_buffer,
                                        spdm_device_release_receiver_buffer);

    libspdm_unit_test_resize_scratch_buffer(spdm_test_context);

    m_error_acquire_sender_buffer = false;
    m_error_acquire_receiver_buffer = false;

    #if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)
    /* Tests that drive libspdm_process_encap_response_certificate directly do not go through
     * libspdm_get_encap_request_get_certificate, so seed the buffer it would have supplied. */
    ((libspdm_context_t *)spdm_context)->encap_context.payload_buffer = m_cert_chain_buffer;
    ((libspdm_context_t *)spdm_context)->encap_context.payload_buffer_max_size =
        sizeof(m_cert_chain_buffer);
    ((libspdm_context_t *)spdm_context)->encap_context.payload_buffer_size = 0;
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (...) */

    *state = spdm_test_context;

    return 0;
}

int libspdm_unit_test_group_teardown(void **state)
{
    libspdm_test_context_t *spdm_test_context;

    assert_true (!m_sender_buffer_acquired && !m_receiver_buffer_acquired);

    spdm_test_context = *state;

    libspdm_deinit_context(spdm_test_context->spdm_context);
    scratch_guard_remove();

    free(spdm_test_context->spdm_context);
    free(spdm_test_context->scratch_buffer);

    spdm_test_context->spdm_context = NULL;
    spdm_test_context->scratch_buffer = NULL;
    spdm_test_context->case_id = 0xFFFFFFFF;

    return 0;
}

int libspdm_unit_test_reset_context(void **state)
{
    void *group_state;
    int status;

    /* cmocka gives a per-test fixture a state of its own that starts as NULL, so the
     * teardown has to be handed the test context directly. */
    group_state = libspdm_get_test_context();
    status = libspdm_unit_test_group_teardown(&group_state);
    if (status != 0) {
        return status;
    }

    return libspdm_unit_test_group_setup(state);
}

void libspdm_force_error (libspdm_error_target_t target)
{
    switch (target) {
    case LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER:
        m_error_acquire_sender_buffer = true;
        break;
    case LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER:
        m_error_acquire_receiver_buffer = true;
        break;
    }
}

void libspdm_release_error (libspdm_error_target_t target)
{
    switch (target) {
    case LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER:
        m_error_acquire_sender_buffer = false;
        break;
    case LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER:
        m_error_acquire_receiver_buffer = false;
        break;
    }
}

void libspdm_unit_test_append_message_m(libspdm_context_t *spdm_context, void *session_info)
{
    const uint8_t message[] = { SPDM_MESSAGE_VERSION_12, SPDM_GET_MEASUREMENTS, 0, 0 };
    uint32_t *capability_flags;
    uint32_t saved_capability_flags;

    /* Message M is only recorded if the Responder can sign measurements. */
    capability_flags = spdm_context->local_context.is_requester ?
                       &spdm_context->connection_info.capability.flags :
                       &spdm_context->local_context.capability.flags;
    saved_capability_flags = *capability_flags;
    *capability_flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;

    assert_int_equal(libspdm_append_message_m(spdm_context, session_info,
                                              message, sizeof(message)),
                     LIBSPDM_STATUS_SUCCESS);

    *capability_flags = saved_capability_flags;
}

bool libspdm_unit_test_is_message_m_empty(libspdm_context_t *spdm_context, void *session_info)
{
    libspdm_session_info_t *spdm_session_info;

    spdm_session_info = session_info;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    if (spdm_session_info == NULL) {
        return libspdm_get_managed_buffer_size(&spdm_context->transcript.message_m) == 0;
    }
    return libspdm_get_managed_buffer_size(&spdm_session_info->session_transcript.message_m) == 0;
#else
    if (spdm_session_info == NULL) {
        return spdm_context->transcript.digest_context_l1l2 == NULL;
    }
    return spdm_session_info->session_transcript.digest_context_l1l2 == NULL;
#endif
}
