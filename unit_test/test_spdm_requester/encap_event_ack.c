/**
 *  Copyright Notice:
 *  Copyright 2025-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"

#if (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_EVENT_RECIPIENT_SUPPORT)

static uint8_t m_spdm_request_buffer[0x1000];
static uint8_t m_spdm_response_buffer[0x1000];

static const uint32_t m_session_id = 0xffffffff;

typedef struct {
    uint32_t event_instance_id;
    uint8_t svh_id;
    uint8_t svh_vendor_id_len;
    uint8_t svh_vendor_id[4];
    uint16_t event_type_id;
    uint16_t event_detail_len;
    uint8_t event_detail[100];
} expected_event_t;

static expected_event_t m_expected_event[4];
static uint32_t m_event_counter;

static libspdm_return_t process_event(void *spdm_context,
                                      uint32_t session_id,
                                      uint32_t event_instance_id,
                                      uint8_t svh_id,
                                      uint8_t svh_vendor_id_len,
                                      const void *svh_vendor_id,
                                      uint16_t event_type_id,
                                      uint16_t event_detail_len,
                                      const void *event_detail)
{
    printf("Event Received\n");
    printf("Event Instance ID = [0x%x]\n", event_instance_id);
    printf("SVH ID = [0x%x], SVH VendorIDLen = [0x%x]\n", svh_id, svh_vendor_id_len);
    if (svh_vendor_id_len != 0) {
        printf("SVH VendorID\n");
        libspdm_dump_hex(svh_vendor_id, svh_vendor_id_len);
        printf("\n");
    }
    printf("EventTypeID = [0x%x], EventDetailLen = [0x%x]\n", event_type_id, event_detail_len);
    printf("Event Detail\n");
    libspdm_dump_hex(event_detail, event_detail_len);

    assert_int_equal(session_id, m_session_id);
    assert_int_equal(event_instance_id, m_expected_event[m_event_counter].event_instance_id);
    assert_int_equal(event_type_id, m_expected_event[m_event_counter].event_type_id);
    assert_int_equal(svh_id, m_expected_event[m_event_counter].svh_id);
    assert_int_equal(svh_vendor_id_len, m_expected_event[m_event_counter].svh_vendor_id_len);
    if (svh_vendor_id_len == 0) {
        assert_ptr_equal(svh_vendor_id, NULL);
    }
    assert_int_equal(event_detail_len, m_expected_event[m_event_counter].event_detail_len);
    assert_memory_equal(m_expected_event[m_event_counter].event_detail, event_detail,
                        event_detail_len);
    m_event_counter++;

    return LIBSPDM_STATUS_SUCCESS;
}

static void set_standard_state(libspdm_context_t *spdm_context)
{
    libspdm_session_info_t *session_info;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_EVENT_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;

    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;

    spdm_context->latest_session_id = m_session_id;
    spdm_context->last_spdm_request_session_id_valid = true;
    spdm_context->last_spdm_request_session_id = m_session_id;
    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, m_session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, true);
    libspdm_secured_message_set_session_state(
        session_info->secured_message_context,
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_register_event_callback(spdm_context, process_event);
}

/* Send exactly one event. */
static void req_encap_event_ack_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_send_event_request_t *send_event;
    size_t request_size;
    spdm_event_ack_response_t *event_ack;
    size_t response_size =  sizeof(m_spdm_response_buffer);
    uint8_t event_data_size;
    spdm_dmtf_event_type_event_lost_t event_lost;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x01;

    set_standard_state(spdm_context);

    send_event = (spdm_send_event_request_t *)m_spdm_request_buffer;

    send_event->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    send_event->header.request_response_code = SPDM_SEND_EVENT;
    send_event->header.param1 = 0;
    send_event->header.param2 = 0;
    send_event->event_count = 1;

    event_lost.last_acked_event_inst_id = 0xffeeddcc;
    event_lost.last_lost_event_inst_id = 0x55667788;

    generate_dmtf_event_data(send_event + 1, &event_data_size, 0x11223344,
                             SPDM_DMTF_EVENT_TYPE_EVENT_LOST, &event_lost);

    m_event_counter = 0;
    m_expected_event[0].event_instance_id = 0x11223344;
    m_expected_event[0].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[0].svh_vendor_id_len = 0;
    m_expected_event[0].event_type_id = SPDM_DMTF_EVENT_TYPE_EVENT_LOST;
    m_expected_event[0].event_detail_len = SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE;
    memcpy(m_expected_event[0].event_detail, &event_lost, SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE);

    request_size = sizeof(spdm_send_event_request_t) + event_data_size;

    status = libspdm_get_encap_response_event_ack(spdm_context,
                                                  request_size,
                                                  m_spdm_request_buffer,
                                                  &response_size,
                                                  m_spdm_response_buffer);

    event_ack = (spdm_event_ack_response_t *)m_spdm_response_buffer;

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(response_size, sizeof(spdm_event_ack_response_t));
    assert_int_equal(event_ack->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    assert_int_equal(event_ack->header.request_response_code, SPDM_EVENT_ACK);
    assert_int_equal(event_ack->header.param1, 0);
    assert_int_equal(event_ack->header.param2, 0);

    assert_int_equal(m_event_counter, 1);
}

/* Send two events with in-order event instance IDs. */
static void req_encap_event_ack_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_send_event_request_t *send_event;
    size_t request_size;
    spdm_event_ack_response_t *event_ack;
    size_t response_size =  sizeof(m_spdm_response_buffer);
    uint8_t event_data_size[2];
    spdm_dmtf_event_type_event_lost_t event_lost;
    spdm_dmtf_event_type_certificate_changed_t certificate_changed;
    uint8_t *ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x02;

    set_standard_state(spdm_context);

    send_event = (spdm_send_event_request_t *)m_spdm_request_buffer;

    send_event->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    send_event->header.request_response_code = SPDM_SEND_EVENT;
    send_event->header.param1 = 0;
    send_event->header.param2 = 0;
    send_event->event_count = 2;

    certificate_changed.certificate_changed = 5;

    event_lost.last_acked_event_inst_id = 0xffeeddcc;
    event_lost.last_lost_event_inst_id = 0x55667788;

    ptr = (uint8_t *)(send_event + 1);

    generate_dmtf_event_data(ptr, &event_data_size[0], 0x11223343,
                             SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED, &certificate_changed);
    ptr += event_data_size[0];

    generate_dmtf_event_data(ptr, &event_data_size[1], 0x11223344,
                             SPDM_DMTF_EVENT_TYPE_EVENT_LOST, &event_lost);
    ptr += event_data_size[1];

    m_event_counter = 0;

    m_expected_event[0].event_instance_id = 0x11223343;
    m_expected_event[0].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[0].svh_vendor_id_len = 0;
    m_expected_event[0].event_type_id = SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED;
    m_expected_event[0].event_detail_len = SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED_SIZE;
    memcpy(m_expected_event[0].event_detail, &certificate_changed,
           SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED_SIZE);

    m_expected_event[1].event_instance_id = 0x11223344;
    m_expected_event[1].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[1].svh_vendor_id_len = 0;
    m_expected_event[1].event_type_id = SPDM_DMTF_EVENT_TYPE_EVENT_LOST;
    m_expected_event[1].event_detail_len = SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE;
    memcpy(m_expected_event[1].event_detail, &event_lost, SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE);

    request_size = sizeof(spdm_send_event_request_t) + event_data_size[0] + event_data_size[1];

    status = libspdm_get_encap_response_event_ack(spdm_context,
                                                  request_size,
                                                  m_spdm_request_buffer,
                                                  &response_size,
                                                  m_spdm_response_buffer);

    event_ack = (spdm_event_ack_response_t *)m_spdm_response_buffer;

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(response_size, sizeof(spdm_event_ack_response_t));
    assert_int_equal(event_ack->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    assert_int_equal(event_ack->header.request_response_code, SPDM_EVENT_ACK);
    assert_int_equal(event_ack->header.param1, 0);
    assert_int_equal(event_ack->header.param2, 0);

    assert_int_equal(m_event_counter, 2);
}

/* Send two events with out-of-order event instance IDs. */
static void req_encap_event_ack_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_send_event_request_t *send_event;
    size_t request_size;
    spdm_event_ack_response_t *event_ack;
    size_t response_size =  sizeof(m_spdm_response_buffer);
    uint8_t event_data_size[2];
    spdm_dmtf_event_type_event_lost_t event_lost;
    spdm_dmtf_event_type_certificate_changed_t certificate_changed;
    uint8_t *ptr;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x03;

    set_standard_state(spdm_context);

    send_event = (spdm_send_event_request_t *)m_spdm_request_buffer;

    send_event->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    send_event->header.request_response_code = SPDM_SEND_EVENT;
    send_event->header.param1 = 0;
    send_event->header.param2 = 0;
    send_event->event_count = 2;

    certificate_changed.certificate_changed = 5;

    event_lost.last_acked_event_inst_id = 0xffeeddcc;
    event_lost.last_lost_event_inst_id = 0x55667788;

    ptr = (uint8_t *)(send_event + 1);

    generate_dmtf_event_data(ptr, &event_data_size[0], 0x11223344,
                             SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED, &certificate_changed);
    ptr += event_data_size[0];

    generate_dmtf_event_data(ptr, &event_data_size[1], 0x11223343,
                             SPDM_DMTF_EVENT_TYPE_EVENT_LOST, &event_lost);
    ptr += event_data_size[1];

    m_event_counter = 0;

    m_expected_event[0].event_instance_id = 0x11223343;
    m_expected_event[0].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[0].svh_vendor_id_len = 0;
    m_expected_event[0].event_type_id = SPDM_DMTF_EVENT_TYPE_EVENT_LOST;
    m_expected_event[0].event_detail_len = SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE;
    memcpy(m_expected_event[0].event_detail, &event_lost, SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE);

    m_expected_event[1].event_instance_id = 0x11223344;
    m_expected_event[1].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[1].svh_vendor_id_len = 0;
    m_expected_event[1].event_type_id = SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED;
    m_expected_event[1].event_detail_len = SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED_SIZE;
    memcpy(m_expected_event[1].event_detail, &certificate_changed,
           SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED_SIZE);

    request_size = sizeof(spdm_send_event_request_t) + event_data_size[0] + event_data_size[1];

    status = libspdm_get_encap_response_event_ack(spdm_context,
                                                  request_size,
                                                  m_spdm_request_buffer,
                                                  &response_size,
                                                  m_spdm_response_buffer);

    event_ack = (spdm_event_ack_response_t *)m_spdm_response_buffer;

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(response_size, sizeof(spdm_event_ack_response_t));
    assert_int_equal(event_ack->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    assert_int_equal(event_ack->header.request_response_code, SPDM_EVENT_ACK);
    assert_int_equal(event_ack->header.param1, 0);
    assert_int_equal(event_ack->header.param2, 0);

    assert_int_equal(m_event_counter, 2);
}

/* Send four events with in-order event instance IDs. */
static void req_encap_event_ack_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_send_event_request_t *send_event;
    size_t request_size;
    spdm_event_ack_response_t *event_ack;
    size_t response_size =  sizeof(m_spdm_response_buffer);
    uint8_t event_data_size[4];
    spdm_dmtf_event_type_event_lost_t event_lost;
    spdm_dmtf_event_type_certificate_changed_t certificate_changed;
    spdm_dmtf_event_type_measurement_changed_t measurement_changed;
    spdm_dmtf_event_type_measurement_pre_update_t measurement_pre_update;
    uint8_t *ptr;
    uint32_t index;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x04;

    set_standard_state(spdm_context);

    send_event = (spdm_send_event_request_t *)m_spdm_request_buffer;

    send_event->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    send_event->header.request_response_code = SPDM_SEND_EVENT;
    send_event->header.param1 = 0;
    send_event->header.param2 = 0;
    send_event->event_count = 4;

    ptr = (uint8_t *)(send_event + 1);

    certificate_changed.certificate_changed = 5;
    generate_dmtf_event_data(ptr, &event_data_size[0], 0x11223343,
                             SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED, &certificate_changed);
    ptr += event_data_size[0];

    event_lost.last_acked_event_inst_id = 0xffeeddcc;
    event_lost.last_lost_event_inst_id = 0x55667788;
    generate_dmtf_event_data(ptr, &event_data_size[1], 0x11223344,
                             SPDM_DMTF_EVENT_TYPE_EVENT_LOST, &event_lost);
    ptr += event_data_size[1];

    for (index = 0; index < SPDM_DMTF_EVENT_TYPE_MEASUREMENT_CHANGED_SIZE; index++) {
        measurement_changed.changed_measurements[index] = (uint8_t)index;
    }
    generate_dmtf_event_data(ptr, &event_data_size[2], 0x11223345,
                             SPDM_DMTF_EVENT_TYPE_MEASUREMENT_CHANGED, &measurement_changed);
    ptr += event_data_size[2];

    for (index = 0; index < SPDM_DMTF_EVENT_TYPE_MEASUREMENT_PRE_UPDATE_SIZE; index++) {
        measurement_pre_update.pre_update_measurement_changes[index] = (uint8_t)(2 * index);
    }
    generate_dmtf_event_data(ptr, &event_data_size[3], 0x11223346,
                             SPDM_DMTF_EVENT_TYPE_MEASUREMENT_PRE_UPDATE, &measurement_pre_update);
    ptr += event_data_size[3];

    m_event_counter = 0;

    m_expected_event[0].event_instance_id = 0x11223343;
    m_expected_event[0].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[0].svh_vendor_id_len = 0;
    m_expected_event[0].event_type_id = SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED;
    m_expected_event[0].event_detail_len = SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED_SIZE;
    memcpy(m_expected_event[0].event_detail, &certificate_changed,
           SPDM_DMTF_EVENT_TYPE_CERTIFICATE_CHANGED_SIZE);

    m_expected_event[1].event_instance_id = 0x11223344;
    m_expected_event[1].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[1].svh_vendor_id_len = 0;
    m_expected_event[1].event_type_id = SPDM_DMTF_EVENT_TYPE_EVENT_LOST;
    m_expected_event[1].event_detail_len = SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE;
    memcpy(m_expected_event[1].event_detail, &event_lost, SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE);

    m_expected_event[2].event_instance_id = 0x11223345;
    m_expected_event[2].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[2].svh_vendor_id_len = 0;
    m_expected_event[2].event_type_id = SPDM_DMTF_EVENT_TYPE_MEASUREMENT_CHANGED;
    m_expected_event[2].event_detail_len = SPDM_DMTF_EVENT_TYPE_MEASUREMENT_CHANGED_SIZE;
    memcpy(m_expected_event[2].event_detail, &measurement_changed,
           SPDM_DMTF_EVENT_TYPE_MEASUREMENT_CHANGED_SIZE);

    m_expected_event[3].event_instance_id = 0x11223346;
    m_expected_event[3].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[3].svh_vendor_id_len = 0;
    m_expected_event[3].event_type_id = SPDM_DMTF_EVENT_TYPE_MEASUREMENT_PRE_UPDATE;
    m_expected_event[3].event_detail_len = SPDM_DMTF_EVENT_TYPE_MEASUREMENT_PRE_UPDATE_SIZE;
    memcpy(m_expected_event[3].event_detail, &measurement_pre_update,
           SPDM_DMTF_EVENT_TYPE_MEASUREMENT_PRE_UPDATE_SIZE);

    request_size = sizeof(spdm_send_event_request_t) + event_data_size[0] + event_data_size[1] +
                   event_data_size[2] + event_data_size[3];

    status = libspdm_get_encap_response_event_ack(spdm_context,
                                                  request_size,
                                                  m_spdm_request_buffer,
                                                  &response_size,
                                                  m_spdm_response_buffer);

    event_ack = (spdm_event_ack_response_t *)m_spdm_response_buffer;

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    assert_int_equal(response_size, sizeof(spdm_event_ack_response_t));
    assert_int_equal(event_ack->header.spdm_version, SPDM_MESSAGE_VERSION_13);
    assert_int_equal(event_ack->header.request_response_code, SPDM_EVENT_ACK);
    assert_int_equal(event_ack->header.param1, 0);
    assert_int_equal(event_ack->header.param2, 0);

    assert_int_equal(m_event_counter, 4);
}

/* Send one event in the session, which re-initializes the session's L1/L2 and leaves the
 * connection's L1/L2 alone, as the request is not part of it. */
static void req_encap_event_ack_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    spdm_send_event_request_t *send_event;
    size_t request_size;
    spdm_event_ack_response_t *event_ack;
    size_t response_size =  sizeof(m_spdm_response_buffer);
    uint8_t event_data_size;
    spdm_dmtf_event_type_event_lost_t event_lost;
    const spdm_message_header_t get_measurements = {
        SPDM_MESSAGE_VERSION_13, SPDM_GET_MEASUREMENTS, 0, 0
    };

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x05;

    set_standard_state(spdm_context);
    session_info = libspdm_get_session_info_via_session_id(spdm_context, m_session_id);

    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;

    /* Both the connection's and the session's L1/L2 hold a GET_MEASUREMENTS request. */
    libspdm_reset_message_m(spdm_context, NULL);
    status = libspdm_append_message_m(spdm_context, NULL, &get_measurements,
                                      sizeof(get_measurements));
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    status = libspdm_append_message_m(spdm_context, session_info, &get_measurements,
                                      sizeof(get_measurements));
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    send_event = (spdm_send_event_request_t *)m_spdm_request_buffer;

    send_event->header.spdm_version = SPDM_MESSAGE_VERSION_13;
    send_event->header.request_response_code = SPDM_SEND_EVENT;
    send_event->header.param1 = 0;
    send_event->header.param2 = 0;
    send_event->event_count = 1;

    event_lost.last_acked_event_inst_id = 0xffeeddcc;
    event_lost.last_lost_event_inst_id = 0x55667788;

    generate_dmtf_event_data(send_event + 1, &event_data_size, 0x11223344,
                             SPDM_DMTF_EVENT_TYPE_EVENT_LOST, &event_lost);

    m_event_counter = 0;
    m_expected_event[0].event_instance_id = 0x11223344;
    m_expected_event[0].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[0].svh_vendor_id_len = 0;
    m_expected_event[0].event_type_id = SPDM_DMTF_EVENT_TYPE_EVENT_LOST;
    m_expected_event[0].event_detail_len = SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE;
    memcpy(m_expected_event[0].event_detail, &event_lost, SPDM_DMTF_EVENT_TYPE_EVENT_LOST_SIZE);

    request_size = sizeof(spdm_send_event_request_t) + event_data_size;

    status = libspdm_get_encap_response_event_ack(spdm_context,
                                                  request_size,
                                                  m_spdm_request_buffer,
                                                  &response_size,
                                                  m_spdm_response_buffer);

    event_ack = (spdm_event_ack_response_t *)m_spdm_response_buffer;

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(event_ack->header.request_response_code, SPDM_EVENT_ACK);
    assert_int_equal(m_event_counter, 1);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(session_info->session_transcript.message_m.buffer_size, 0);
    assert_int_equal(spdm_context->transcript.message_m.buffer_size, sizeof(get_measurements));
#else
    assert_null(session_info->session_transcript.digest_context_l1l2);
    assert_non_null(spdm_context->transcript.digest_context_l1l2);
#endif

    libspdm_reset_message_m(spdm_context, NULL);
}

/* Send one CertificateMgmtChanged event when the negotiated SPDM version is 1.4. */
static void req_encap_event_ack_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_send_event_request_t *send_event;
    size_t request_size;
    spdm_event_ack_response_t *event_ack;
    size_t response_size = sizeof(m_spdm_response_buffer);
    uint8_t event_data_size;
    spdm_dmtf_event_type_certificate_mgmt_changed_t certificate_mgmt_changed;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x06;

    set_standard_state(spdm_context);
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    send_event = (spdm_send_event_request_t *)m_spdm_request_buffer;
    send_event->header.spdm_version = SPDM_MESSAGE_VERSION_14;
    send_event->header.request_response_code = SPDM_SEND_EVENT;
    send_event->header.param1 = 0;
    send_event->header.param2 = 0;
    send_event->event_count = 1;

    certificate_mgmt_changed.bank_changed = 1;
    certificate_mgmt_changed.slot_changed = 0x05;

    generate_dmtf_event_data(send_event + 1, &event_data_size, 0x11223344,
                             SPDM_DMTF_EVENT_TYPE_CERTIFICATE_MGMT_CHANGED,
                             &certificate_mgmt_changed);

    m_event_counter = 0;
    m_expected_event[0].event_instance_id = 0x11223344;
    m_expected_event[0].svh_id = SPDM_REGISTRY_ID_DMTF;
    m_expected_event[0].svh_vendor_id_len = 0;
    m_expected_event[0].event_type_id = SPDM_DMTF_EVENT_TYPE_CERTIFICATE_MGMT_CHANGED;
    m_expected_event[0].event_detail_len = SPDM_DMTF_EVENT_TYPE_CERTIFICATE_MGMT_CHANGED_SIZE;
    memcpy(m_expected_event[0].event_detail, &certificate_mgmt_changed,
           SPDM_DMTF_EVENT_TYPE_CERTIFICATE_MGMT_CHANGED_SIZE);

    request_size = sizeof(spdm_send_event_request_t) + event_data_size;

    status = libspdm_get_encap_response_event_ack(spdm_context,
                                                  request_size,
                                                  m_spdm_request_buffer,
                                                  &response_size,
                                                  m_spdm_response_buffer);

    event_ack = (spdm_event_ack_response_t *)m_spdm_response_buffer;

    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_event_ack_response_t));
    assert_int_equal(event_ack->header.spdm_version, SPDM_MESSAGE_VERSION_14);
    assert_int_equal(event_ack->header.request_response_code, SPDM_EVENT_ACK);
    assert_int_equal(event_ack->header.param1, 0);
    assert_int_equal(event_ack->header.param2, 0);
    assert_int_equal(m_event_counter, 1);
}

int libspdm_req_encap_event_ack_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(req_encap_event_ack_case1),
        cmocka_unit_test(req_encap_event_ack_case2),
        cmocka_unit_test(req_encap_event_ack_case3),
        cmocka_unit_test(req_encap_event_ack_case4),
        cmocka_unit_test(req_encap_event_ack_case5),
        cmocka_unit_test(req_encap_event_ack_case6)
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        true,
    };

    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_EVENT_RECIPIENT_SUPPORT) */
