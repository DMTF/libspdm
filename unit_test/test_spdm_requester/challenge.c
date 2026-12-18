/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"

#if LIBSPDM_SEND_CHALLENGE_SUPPORT

static size_t m_libspdm_local_buffer_size;
static uint8_t m_libspdm_local_buffer[LIBSPDM_MAX_MESSAGE_M1M2_BUFFER_SIZE];

static size_t m_libspdm_opaque_data_size;
static uint8_t m_libspdm_opaque_data[SPDM_MAX_OPAQUE_DATA_SIZE];

static uint8_t m_requester_context[SPDM_REQ_CONTEXT_SIZE];

#if (LIBSPDM_ENABLE_MSG_LOG) && (LIBSPDM_CERT_PARSE_SUPPORT)
static uint8_t m_msg_log_buffer[LIBSPDM_MAX_MESSAGE_L1L2_BUFFER_SIZE * 2];
#endif /* (LIBSPDM_ENABLE_MSG_LOG) && (LIBSPDM_CERT_PARSE_SUPPORT) */

/* Number of CHALLENGE_AUTH responses sent in cases 0x1D to 0x1F. */
static size_t m_libspdm_challenge_auth_count;

/* In cases 0x20 and 0x21, the last request that the Responder received, the number of
 * DELIVER_ENCAPSULATED_RESPONSE requests, and the RequestResponseCode and Param1 of the
 * encapsulated responses that the first of them delivered. */
static uint8_t m_basic_mut_auth_last_request_code;
static size_t m_basic_mut_auth_deliver_count;
static uint8_t m_basic_mut_auth_delivered_code[4];
static uint8_t m_basic_mut_auth_delivered_param1[4];

/* Whether the Responder's M1 starts with VCA in cases 0x1D to 0x1F. In SPDM 1.0 and 1.1, VCA is
 * part of M1/M2 only if it was sent after M1/M2 was last set to null, which completion of
 * CHALLENGE and GET_MEASUREMENTS do. In SPDM 1.2 and later, VCA is always part of M1/M2. */
static bool m1_includes_vca(uint32_t case_id)
{
    switch (case_id) {
    case 0x1D:
        return m_libspdm_challenge_auth_count == 0;
    case 0x1E:
        return true;
    default:
        return false;
    }
}

static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;
    const uint8_t *ptr;

    spdm_test_context = libspdm_get_test_context();
    ptr = (const uint8_t *)request;
    switch (spdm_test_context->case_id) {
    case 0x1:
        return LIBSPDM_STATUS_SEND_FAIL;
    case 0x2:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x3:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x4:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x5:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x6:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x7:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x8:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x9: {
        static size_t sub_index = 0;
        if (sub_index == 0) {
            m_libspdm_local_buffer_size = 0;
            libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                             request_size - 1);
            m_libspdm_local_buffer_size += (request_size - 1);
            sub_index++;
        }
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0xA:
    case 0xB:
    case 0xC:
    case 0xD:
    case 0xE:
    case 0xF:
    case 0x10:
    case 0x11:
    case 0x12:
    case 0x13:
    case 0x14:
    case 0x15:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x16: {
        /* arbitrary data must be inserted in the message buffer for computing
         * the response hash */
        m_libspdm_local_buffer_size = 0;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
        libspdm_set_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size], 10, (uint8_t) 0xFF);
        m_libspdm_local_buffer_size += 10;
        libspdm_set_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size], 8, (uint8_t) 0xEE);
        m_libspdm_local_buffer_size += 8;
        libspdm_set_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size], 12, (uint8_t) 0xDD);
        m_libspdm_local_buffer_size += 12;
#endif
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) - m_libspdm_local_buffer_size,
                         &ptr[1], request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x17:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x18:
    case 0x19:
    case 0x1A:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x1B:
    case 0x1C:
        m_libspdm_local_buffer_size = 0;
        libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                         request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
        return LIBSPDM_STATUS_SUCCESS;
    case 0x1D:
    case 0x1E:
    case 0x1F: {
        libspdm_vca_managed_buffer_t *message_a;

        m_libspdm_local_buffer_size = 0;
        if (m1_includes_vca(spdm_test_context->case_id)) {
            message_a = &((libspdm_context_t *)spdm_context)->transcript.message_a;
            libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer),
                             libspdm_get_managed_buffer(message_a),
                             libspdm_get_managed_buffer_size(message_a));
            m_libspdm_local_buffer_size = libspdm_get_managed_buffer_size(message_a);
        }
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) - m_libspdm_local_buffer_size,
                         &ptr[1], request_size - 1);
        m_libspdm_local_buffer_size += (request_size - 1);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x20:
    case 0x21: {
        const spdm_message_header_t *spdm_request;
        const spdm_message_header_t *encapsulated_response;

        spdm_request = (const void *)&ptr[1];
        m_basic_mut_auth_last_request_code = spdm_request->request_response_code;
        if (spdm_request->request_response_code == SPDM_CHALLENGE) {
            m_libspdm_local_buffer_size = 0;
            libspdm_copy_mem(m_libspdm_local_buffer, sizeof(m_libspdm_local_buffer), &ptr[1],
                             request_size - 1);
            m_libspdm_local_buffer_size += (request_size - 1);
        } else if (spdm_request->request_response_code == SPDM_DELIVER_ENCAPSULATED_RESPONSE) {
            encapsulated_response = (const void *)(
                (const uint8_t *)spdm_request +
                sizeof(spdm_deliver_encapsulated_response_request_t));
            if (m_basic_mut_auth_deliver_count <
                LIBSPDM_ARRAY_SIZE(m_basic_mut_auth_delivered_code)) {
                m_basic_mut_auth_delivered_code[m_basic_mut_auth_deliver_count] =
                    encapsulated_response->request_response_code;
                m_basic_mut_auth_delivered_param1[m_basic_mut_auth_deliver_count] =
                    encapsulated_response->param1;
            }
            m_basic_mut_auth_deliver_count++;
        }
    }
        return LIBSPDM_STATUS_SUCCESS;
    default:
        return LIBSPDM_STATUS_SEND_FAIL;
    }
}

/* Writes the Responder's answer to the last request in cases 0x20 and 0x21. CHALLENGE_AUTH
 * requests basic mutual authentication. In case 0x20 the Responder then sends GET_DIGESTS,
 * GET_CERTIFICATE twice and CHALLENGE, which the flow allows. In case 0x21 it sends
 * GET_ENDPOINT_INFO. */
static libspdm_return_t receive_basic_mut_auth_message(void *spdm_context, size_t *response_size,
                                                       void **response)
{
    libspdm_test_context_t *spdm_test_context;
    uint8_t *spdm_response;
    size_t spdm_response_size;
    uint8_t *ptr;
    spdm_challenge_auth_response_t *spdm_challenge_auth;
    spdm_encapsulated_request_response_t *spdm_encapsulated_request;
    spdm_encapsulated_response_ack_response_t *spdm_encapsulated_response_ack;
    spdm_get_digest_request_t *get_digests;
    spdm_get_certificate_request_t *get_certificate;
    spdm_challenge_request_t *challenge;
    spdm_get_endpoint_info_request_t *get_endpoint_info;
    void *data;
    size_t data_size;
    size_t sig_size;

    spdm_test_context = libspdm_get_test_context();
    spdm_response = (uint8_t *)*response + LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;

    switch (m_basic_mut_auth_last_request_code) {
    case SPDM_CHALLENGE:
        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        spdm_challenge_auth = (void *)spdm_response;
        spdm_challenge_auth->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_challenge_auth->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_challenge_auth->header.param1 =
            SPDM_CHALLENGE_AUTH_RESPONSE_ATTRIBUTE_BASIC_MUT_AUTH_REQ;
        spdm_challenge_auth->header.param2 = (1 << 0);
        ptr = (void *)(spdm_challenge_auth + 1);
        libspdm_hash_all(g_libspdm_use_hash_algo, data, data_size, ptr);
        free(data);
        ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
        libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_copy_mem(ptr, SPDM_REQ_CONTEXT_SIZE, m_requester_context, SPDM_REQ_CONTEXT_SIZE);
        ptr += SPDM_REQ_CONTEXT_SIZE;
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) - m_libspdm_local_buffer_size,
                         spdm_challenge_auth, (size_t)ptr - (size_t)spdm_challenge_auth);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_challenge_auth);
        sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context, SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer, m_libspdm_local_buffer_size, ptr, &sig_size);
        ptr += sig_size;
        break;
    case SPDM_GET_ENCAPSULATED_REQUEST:
        spdm_encapsulated_request = (void *)spdm_response;
        spdm_encapsulated_request->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_encapsulated_request->header.request_response_code = SPDM_ENCAPSULATED_REQUEST;
        spdm_encapsulated_request->header.param1 = 1;
        spdm_encapsulated_request->header.param2 = 0;
        ptr = (void *)(spdm_encapsulated_request + 1);
        if (spdm_test_context->case_id == 0x20) {
            get_digests = (void *)ptr;
            get_digests->header.spdm_version = SPDM_MESSAGE_VERSION_13;
            get_digests->header.request_response_code = SPDM_GET_DIGESTS;
            get_digests->header.param1 = 0;
            get_digests->header.param2 = 0;
            ptr += sizeof(spdm_get_digest_request_t);
        } else {
            /* {ERROR} Basic mutual authentication does not allow GET_ENDPOINT_INFO. */
            get_endpoint_info = (void *)ptr;
            get_endpoint_info->header.spdm_version = SPDM_MESSAGE_VERSION_13;
            get_endpoint_info->header.request_response_code = SPDM_GET_ENDPOINT_INFO;
            get_endpoint_info->header.param1 =
                SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER;
            get_endpoint_info->header.param2 = 0;
            get_endpoint_info->request_attributes = 0;
            libspdm_zero_mem(get_endpoint_info->reserved, sizeof(get_endpoint_info->reserved));
            ptr += sizeof(spdm_get_endpoint_info_request_t);
        }
        break;
    default:
        assert_int_equal(m_basic_mut_auth_last_request_code, SPDM_DELIVER_ENCAPSULATED_RESPONSE);

        /* The request ID of the nth encapsulated request is n. */
        spdm_encapsulated_response_ack = (void *)spdm_response;
        spdm_encapsulated_response_ack->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_encapsulated_response_ack->header.request_response_code =
            SPDM_ENCAPSULATED_RESPONSE_ACK;
        spdm_encapsulated_response_ack->header.param1 = 0;
        spdm_encapsulated_response_ack->header.param2 =
            SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_ABSENT;
        spdm_encapsulated_response_ack->ack_request_id = (uint8_t)m_basic_mut_auth_deliver_count;
        libspdm_zero_mem(spdm_encapsulated_response_ack->reserved,
                         sizeof(spdm_encapsulated_response_ack->reserved));
        ptr = (void *)(spdm_encapsulated_response_ack + 1);
        if ((spdm_test_context->case_id == 0x20) && (m_basic_mut_auth_deliver_count < 4)) {
            spdm_encapsulated_response_ack->header.param1 =
                (uint8_t)(m_basic_mut_auth_deliver_count + 1);
            spdm_encapsulated_response_ack->header.param2 =
                SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT;
            if (m_basic_mut_auth_deliver_count < 3) {
                /* The certificate chain in two portions of 8 bytes. */
                get_certificate = (void *)ptr;
                get_certificate->header.spdm_version = SPDM_MESSAGE_VERSION_13;
                get_certificate->header.request_response_code = SPDM_GET_CERTIFICATE;
                get_certificate->header.param1 = 0;
                get_certificate->header.param2 = 0;
                get_certificate->offset = (uint16_t)((m_basic_mut_auth_deliver_count - 1) * 8);
                get_certificate->length = 8;
                ptr += sizeof(spdm_get_certificate_request_t);
            } else {
                challenge = (void *)ptr;
                challenge->header.spdm_version = SPDM_MESSAGE_VERSION_13;
                challenge->header.request_response_code = SPDM_CHALLENGE;
                challenge->header.param1 = 0;
                challenge->header.param2 = SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH;
                libspdm_get_random_number(SPDM_NONCE_SIZE, challenge->nonce);
                ptr += sizeof(spdm_challenge_request_t);
                libspdm_set_mem(ptr, SPDM_REQ_CONTEXT_SIZE, 0x5A);
                ptr += SPDM_REQ_CONTEXT_SIZE;
            }
        }
        break;
    }

    spdm_response_size = (size_t)(ptr - spdm_response);
    libspdm_transport_test_encode_message(spdm_context, NULL, false, false, spdm_response_size,
                                          spdm_response, response_size, response);

    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t receive_message(
    void *spdm_context, size_t *response_size, void **response, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;

    spdm_test_context = libspdm_get_test_context();
    switch (spdm_test_context->case_id) {
    case 0x1:
        return LIBSPDM_STATUS_RECEIVE_FAIL;

    case 0x2: { /*correct CHALLENGE_AUTH message*/
        spdm_challenge_auth_response_t *spdm_response;
        void *data;
        size_t data_size;
        uint8_t *ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision_size[0] = data_size;
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        ptr = (void *)(spdm_response + 1);
        libspdm_hash_all(
            g_libspdm_use_hash_algo,
            ((libspdm_context_t *)spdm_context)
            ->local_context.local_cert_chain_provision[0],
            ((libspdm_context_t *)spdm_context)
            ->local_context
            .local_cert_chain_provision_size[0],
            ptr);
        free(data);
        ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
        libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response, (size_t)ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "m_libspdm_local_buffer_size (0x%zx):\n",
                       m_libspdm_local_buffer_size));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                         m_libspdm_local_buffer_size, hash_data);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "HashDataSize (0x%x):\n",
                       libspdm_get_hash_size(g_libspdm_use_hash_algo)));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer, m_libspdm_local_buffer_size,
                ptr, &sig_size);
        ptr += sig_size;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x3: { /*correct CHALLENGE_AUTH message*/
        spdm_challenge_auth_response_t *spdm_response;
        void *data;
        size_t data_size;
        uint8_t *ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision_size[0] = data_size;
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        ptr = (void *)(spdm_response + 1);
        libspdm_hash_all(
            g_libspdm_use_hash_algo,
            ((libspdm_context_t *)spdm_context)
            ->local_context.local_cert_chain_provision[0],
            ((libspdm_context_t *)spdm_context)
            ->local_context
            .local_cert_chain_provision_size[0],
            ptr);
        free(data);
        ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
        libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response, (size_t)ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
        libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                         m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer, m_libspdm_local_buffer_size,
                ptr, &sig_size);
        ptr += sig_size;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x4: { /*correct ERROR message (invalid request)*/
        spdm_error_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_error_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_ERROR;
        spdm_response->header.param1 = SPDM_ERROR_CODE_INVALID_REQUEST;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response,
                                              response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x5: { /*correct ERROR message (busy)*/
        spdm_error_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_error_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_ERROR;
        spdm_response->header.param1 = SPDM_ERROR_CODE_BUSY;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response,
                                              response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x6: { /*correct ERROR message (busy) + correct CHALLENGE_AUTH message*/
        static size_t sub_index1 = 0;
        if (sub_index1 == 0) {
            spdm_error_response_t *spdm_response;
            size_t spdm_response_size;
            size_t transport_header_size;

            spdm_response_size = sizeof(spdm_error_response_t);
            transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
            spdm_response = (void *)((uint8_t *)*response + transport_header_size);

            spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
            spdm_response->header.request_response_code = SPDM_ERROR;
            spdm_response->header.param1 = SPDM_ERROR_CODE_BUSY;
            spdm_response->header.param2 = 0;

            libspdm_transport_test_encode_message(
                spdm_context, NULL, false, false,
                spdm_response_size, spdm_response,
                response_size, response);
            sub_index1++;
        } else if (sub_index1 == 1) {
            spdm_challenge_auth_response_t *spdm_response;
            void *data;
            size_t data_size;
            uint8_t *ptr;
            uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
            size_t sig_size;
            size_t spdm_response_size;
            size_t transport_header_size;

            if (!libspdm_read_responder_public_certificate_chain(
                    g_libspdm_use_hash_algo, g_libspdm_use_asym_algo, &data,
                    &data_size, NULL, NULL)) {
                assert_true(false);
                return LIBSPDM_STATUS_RECEIVE_FAIL;
            }
            ((libspdm_context_t *)spdm_context)
            ->local_context
            .local_cert_chain_provision_size[0] = data_size;
            ((libspdm_context_t *)spdm_context)
            ->local_context.local_cert_chain_provision[0] = data;
            ((libspdm_context_t *)spdm_context)
            ->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
            ((libspdm_context_t *)spdm_context)
            ->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
            spdm_response_size =
                sizeof(spdm_challenge_auth_response_t) +
                libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
            transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
            spdm_response = (void *)((uint8_t *)*response + transport_header_size);

            spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
            spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
            spdm_response->header.param1 = 0;
            spdm_response->header.param2 = (1 << 0);
            ptr = (void *)(spdm_response + 1);
            libspdm_hash_all(
                g_libspdm_use_hash_algo,
                ((libspdm_context_t *)spdm_context)
                ->local_context
                .local_cert_chain_provision[0],
                ((libspdm_context_t *)spdm_context)
                ->local_context
                .local_cert_chain_provision_size[0],
                ptr);
            free(data);
            ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
            libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
            ptr += SPDM_NONCE_SIZE;
            /* libspdm_zero_mem (ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
             * ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
            libspdm_write_uint16(ptr, 0);
            ptr += sizeof(uint16_t);
            libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                             sizeof(m_libspdm_local_buffer)
                             - (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                                m_libspdm_local_buffer),
                             spdm_response,
                             (size_t)ptr - (size_t)spdm_response);
            m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
            libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                             m_libspdm_local_buffer_size, hash_data);
            sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
            libspdm_responder_data_sign(
                spdm_context,
                spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                    0, SPDM_CHALLENGE_AUTH,
                    g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo,
                    g_libspdm_use_hash_algo,
                    false, m_libspdm_local_buffer,
                    m_libspdm_local_buffer_size, ptr,
                    &sig_size);
            ptr += sig_size;

            libspdm_transport_test_encode_message(
                spdm_context, NULL, false, false, spdm_response_size,
                spdm_response, response_size, response);
        }
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x7: { /*correct ERROR message (request resync)*/
        spdm_error_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_error_response_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_10;
        spdm_response->header.request_response_code = SPDM_ERROR;
        spdm_response->header.param1 = SPDM_ERROR_CODE_REQUEST_RESYNCH;
        spdm_response->header.param2 = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response,
                                              response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x8: { /*correct ERROR message (response not ready)*/
        spdm_error_response_data_response_not_ready_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        spdm_response_size = sizeof(spdm_error_response_data_response_not_ready_t);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_ERROR;
        spdm_response->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
        spdm_response->header.param2 = 0;
        spdm_response->extend_error_data.rd_exponent = 1;
        spdm_response->extend_error_data.rd_tm = 2;
        spdm_response->extend_error_data.request_code = SPDM_CHALLENGE;
        spdm_response->extend_error_data.token = 0;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response,
                                              response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x9: { /*correct ERROR message (response not ready) + correct CHALLENGE_AUTH message*/
        static size_t sub_index2 = 0;
        if (sub_index2 == 0) {
            spdm_error_response_data_response_not_ready_t
            *spdm_response;
            size_t spdm_response_size;
            size_t transport_header_size;

            spdm_response_size = sizeof(spdm_error_response_data_response_not_ready_t);
            transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
            spdm_response = (void *)((uint8_t *)*response + transport_header_size);

            spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
            spdm_response->header.request_response_code = SPDM_ERROR;
            spdm_response->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
            spdm_response->header.param2 = 0;
            spdm_response->extend_error_data.rd_exponent = 1;
            spdm_response->extend_error_data.rd_tm = 2;
            spdm_response->extend_error_data.request_code = SPDM_CHALLENGE;
            spdm_response->extend_error_data.token = 1;

            libspdm_transport_test_encode_message(
                spdm_context, NULL, false, false,
                spdm_response_size, spdm_response,
                response_size, response);
            sub_index2++;
        } else if (sub_index2 == 1) {
            spdm_challenge_auth_response_t *spdm_response;
            void *data;
            size_t data_size;
            uint8_t *ptr;
            uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
            size_t sig_size;
            size_t spdm_response_size;
            size_t transport_header_size;

            if (!libspdm_read_responder_public_certificate_chain(
                    g_libspdm_use_hash_algo, g_libspdm_use_asym_algo, &data,
                    &data_size, NULL, NULL)) {
                assert_true(false);
                return LIBSPDM_STATUS_RECEIVE_FAIL;
            }
            ((libspdm_context_t *)spdm_context)
            ->local_context
            .local_cert_chain_provision_size[0] = data_size;
            ((libspdm_context_t *)spdm_context)
            ->local_context.local_cert_chain_provision[0] = data;
            ((libspdm_context_t *)spdm_context)
            ->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
            ((libspdm_context_t *)spdm_context)
            ->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
            spdm_response_size =
                sizeof(spdm_challenge_auth_response_t) +
                libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
            transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
            spdm_response = (void *)((uint8_t *)*response + transport_header_size);

            spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
            spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
            spdm_response->header.param1 = 0;
            spdm_response->header.param2 = (1 << 0);
            ptr = (void *)(spdm_response + 1);
            libspdm_hash_all(
                g_libspdm_use_hash_algo,
                ((libspdm_context_t *)spdm_context)
                ->local_context
                .local_cert_chain_provision[0],
                ((libspdm_context_t *)spdm_context)
                ->local_context
                .local_cert_chain_provision_size[0],
                ptr);
            free(data);
            ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
            libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
            ptr += SPDM_NONCE_SIZE;
            /* libspdm_zero_mem (ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
             * ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
            libspdm_write_uint16(ptr, 0);
            ptr += sizeof(uint16_t);
            libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                             sizeof(m_libspdm_local_buffer)
                             - (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                                m_libspdm_local_buffer),
                             spdm_response,
                             (size_t)ptr - (size_t)spdm_response);
            m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
            libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                             m_libspdm_local_buffer_size, hash_data);
            sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
            libspdm_responder_data_sign(
                spdm_context,
                spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                    0, SPDM_CHALLENGE_AUTH,
                    g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo,
                    g_libspdm_use_hash_algo,
                    false, m_libspdm_local_buffer,
                    m_libspdm_local_buffer_size, ptr,
                    &sig_size);
            ptr += sig_size;

            libspdm_transport_test_encode_message(
                spdm_context, NULL, false, false, spdm_response_size,
                spdm_response, response_size, response);
        }
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0xA: /*correct CHALLENGE_AUTH message*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                         *Ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (Ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(Ptr, 0);
        Ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0xB: /*CHALLENGE_AUTH message smaller than a SPDM header*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) - 1; /*smaller than standard message size*/

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0xC: /*CHALLENGE_AUTH message with wrong version (1.0)*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                         *Ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_10; /*wrong version*/
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (Ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(Ptr, 0);
        Ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0xD: /*SPDM (mostly CHALLENGE_AUTH) message with wrong response code (0x83)*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                         *Ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE; /*wrong response code*/
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (Ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(Ptr, 0);
        Ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0xE: /*correct CHALLENGE_AUTH message with wrong slot number*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                         *Ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 1;
        spdm_response->header.param2 = (1 << 1); /*wrong slot number*/
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (Ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(Ptr, 0);
        Ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0xF: /*CHALLENGE_AUTH message with slot number overflow*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                         *Ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 8; /*slot number overflow*/
        spdm_response->header.param2 = (1 << 0);
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (Ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(Ptr, 0);
        Ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x10: /*correct CHALLENGE_AUTH message with "libspdm" opaque data*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                         *Ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) + strlen("libspdm") +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (Ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(Ptr, (uint16_t)strlen("libspdm"));
        Ptr += sizeof(uint16_t);
        libspdm_copy_mem(Ptr, (size_t)(*response) + *response_size - (size_t)Ptr, "libspdm",
                         strlen("libspdm"));
        Ptr += strlen("libspdm");
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x11: /*correct CHALLENGE_AUTH message with invalid signature*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                         *Ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (Ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(Ptr, 0);
        Ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        libspdm_hash_all (g_libspdm_use_hash_algo, hash_data, libspdm_get_hash_size (
                              g_libspdm_use_hash_algo), hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, hash_data, libspdm_get_hash_size ( g_libspdm_use_hash_algo), Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x12: /*correct CHALLENGE_AUTH message*/
    case 0x13: /*correct CHALLENGE_AUTH message*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                         *Ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        libspdm_zero_mem (Ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_write_uint16(Ptr, 0);
        Ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x14:
    {
        static uint16_t error_code = LIBSPDM_ERROR_CODE_RESERVED_00;

        spdm_error_response_t *spdm_response;
        size_t spdm_response_size;
        size_t transport_header_size;

        if(error_code <= 0xff) {
            spdm_response_size = sizeof(spdm_error_response_t);
            transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
            spdm_response = (void *)((uint8_t *)*response + transport_header_size);

            spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
            spdm_response->header.request_response_code = SPDM_ERROR;
            spdm_response->header.param1 = (uint8_t) error_code;
            spdm_response->header.param2 = 0;

            libspdm_transport_test_encode_message (spdm_context, NULL, false, false,
                                                   spdm_response_size, spdm_response,
                                                   response_size, response);
        }

        error_code++;
        if(error_code == SPDM_ERROR_CODE_BUSY) { /*busy is treated in cases 5 and 6*/
            error_code = SPDM_ERROR_CODE_UNEXPECTED_REQUEST;
        }
        /* skip some reserved error codes (0d to 3e) */
        if(error_code == LIBSPDM_ERROR_CODE_RESERVED_0D) {
            error_code = LIBSPDM_ERROR_CODE_RESERVED_3F;
        }
        /* skip response not ready, request resync, and some reserved codes (44 to fc) */
        if(error_code == SPDM_ERROR_CODE_RESPONSE_NOT_READY) {
            error_code = LIBSPDM_ERROR_CODE_RESERVED_FD;
        }
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x15: /*correct CHALLENGE_AUTH message with multiple slot numbers */
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                       *ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = 0x71; /*multiple slot numbers */
        ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          ptr);
        free(data);
        ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, ptr, &sig_size);
        ptr += sig_size;
        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x16: { /*correct CHALLENGE_AUTH message*/
        spdm_challenge_auth_response_t *spdm_response;
        void *data;
        size_t data_size;
        uint8_t *ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t *)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t *)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t *)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t *)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code =SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        ptr = (void *)(spdm_response + 1);
        libspdm_hash_all(g_libspdm_use_hash_algo,
                         ((libspdm_context_t *)spdm_context)
                         ->local_context.local_cert_chain_provision[0],
                         ((libspdm_context_t *)spdm_context)
                         ->local_context.local_cert_chain_provision_size[0],
                         ptr);
        free(data);
        ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
        libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (ptr, spdm_get_hash_size (g_libspdm_use_hash_algo));
         * ptr += spdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) - m_libspdm_local_buffer_size,
                         spdm_response, (size_t)ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "m_libspdm_local_buffer (0x%zx):\n",
                       m_libspdm_local_buffer_size));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                         m_libspdm_local_buffer_size, hash_data);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "HashDataSize (0x%x):\n",
                       libspdm_get_hash_size(g_libspdm_use_hash_algo)));
        libspdm_dump_hex(hash_data, libspdm_get_hash_size(g_libspdm_use_hash_algo));
        sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer, m_libspdm_local_buffer_size,
                ptr, &sig_size);
        ptr += sig_size;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x17: { /*correct CHALLENGE_AUTH message*/
        spdm_challenge_auth_response_t *spdm_response;
        void *data;
        size_t data_size;
        uint8_t *ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;
        static uint8_t slot_id = 0;

        if (slot_id == 0) {
            if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                                 g_libspdm_use_asym_algo, &data,
                                                                 &data_size, NULL, NULL)) {
                assert_true(false);
                return LIBSPDM_STATUS_RECEIVE_FAIL;
            }
        } else {
            if (!libspdm_read_responder_public_certificate_chain_per_slot(1,
                                                                          g_libspdm_use_hash_algo,
                                                                          g_libspdm_use_asym_algo, &data,
                                                                          &data_size, NULL, NULL)) {
                assert_true(false);
                return LIBSPDM_STATUS_RECEIVE_FAIL;
            }
        }
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision_size[slot_id] = data_size;
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision[slot_id] = data;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = slot_id & 0xF;
        spdm_response->header.param2 = (1 << slot_id);
        ptr = (void *)(spdm_response + 1);
        libspdm_hash_all(
            g_libspdm_use_hash_algo,
            ((libspdm_context_t *)spdm_context)
            ->local_context.local_cert_chain_provision[slot_id],
            ((libspdm_context_t *)spdm_context)
            ->local_context
            .local_cert_chain_provision_size[slot_id],
            ptr);
        free(data);
        ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
        libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response, (size_t)ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "m_libspdm_local_buffer_size (0x%zx):\n",
                       m_libspdm_local_buffer_size));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                         m_libspdm_local_buffer_size, hash_data);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "HashDataSize (0x%x):\n",
                       libspdm_get_hash_size(g_libspdm_use_hash_algo)));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer, m_libspdm_local_buffer_size,
                ptr, &sig_size);
        ptr += sig_size;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
        slot_id++;
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x18: { /* correct CHALLENGE_AUTH message using slot 0xFF */
        spdm_challenge_auth_response_t *spdm_response;
        void *data;
        size_t data_size;
        uint8_t *ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_key(g_libspdm_use_asym_algo, &data, &data_size)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_public_key_provision_size = data_size;
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_public_key_provision = data;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0x0F;
        spdm_response->header.param2 = 0;
        ptr = (void *)(spdm_response + 1);
        libspdm_hash_all(
            g_libspdm_use_hash_algo,
            ((libspdm_context_t *)spdm_context)
            ->local_context.local_public_key_provision,
            ((libspdm_context_t *)spdm_context)
            ->local_context
            .local_public_key_provision_size,
            ptr);
        free(data);
        ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
        libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response, (size_t)ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "m_libspdm_local_buffer_size (0x%zx):\n",
                       m_libspdm_local_buffer_size));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                         m_libspdm_local_buffer_size, hash_data);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "HashDataSize (0x%x):\n",
                       libspdm_get_hash_size(g_libspdm_use_hash_algo)));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer, m_libspdm_local_buffer_size,
                ptr, &sig_size);
        ptr += sig_size;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x19: /*CHALLENGE_AUTH message contains opaque_length greater than the maximum allowed*/
    {
        spdm_challenge_auth_response_t  *spdm_response;
        void                          *data;
        size_t data_size;
        uint8_t                         *Ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint16_t opaque_length;
        opaque_length = SPDM_MAX_OPAQUE_DATA_SIZE + 1;  /*opaque_length greater than the maximum allowed*/

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) +
                             opaque_length +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        /* libspdm_zero_mem (Ptr, libspdm_get_hash_size (g_libspdm_use_hash_algo));
         * Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);*/
        libspdm_write_uint16(Ptr, opaque_length);
        Ptr += sizeof(uint16_t);
        libspdm_set_mem(Ptr, opaque_length, 255);
        Ptr += opaque_length;
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        libspdm_hash_all (g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                          m_libspdm_local_buffer_size, hash_data);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;

    case 0x1A:
    {
        spdm_challenge_auth_response_t  *spdm_response;
        spdm_general_opaque_data_table_header_t
        *spdm_general_opaque_data_table_header;
        opaque_element_table_header_t
        *opaque_element_table_header;
        void *data;
        size_t data_size;
        uint8_t *Ptr;
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint8_t element_num;
        uint8_t element_index;
        size_t current_element_len;
        uint16_t opaque_element_data_len;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[0] =
            data_size;
        ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_asym_algo =
            g_libspdm_use_asym_algo;
        ((libspdm_context_t*)spdm_context)->connection_info.algorithm.base_hash_algo =
            g_libspdm_use_hash_algo;


        spdm_general_opaque_data_table_header = (void *)m_libspdm_opaque_data;
        spdm_general_opaque_data_table_header->total_elements = 4;
        opaque_element_table_header = (void *)(spdm_general_opaque_data_table_header + 1);

        element_num = spdm_general_opaque_data_table_header->total_elements;
        m_libspdm_opaque_data_size = sizeof(spdm_general_opaque_data_table_header_t);

        for (element_index = 0; element_index < element_num; element_index++) {
            opaque_element_table_header->id = SPDM_REGISTRY_ID_MAX;
            opaque_element_table_header->vendor_len = 0;
            opaque_element_data_len = (uint16_t)strlen("libspdm");

            Ptr = (void *)(opaque_element_table_header + 1);
            Ptr += opaque_element_table_header->vendor_len;

            libspdm_copy_mem((uint16_t *)Ptr,
                             sizeof(opaque_element_data_len),
                             &opaque_element_data_len,
                             sizeof(opaque_element_data_len));

            libspdm_copy_mem(Ptr + sizeof(opaque_element_data_len),
                             SPDM_MAX_OPAQUE_DATA_SIZE -
                             sizeof(opaque_element_table_header_t), "libspdm",
                             strlen("libspdm"));

            current_element_len = sizeof(opaque_element_table_header_t) +
                                  opaque_element_table_header->vendor_len +
                                  sizeof(opaque_element_data_len) +
                                  opaque_element_data_len;
            current_element_len = (current_element_len + 3) & ~3;

            /*move to next element*/
            opaque_element_table_header =
                (opaque_element_table_header_t *)
                ((uint8_t *)opaque_element_table_header + current_element_len);

            m_libspdm_opaque_data_size += current_element_len;
        }

        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size (g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE +
                             0 +
                             sizeof(uint16_t) + m_libspdm_opaque_data_size +
                             libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        Ptr = (void *)(spdm_response + 1);
        libspdm_hash_all (g_libspdm_use_hash_algo,
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision[
                              0],
                          ((libspdm_context_t*)spdm_context)->local_context.local_cert_chain_provision_size[
                              0],
                          Ptr);
        free(data);
        Ptr += libspdm_get_hash_size (g_libspdm_use_hash_algo);
        libspdm_get_random_number (SPDM_NONCE_SIZE, Ptr);
        Ptr += SPDM_NONCE_SIZE;
        libspdm_write_uint16(Ptr, (uint16_t)m_libspdm_opaque_data_size);
        Ptr += sizeof(uint16_t);
        libspdm_copy_mem(Ptr, (size_t)(*response) + *response_size - (size_t)Ptr,
                         m_libspdm_opaque_data,
                         m_libspdm_opaque_data_size);
        Ptr += m_libspdm_opaque_data_size;

        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response,
                         (size_t)Ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)Ptr - (size_t)spdm_response);
        sig_size = libspdm_get_asym_signature_size (g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer,
                m_libspdm_local_buffer_size, Ptr, &sig_size);
        Ptr += sig_size;

        libspdm_transport_test_encode_message (spdm_context, NULL, false, false, spdm_response_size,
                                               spdm_response, response_size, response);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x1B: {
        spdm_challenge_auth_response_t *spdm_response;
        void *data;
        size_t data_size;
        uint8_t *ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint8_t slot_id = 0;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision_size[0] = data_size;
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size(g_libspdm_use_asym_algo) +
                             SPDM_REQ_CONTEXT_SIZE;
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = slot_id;
        spdm_response->header.param2 = (1 << slot_id);
        ptr = (void *)(spdm_response + 1);
        libspdm_hash_all(
            g_libspdm_use_hash_algo,
            ((libspdm_context_t *)spdm_context)
            ->local_context.local_cert_chain_provision[slot_id],
            ((libspdm_context_t *)spdm_context)
            ->local_context
            .local_cert_chain_provision_size[slot_id],
            ptr);
        free(data);
        ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
        libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_copy_mem(ptr, SPDM_REQ_CONTEXT_SIZE, m_requester_context, SPDM_REQ_CONTEXT_SIZE);
        ptr += SPDM_REQ_CONTEXT_SIZE;
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response, (size_t)ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "m_libspdm_local_buffer_size (0x%zx):\n",
                       m_libspdm_local_buffer_size));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                         m_libspdm_local_buffer_size, hash_data);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "HashDataSize (0x%x):\n",
                       libspdm_get_hash_size(g_libspdm_use_hash_algo)));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer, m_libspdm_local_buffer_size,
                ptr, &sig_size);
        ptr += sig_size;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x1C: {
        spdm_challenge_auth_response_t *spdm_response;
        void *data;
        size_t data_size;
        uint8_t *ptr;
        uint8_t hash_data[LIBSPDM_MAX_HASH_SIZE];
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;
        uint8_t slot_id = 0;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision_size[0] = data_size;
        ((libspdm_context_t *)spdm_context)
        ->local_context.local_cert_chain_provision[0] = data;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
        ((libspdm_context_t *)spdm_context)
        ->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE + 0 + sizeof(uint16_t) + 0 +
                             libspdm_get_asym_signature_size(g_libspdm_use_asym_algo) +
                             SPDM_REQ_CONTEXT_SIZE;
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_13;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = slot_id;
        spdm_response->header.param2 = (1 << slot_id);
        ptr = (void *)(spdm_response + 1);
        libspdm_hash_all(
            g_libspdm_use_hash_algo,
            ((libspdm_context_t *)spdm_context)
            ->local_context.local_cert_chain_provision[slot_id],
            ((libspdm_context_t *)spdm_context)
            ->local_context
            .local_cert_chain_provision_size[slot_id],
            ptr);
        free(data);
        ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
        libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_get_random_number(SPDM_REQ_CONTEXT_SIZE,ptr);
        ptr += SPDM_REQ_CONTEXT_SIZE;

        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) -
                         (&m_libspdm_local_buffer[m_libspdm_local_buffer_size] -
                          m_libspdm_local_buffer),
                         spdm_response, (size_t)ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "m_libspdm_local_buffer_size (0x%zx):\n",
                       m_libspdm_local_buffer_size));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        libspdm_hash_all(g_libspdm_use_hash_algo, m_libspdm_local_buffer,
                         m_libspdm_local_buffer_size, hash_data);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "HashDataSize (0x%x):\n",
                       libspdm_get_hash_size(g_libspdm_use_hash_algo)));
        libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
        sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer, m_libspdm_local_buffer_size,
                ptr, &sig_size);
        ptr += sig_size;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x1D:
    case 0x1E:
    case 0x1F: { /*CHALLENGE_AUTH signed over the M1 that m1_includes_vca describes*/
        spdm_challenge_auth_response_t *spdm_response;
        void *data;
        size_t data_size;
        uint8_t *ptr;
        size_t sig_size;
        size_t spdm_response_size;
        size_t transport_header_size;

        if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                             g_libspdm_use_asym_algo, &data,
                                                             &data_size, NULL, NULL)) {
            assert_true(false);
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        spdm_response_size = sizeof(spdm_challenge_auth_response_t) +
                             libspdm_get_hash_size(g_libspdm_use_hash_algo) +
                             SPDM_NONCE_SIZE + sizeof(uint16_t) +
                             libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        transport_header_size = LIBSPDM_TEST_TRANSPORT_HEADER_SIZE;
        spdm_response = (void *)((uint8_t *)*response + transport_header_size);

        spdm_response->header.spdm_version = (spdm_test_context->case_id == 0x1E) ?
                                             SPDM_MESSAGE_VERSION_12 : SPDM_MESSAGE_VERSION_11;
        spdm_response->header.request_response_code = SPDM_CHALLENGE_AUTH;
        spdm_response->header.param1 = 0;
        spdm_response->header.param2 = (1 << 0);
        ptr = (void *)(spdm_response + 1);
        libspdm_hash_all(g_libspdm_use_hash_algo, data, data_size, ptr);
        free(data);
        ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);
        libspdm_get_random_number(SPDM_NONCE_SIZE, ptr);
        ptr += SPDM_NONCE_SIZE;
        libspdm_write_uint16(ptr, 0);
        ptr += sizeof(uint16_t);
        libspdm_copy_mem(&m_libspdm_local_buffer[m_libspdm_local_buffer_size],
                         sizeof(m_libspdm_local_buffer) - m_libspdm_local_buffer_size,
                         spdm_response, (size_t)ptr - (size_t)spdm_response);
        m_libspdm_local_buffer_size += ((size_t)ptr - (size_t)spdm_response);
        sig_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
        libspdm_responder_data_sign(
            spdm_context,
            spdm_response->header.spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT,
                0, SPDM_CHALLENGE_AUTH,
                g_libspdm_use_asym_algo, g_libspdm_use_pqc_asym_algo, g_libspdm_use_hash_algo,
                false, m_libspdm_local_buffer, m_libspdm_local_buffer_size,
                ptr, &sig_size);
        ptr += sig_size;
        m_libspdm_challenge_auth_count++;

        libspdm_transport_test_encode_message(spdm_context, NULL, false,
                                              false, spdm_response_size,
                                              spdm_response, response_size,
                                              response);
    }
        return LIBSPDM_STATUS_SUCCESS;
    case 0x20:
    case 0x21:
        return receive_basic_mut_auth_message(spdm_context, response_size, response);
    default:
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    }
}

/**
 * Test 1: when no CHALLENGE_AUTH message is received, and the client returns a
 * device error.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR.
 **/
static void req_challenge_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SEND_FAIL);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_c.buffer_size, 0);
#endif
    free(data);
}

/**
 * Test 2: the requester is setup correctly to send a CHALLENGE message:
 * - it has flags indicating that the previous messages were sent
 * (GET_CAPABILITIES, NEGOTIATE_ALGORITHMS, and GET_DIGESTS).
 * - it received the CAPABILITIES message, allowing the use of hash and digital
 * signature algorithms, and the use of challenges.
 * - it has the responder's certificate chain.
 * The CHALLENGE message requests usage of the first certificate in the chain
 * (param1=0) and do not request measurements (param2=0).
 * The received CHALLENGE_AUTH message correctly responds to the challenge, with
 * no opaque data and a signature on the sent nonce.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case2(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    #if LIBSPDM_ENABLE_MSG_LOG
    size_t msg_log_size;
    size_t response_size;
    const spdm_message_header_t *logged_response;
    #endif /* LIBSPDM_ENABLE_MSG_LOG */
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    #if LIBSPDM_ENABLE_MSG_LOG
    libspdm_init_msg_log(spdm_context, m_msg_log_buffer, sizeof(m_msg_log_buffer));
    libspdm_set_msg_log_mode(spdm_context, LIBSPDM_MSG_LOG_MODE_ENABLE);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    #if LIBSPDM_ENABLE_MSG_LOG
    /* The request is logged when it is sent and the response when it is validated, so the log
     * holds the request followed by the SPDM_CHALLENGE_AUTH response. */
    msg_log_size = libspdm_get_msg_log_size(spdm_context);
    response_size = sizeof(spdm_challenge_auth_response_t) +
                    libspdm_get_hash_size(g_libspdm_use_hash_algo) + SPDM_NONCE_SIZE +
                    sizeof(uint16_t) + libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    assert_int_equal(libspdm_get_msg_log_status(spdm_context), 0);
    assert_true(msg_log_size > response_size);
    logged_response =
        (const spdm_message_header_t *)(m_msg_log_buffer + msg_log_size - response_size);
    assert_int_equal(logged_response->request_response_code, SPDM_CHALLENGE_AUTH);
    #endif /* LIBSPDM_ENABLE_MSG_LOG */


    /* Completion of CHALLENGE sets M1/M2 to null. */
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_c.buffer_size, 0);
#else
    assert_null(spdm_context->transcript.digest_context_m1m2);
#endif
    free(data);
#else
    skip();
#endif
}

/**
 * Test 3: the requester is not setup correctly to send a CHALLENGE message:
 * - it has *no* flags indicating that the previous messages were sent
 * (GET_CAPABILITIES, NEGOTIATE_ALGORITHMS, GET_DIGESTS); but
 * - it received the CAPABILITIES message, allowing the use of hash and digital
 * signature algorithms, and the use of challenges.
 * - it has the responder's certificate chain.
 * The CHALLENGE message requests usage of the first certificate in the chain
 * (param1=0) and do not request measurements (param2=0).
 * The received CHALLENGE_AUTH message correctly responds to the challenge, with
 * no opaque data and a signature on the sent nonce.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR, and the "C"
 * transcript buffer is not set.
 **/
static void req_challenge_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NOT_STARTED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_c.buffer_size, 0);
#endif
    free(data);
}

/**
 * Test 4: the requester is setup correctly (see Test 2), but receives an ERROR
 * message indicating InvalidParameters.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR, and the "C"
 * transcript buffer is reset.
 **/
static void req_challenge_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_ERROR_PEER);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_c.buffer_size, 0);
#endif
    free(data);
}

/**
 * Test 5: the requester is setup correctly (see Test 2), but receives an ERROR
 * message indicating the Busy status of the responder.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR, and the "C"
 * transcript buffer is reset.
 **/
static void req_challenge_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_BUSY_PEER);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_c.buffer_size, 0);
#endif
    free(data);
}

/**
 * Test 6: the requester is setup correctly (see Test 2), but, on the first try,
 * receiving a Busy ERROR message, and on retry, receiving a correct CHALLENGE_AUTH
 * message to the challenge, with no opaque data and a signature on the sent nonce.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case6(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->retry_times = 3;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    free(data);
#else
    skip();
#endif
}

/**
 * Test 7: the requester is setup correctly (see Test 2), but receives an ERROR
 * message indicating the RequestResynch status of the responder.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR, the "C"
 * transcript buffer is reset, and the communication is reset to expect a new
 * GET_VERSION message.
 **/
static void req_challenge_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_RESYNCH_PEER);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NOT_STARTED);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_c.buffer_size, 0);
#endif
    free(data);
}

/**
 * Test 8: the requester is setup correctly (see Test 2), but receives an ERROR
 * message indicating the ResponseNotReady status of the responder.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR, and the "C"
 * buffer stores nothing.
 **/
static void req_challenge_case8(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));

    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_NOT_READY_PEER);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal (spdm_context->transcript.message_c.buffer_size, 0);
#endif
    free(data);
}

/**
 * Test 9: the requester is setup correctly (see Test 2), but, on the first try,
 * receiving a ResponseNotReady ERROR message, and on retry, receiving a correct
 * CHALLENGE_AUTH message to the challenge, with no opaque data and a signature
 * on the sent nonce.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case9(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    if (LIBSPDM_RESPOND_IF_READY_SUPPORT) {
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    } else {
        assert_int_equal(status, LIBSPDM_STATUS_NOT_READY_PEER);
    }
    free(data);
#else
    skip();
#endif
}

/**
 * Test 10: the requester is not setup correctly to send a CHALLENGE message.
 * Specifically, it has *not* received the capability for challenge, although it
 * has received capability for executing both hash and signature algorithms.
 * The remaining setup and message exchange were executed correctly (see Test 2).
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR, and the "C"
 * transcript buffer is not set.
 **/
static void req_challenge_case10(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    /* spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;*/
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge (spdm_context, NULL, 0,
                                SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                measurement_hash, NULL);
    assert_int_equal (status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal (spdm_context->transcript.message_c.buffer_size, 0);
#endif
    free(data);
}

/**
 * Test 11: the requester is setup correctly (see Test 2), but receives a malformed
 * response message, smaller then a standard SPDM message header.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR,.
 **/
static void req_challenge_case11(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge (spdm_context, NULL, 0,
                                SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                measurement_hash, NULL);
    assert_int_equal (status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    free(data);
}

/**
 * Test 12: the requester is setup correctly (see Test 2), but receives a malformed
 * response message, with version (1.0) different from the request (1.1).
 * The remaining message data is as a correct CHALLENGE_AUTH message.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR.
 **/
static void req_challenge_case12(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge (spdm_context, NULL, 0,
                                SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                measurement_hash, NULL);
    assert_int_equal (status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    free(data);
}

/**
 * Test 13: the requester is setup correctly (see Test 2), but receives a malformed
 * response message, with wrong request_response_code (CHALLENGE 0x83 instead of
 * CHALLENGE_AUTH 0x03).
 * The remaining message data is as a correct CHALLENGE_AUTH message.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR.
 **/
static void req_challenge_case13(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xD;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge (spdm_context, NULL, 0,
                                SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                measurement_hash, NULL);
    assert_int_equal (status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    free(data);
}

/**
 * Test 14: the requester is setup correctly (see Test 2), but receives a malformed
 * response message, with a slot number different from the requested.
 * The remaining message data is as a correct CHALLENGE_AUTH message.
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR.
 **/
static void req_challenge_case14(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xE;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge (spdm_context, NULL, 0,
                                SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                measurement_hash, NULL);
    assert_int_equal (status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    free(data);
}

/**
 * Test 15: free to be populated by test.
 **/
static void req_challenge_case15(void **state) {
}

/**
 * Test 16: the requester is setup correctly to send a CHALLENGE message:
 * - it has flags indicating that the previous messages were sent
 * (GET_CAPABILITIES, NEGOTIATE_ALGORITHMS, and GET_DIGESTS).
 * - it received the CAPABILITIES message, allowing the use of hash and digital
 * signature algorithms, and the use of challenges.
 * - it has the responder's certificate chain.
 * The CHALLENGE message requests usage of the first certificate in the chain
 * (param1=0) and do not request measurements (param2=0).
 * The received CHALLENGE_AUTH message correctly responds to the challenge, opaque
 * data with bytes from the string "libspdm", and a signature on the sent nonce.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case16(void **state) {
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;
    uint8_t opaque_data[SPDM_MAX_OPAQUE_DATA_SIZE];
    size_t opaque_data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x10;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    /* The buffer is exactly the size of the OpaqueData. */
    opaque_data_size = strlen("libspdm");

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge_ex (spdm_context, NULL, 0,
                                   SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                   measurement_hash, NULL, NULL, NULL, NULL,
                                   opaque_data, &opaque_data_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(opaque_data_size, strlen("libspdm"));
    assert_memory_equal(opaque_data, "libspdm", opaque_data_size);
    free(data);
#else
    skip();
#endif
}

/**
 * Test 17: the requester is setup correctly to send a CHALLENGE message:
 * - it has flags indicating that the previous messages were sent
 * (GET_CAPABILITIES, NEGOTIATE_ALGORITHMS, and GET_DIGESTS).
 * - it received the CAPABILITIES message, allowing the use of hash and digital
 * signature algorithms, and the use of challenges.
 * - it has the responder's certificate chain.
 * The CHALLENGE message requests usage of the first certificate in the chain
 * (param1=0) and do not request measurements (param2=0).
 * The received CHALLENGE_AUTH message correctly responds to the challenge,
 * but with an invalid signature.
 * Expected behavior: client returns a status of RETURN_SECURITY_VIOLATION.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case17(void **state) {
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x11;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge (spdm_context, NULL, 0,
                                SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                measurement_hash, NULL);
    assert_int_equal (status, LIBSPDM_STATUS_VERIF_FAIL);
    free(data);
#else
    skip();
#endif
}

/**
 * Test 18: the requester is setup correctly to send a CHALLENGE message:
 * - it has flags indicating that the previous messages were sent
 * (GET_CAPABILITIES, NEGOTIATE_ALGORITHMS, and GET_DIGESTS).
 * - it received the CAPABILITIES message, allowing the use of hash and digital
 * signature algorithms, the use of challenges, and of measurements.
 * - it has the responder's certificate chain.
 * The CHALLENGE message requests usage of the first certificate in the chain
 * (param1=0) and request TCB measurements (param2=1).
 * The received CHALLENGE_AUTH message correctly responds to the challenge, with
 * no opaque data and a signature on the sent nonce.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case18(void **state) {
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x12;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP; /*additional measurement capability*/
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge (spdm_context, NULL, 0,
                                SPDM_CHALLENGE_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH,
                                measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    free(data);
#else
    skip();
#endif
}

/**
 * Test 19: the requester is setup correctly to send a CHALLENGE message:
 * - it has flags indicating that the previous messages were sent
 * (GET_CAPABILITIES, NEGOTIATE_ALGORITHMS, and GET_DIGESTS).
 * - it received the CAPABILITIES message, allowing the use of hash and digital
 * signature algorithms, the use of challenges, and of measurements.
 * - it has the responder's certificate chain.
 * The CHALLENGE message requests usage of the first certificate in the chain
 * (param1=0) and request TCB measurements (param2=1).
 * The received CHALLENGE_AUTH message correctly responds to the challenge, with
 * no opaque data and a signature on the sent nonce.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case19(void **state) {
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x13;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP; /*additional measurement capability*/
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge (spdm_context, NULL, 0,
                                SPDM_CHALLENGE_REQUEST_ALL_MEASUREMENTS_HASH,
                                measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    free(data);
#else
    skip();
#endif
}

/**
 * Test 20: receiving an unexpected ERROR message from the responder.
 * There are tests for all named codes, including some reserved ones
 * (namely, 0x00, 0x0b, 0x0c, 0x3f, 0xfd, 0xfe).
 * However, for having specific test cases, it is excluded from this case:
 * Busy (0x03), ResponseNotReady (0x42), and RequestResync (0x43).
 * Expected behavior: client returns a status of RETURN_DEVICE_ERROR.
 **/
static void req_challenge_case20(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;
    uint16_t error_code;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x14;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    error_code = LIBSPDM_ERROR_CODE_RESERVED_00;
    while(error_code <= 0xff) {
        spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
        libspdm_reset_message_a(spdm_context);
        libspdm_reset_message_b(spdm_context);
        libspdm_reset_message_c(spdm_context);

        libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
        status = libspdm_challenge (spdm_context, NULL, 0,
                                    SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                    measurement_hash, NULL);
        LIBSPDM_ASSERT_INT_EQUAL_CASE (status, LIBSPDM_STATUS_ERROR_PEER, error_code);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
        /* assert_int_equal (spdm_context->transcript.message_c.buffer_size, 0);*/
        LIBSPDM_ASSERT_INT_EQUAL_CASE (spdm_context->transcript.message_c.buffer_size, 0,
                                       error_code);
#endif

        error_code++;
        if(error_code == SPDM_ERROR_CODE_BUSY) { /*busy is treated in cases 5 and 6*/
            error_code = SPDM_ERROR_CODE_UNEXPECTED_REQUEST;
        }
        /* skip some reserved error codes (0d to 3e) */
        if(error_code == LIBSPDM_ERROR_CODE_RESERVED_0D) {
            error_code = LIBSPDM_ERROR_CODE_RESERVED_3F;
        }
        /* skip response not ready, request resync, and some reserved codes (44 to fc) */
        if(error_code == SPDM_ERROR_CODE_RESPONSE_NOT_READY) {
            error_code = LIBSPDM_ERROR_CODE_RESERVED_FD;
        }
    }

    free(data);
}

/**
 * Test 21: test correct CHALLENGE_AUTH message with multiple slot numbers
 * Expected behavior: success and slot_id is included in slot_mask.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case21(void **state) {
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;
    uint8_t slot_id;
    uint8_t slot_mask;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x15;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));

    slot_id = 0;
    status = libspdm_challenge (spdm_context, NULL, slot_id,
                                SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                measurement_hash, &slot_mask);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(1<<slot_id, slot_mask & (1<<slot_id));
    free(data);
#else
    skip();
#endif
}

/**
 * Test 22: a request message is successfully sent and a response message is successfully received.
 * Buffer C already has arbitrary data.
 * Expected Behavior: requester returns the status LIBSPDM_STATUS_SUCCESS and a CHALLENGE_AUTH message is
 * received, buffer C appends the exchanged CHALLENGE and CHALLENGE_AUTH messages.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case22(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    uint8_t vca[10];
#endif

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x16;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    /*filling all buffers with arbitrary data*/
    libspdm_set_mem(vca, sizeof(vca), (uint8_t) 0xFF);
    libspdm_append_message_a(spdm_context, vca, sizeof(vca));
    libspdm_set_mem(spdm_context->transcript.message_b.buffer, 8, (uint8_t) 0xEE);
    spdm_context->transcript.message_b.buffer_size = 8;
    libspdm_set_mem(spdm_context->transcript.message_c.buffer, 12, (uint8_t) 0xDD);
    spdm_context->transcript.message_c.buffer_size = 12;
#endif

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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "m_libspdm_local_buffer (0x%zx):\n",
                   m_libspdm_local_buffer_size));
    libspdm_dump_hex(m_libspdm_local_buffer, m_libspdm_local_buffer_size);
#endif
    free(data);
#else
    skip();
#endif
}

/**
 * Test 23: GetCert (Slot 0), GetCert (Slot 1), then Challenge (Slot 0), (Slot1):
 * - it has flags indicating that the previous messages were sent
 * (GET_CAPABILITIES, NEGOTIATE_ALGORITHMS, and GET_DIGESTS).
 * - it received the CAPABILITIES message, allowing the use of hash and digital
 * signature algorithms, and the use of challenges.
 * - it has the responder's certificate chain.
 * The CHALLENGE message requests usage of the first certificate in the chain
 * (param1=0) and do not request measurements (param2=0).
 * The received CHALLENGE_AUTH message correctly responds to the challenge, with
 * no opaque data and a signature on the sent nonce.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case23(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    void *data1;
    size_t data_size;
    size_t data1_size;
    void *hash;
    void *hash1;
    size_t hash_size;
    size_t hash1_size;
    uint8_t slot_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x17;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;

    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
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
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    if (!libspdm_read_responder_public_certificate_chain_per_slot(
            1,
            g_libspdm_use_hash_algo,
            g_libspdm_use_asym_algo, &data1,
            &data1_size, &hash1, &hash1_size)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[1].buffer_size = data1_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[1].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[1].buffer),
                     data1, data1_size);
#else
    libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        data1, data1_size,
        spdm_context->connection_info.peer_used_cert_chain[1].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[1].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 1);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data1, data1_size,
        &spdm_context->connection_info.peer_used_cert_chain[1].leaf_cert_public_key);
#endif

    for (slot_id = 0; slot_id < 2; slot_id++) {
        libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
        status = libspdm_challenge(
            spdm_context, NULL, slot_id,
            SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
            measurement_hash, NULL);
        assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    }
    free(data);
    free(data1);
#else
    skip();
#endif
}

/**
 * Test 24: Challenge using provisioned public key (slot_id 0xFF)
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 **/
static void req_challenge_case24(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x18;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PUB_KEY_ID_CAP;
    if (!libspdm_read_responder_public_key(g_libspdm_use_asym_algo, &data, &data_size)) {
        assert_true(false);
        return;
    }
    spdm_context->local_context.peer_public_key_provision = data;
    spdm_context->local_context.peer_public_key_provision_size = data_size;

    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_11 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(
        spdm_context, NULL, 0xFF,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    free(data);
}

/**
 * Test 25: Error case, CHALLENGE_AUTH message contains opaque_length greater than the maximum allowed.
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_FIELD return code.
 **/
static void req_challenge_case25(void **state) {
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x19;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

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

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge (spdm_context, NULL, 0,
                                SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    free(data);
}

/**
 * Test 26: the requester is setup correctly to send a CHALLENGE message:
 * - it has flags indicating that the previous messages were sent
 * The received CHALLENGE_AUTH message correctly responds to the challenge, opaque
 * data with bytes from the string "libspdm", and a signature on the sent nonce.
 * Expected behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case26(void **state) {
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t    *spdm_test_context;
    libspdm_context_t  *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void                 *data;
    size_t data_size;
    void                 *hash;
    size_t hash_size;
    uint8_t opaque_data[SPDM_MAX_OPAQUE_DATA_SIZE];
    size_t opaque_data_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1A;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif
    spdm_context->connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    opaque_data_size = sizeof(opaque_data);

    libspdm_zero_mem (measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge_ex (spdm_context, NULL, 0,
                                   SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                                   measurement_hash, NULL, NULL, NULL, NULL,
                                   opaque_data, &opaque_data_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(opaque_data_size, m_libspdm_opaque_data_size);
    assert_memory_equal(opaque_data, m_libspdm_opaque_data, opaque_data_size);
    free(data);
#else
    skip();
#endif
}

/**
 * Test 27: Successful case , With the correct challenge context field
 * Expected Behavior: client returns a status of LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case27(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1B;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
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
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif

    libspdm_set_mem(m_requester_context, SPDM_REQ_CONTEXT_SIZE, 0xAA);

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));

    status = libspdm_challenge_ex2(
        spdm_context, NULL, 0, m_requester_context,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL, NULL, NULL, NULL, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    assert_int_equal(spdm_context->transcript.message_c.buffer_size, 0);
#else
    assert_null(spdm_context->transcript.digest_context_m1m2);
#endif
    free(data);
#else
    skip();
#endif
}

/**
 * Test 28: Error case , challenge context fields are inconsistent
 * Expected Behavior: get a LIBSPDM_STATUS_INVALID_MSG_FIELD return code
 **/
static void req_challenge_case28(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *data;
    size_t data_size;
    void *hash;
    size_t hash_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1C;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->connection_info.capability.flags |= SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, &hash, &hash_size)) {
        assert(false);
    }
    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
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

    libspdm_set_mem(m_requester_context, SPDM_REQ_CONTEXT_SIZE, 0xAA);

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));

    status = libspdm_challenge_ex2(
        spdm_context, NULL, 0, m_requester_context,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL, NULL, NULL, NULL, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);

    free(data);
}

#if LIBSPDM_CERT_PARSE_SUPPORT
/* Sets up a CHALLENGE to slot 0 after VCA, for cases 29 to 31. */
static void setup_challenge_after_vca(libspdm_context_t *spdm_context, uint8_t spdm_version)
{
    void *data;
    size_t data_size;
    uint8_t vca[16];

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.version =
        (spdm_version_number_t)(spdm_version << SPDM_VERSION_NUMBER_SHIFT_BIT);
    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(spdm_context->connection_info.algorithm.base_hash_algo, data, data_size,
                     spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif
    free(data);

    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    libspdm_set_mem(vca, sizeof(vca), 0xA5);
    libspdm_append_message_a(spdm_context, vca, sizeof(vca));
    m_libspdm_challenge_auth_count = 0;
}
#endif /* LIBSPDM_CERT_PARSE_SUPPORT */

/**
 * Test 29: with SPDM 1.1, a CHALLENGE completes after VCA, which sets M1/M2 to null, and the
 * Requester then sends a second CHALLENGE. VCA is part of M1/M2 only if it was sent after M1/M2
 * was last set to null, so the Responder signs the second CHALLENGE_AUTH over CHALLENGE and
 * CHALLENGE_AUTH alone.
 * Expected behavior: the second CHALLENGE returns LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case29(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1D;
    setup_challenge_after_vca(spdm_context, SPDM_MESSAGE_VERSION_11);

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(spdm_context, NULL, 0,
                               SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                               measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_challenge(spdm_context, NULL, 0,
                               SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                               measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
#else
    skip();
#endif
}

/**
 * Test 30: with SPDM 1.2, a CHALLENGE completes after VCA, and the Requester then sends a second
 * CHALLENGE. In SPDM 1.2 and later VCA is always part of M1/M2, so the Responder signs the second
 * CHALLENGE_AUTH over VCA, CHALLENGE and CHALLENGE_AUTH.
 * Expected behavior: the second CHALLENGE returns LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case30(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1E;
    setup_challenge_after_vca(spdm_context, SPDM_MESSAGE_VERSION_12);

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(spdm_context, NULL, 0,
                               SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                               measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);

    status = libspdm_challenge(spdm_context, NULL, 0,
                               SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                               measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
#else
    skip();
#endif
}

/**
 * Test 31: with SPDM 1.1, GET_MEASUREMENTS sets M1/M2 to null after VCA, and the Requester then
 * sends CHALLENGE. VCA is part of M1/M2 only if it was sent after M1/M2 was last set to null, so
 * the Responder signs CHALLENGE_AUTH over CHALLENGE and CHALLENGE_AUTH alone.
 * Expected behavior: CHALLENGE returns LIBSPDM_STATUS_SUCCESS.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case31(void **state)
{
#if LIBSPDM_CERT_PARSE_SUPPORT
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1F;
    setup_challenge_after_vca(spdm_context, SPDM_MESSAGE_VERSION_11);
    libspdm_reset_message_buffer_via_request_code(spdm_context, NULL, SPDM_GET_MEASUREMENTS);

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge(spdm_context, NULL, 0,
                               SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
                               measurement_hash, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
#else
    skip();
#endif
}

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_CERT_PARSE_SUPPORT)
/* The Requester's certificate chain in slot 0 in cases 0x20 and 0x21. Its content does not matter,
 * as the Responder does not verify the Requester's responses. */
static uint8_t m_basic_mut_auth_cert_chain[16];

/* Prepares cases 0x20 and 0x21: an SPDM 1.3 connection in which both endpoints support mutual
 * authentication and encapsulated requests, and the Requester can answer GET_DIGESTS,
 * GET_CERTIFICATE and CHALLENGE for slot 0. */
static void setup_basic_mut_auth(libspdm_context_t *spdm_context)
{
    void *data;
    size_t data_size;
    uint8_t slot_id;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHAL_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    if (!libspdm_read_responder_public_certificate_chain(g_libspdm_use_hash_algo,
                                                         g_libspdm_use_asym_algo, &data,
                                                         &data_size, NULL, NULL)) {
        assert_true(false);
        return;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = data_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     data, data_size);
#else
    libspdm_hash_all(spdm_context->connection_info.algorithm.base_hash_algo, data, data_size,
                     spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    libspdm_get_leaf_cert_public_key_from_cert_chain(
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.base_asym_algo,
        data, data_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
#endif
    free(data);

    /* The Requester has a certificate chain in slot 0 only. */
    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        spdm_context->local_context.local_cert_chain_provision[slot_id] = NULL;
        spdm_context->local_context.local_cert_chain_provision_size[slot_id] = 0;
    }
    spdm_context->local_context.local_cert_chain_provision[0] = m_basic_mut_auth_cert_chain;
    spdm_context->local_context.local_cert_chain_provision_size[0] =
        sizeof(m_basic_mut_auth_cert_chain);

    libspdm_reset_message_a(spdm_context);
    libspdm_reset_message_b(spdm_context);
    libspdm_reset_message_c(spdm_context);
    libspdm_set_mem(m_requester_context, SPDM_REQ_CONTEXT_SIZE, 0xAA);
    m_basic_mut_auth_deliver_count = 0;
}

static void clear_basic_mut_auth(libspdm_context_t *spdm_context)
{
    spdm_context->local_context.local_cert_chain_provision[0] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[0] = 0;
    spdm_context->local_context.capability.flags = 0;
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */

/**
 * Test 32: with SPDM 1.3, CHALLENGE_AUTH requests basic mutual authentication, and the Responder
 * then sends GET_DIGESTS, GET_CERTIFICATE twice and CHALLENGE, which the flow allows, before it
 * ends the flow.
 * Expected behavior: the Requester answers each request, and CHALLENGE returns
 * LIBSPDM_STATUS_SUCCESS.
 * Skipped when MUT_AUTH_CAP, ENCAP_CAP, CERT_CAP or CHAL_CAP support is compiled out.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case32(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CHAL_CAP) && \
    (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x20;
    setup_basic_mut_auth(spdm_context);

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge_ex2(
        spdm_context, NULL, 0, m_requester_context,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL, NULL, NULL, NULL, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_basic_mut_auth_deliver_count, 4);
    assert_int_equal(m_basic_mut_auth_delivered_code[0], SPDM_DIGESTS);
    assert_int_equal(m_basic_mut_auth_delivered_code[1], SPDM_CERTIFICATE);
    assert_int_equal(m_basic_mut_auth_delivered_code[2], SPDM_CERTIFICATE);
    assert_int_equal(m_basic_mut_auth_delivered_code[3], SPDM_CHALLENGE_AUTH);

    clear_basic_mut_auth(spdm_context);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */
}

/**
 * Test 33: with SPDM 1.3, CHALLENGE_AUTH requests basic mutual authentication, and the Responder
 * then sends GET_ENDPOINT_INFO, which the flow does not allow.
 * Expected behavior: the Requester answers GET_ENDPOINT_INFO with ERROR(UnexpectedRequest), and
 * CHALLENGE returns LIBSPDM_STATUS_INVALID_MSG_FIELD.
 * Skipped when MUT_AUTH_CAP or ENCAP_CAP support is compiled out.
 * Skipped if LIBSPDM_CERT_PARSE_SUPPORT is disabled, as the case parses a certificate chain.
 **/
static void req_challenge_case33(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    (LIBSPDM_CERT_PARSE_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x21;
    setup_basic_mut_auth(spdm_context);
    /* Outside basic mutual authentication the Requester would answer GET_ENDPOINT_INFO. */
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_EP_INFO_CAP_NO_SIG;

    libspdm_zero_mem(measurement_hash, sizeof(measurement_hash));
    status = libspdm_challenge_ex2(
        spdm_context, NULL, 0, m_requester_context,
        SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH,
        measurement_hash, NULL, NULL, NULL, NULL, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_basic_mut_auth_deliver_count, 1);
    assert_int_equal(m_basic_mut_auth_delivered_code[0], SPDM_ERROR);
    assert_int_equal(m_basic_mut_auth_delivered_param1[0], SPDM_ERROR_CODE_UNEXPECTED_REQUEST);

    clear_basic_mut_auth(spdm_context);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && (..) */
}

int libspdm_req_challenge_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* SendRequest failed*/
        cmocka_unit_test(req_challenge_case1),
        /* Successful response*/
        cmocka_unit_test(req_challenge_case2),
        /* connection_state check failed*/
        cmocka_unit_test(req_challenge_case3),
        /* Error response: SPDM_ERROR_CODE_INVALID_REQUEST*/
        cmocka_unit_test(req_challenge_case4),
        /* Always SPDM_ERROR_CODE_BUSY*/
        cmocka_unit_test(req_challenge_case5),
        /* SPDM_ERROR_CODE_BUSY + Successful response*/
        cmocka_unit_test(req_challenge_case6),
        /* Error response: SPDM_ERROR_CODE_REQUEST_RESYNCH*/
        cmocka_unit_test(req_challenge_case7),
        /* Always SPDM_ERROR_CODE_RESPONSE_NOT_READY*/
        cmocka_unit_test(req_challenge_case8),
        /* SPDM_ERROR_CODE_RESPONSE_NOT_READY + Successful response*/
        cmocka_unit_test(req_challenge_case9),
        /* SpdmCmdReceiveState check failed*/
        cmocka_unit_test(req_challenge_case10),
        /* Successful response + device error*/
        cmocka_unit_test(req_challenge_case11),
        cmocka_unit_test(req_challenge_case12),
        cmocka_unit_test(req_challenge_case13),
        cmocka_unit_test(req_challenge_case14),
        /* Invalid parameter*/
        cmocka_unit_test(req_challenge_case15),
        /* Successful response*/
        cmocka_unit_test(req_challenge_case16),
        /* Signature check failed*/
        cmocka_unit_test(req_challenge_case17),
        /* Successful response*/
        cmocka_unit_test(req_challenge_case18),
        cmocka_unit_test(req_challenge_case19),
        /* Unexpected errors*/
        cmocka_unit_test(req_challenge_case20),
        cmocka_unit_test(req_challenge_case21),
        /* Buffer verification*/
        cmocka_unit_test(req_challenge_case22),
        /* Challeng differenr slot with GetCert*/
        cmocka_unit_test(req_challenge_case23),
        /* Challeng using provisioned public key (slot_id 0xFF) */
        cmocka_unit_test(req_challenge_case24),
        /* opaque_length greater than the maximum allowed */
        cmocka_unit_test(req_challenge_case25),
        /* the OpaqueDataFmt1 bit is selected in OtherParamsSelection of ALGORITHMS*/
        cmocka_unit_test(req_challenge_case26),
        /* Successful response, With the correct challenge context field*/
        cmocka_unit_test(req_challenge_case27),
        /* Error response: challenge context fields are inconsistent*/
        cmocka_unit_test(req_challenge_case28),
        /* SPDM 1.1: CHALLENGE after a completed CHALLENGE is signed without VCA*/
        cmocka_unit_test(req_challenge_case29),
        /* SPDM 1.2: CHALLENGE after a completed CHALLENGE is signed with VCA*/
        cmocka_unit_test(req_challenge_case30),
        /* SPDM 1.1: CHALLENGE after GET_MEASUREMENTS is signed without VCA*/
        cmocka_unit_test(req_challenge_case31),
        /* Basic mutual authentication with the requests that the flow allows */
        cmocka_unit_test(req_challenge_case32),
        /* Basic mutual authentication with GET_ENDPOINT_INFO */
        cmocka_unit_test(req_challenge_case33),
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

#endif /* LIBSPDM_SEND_CHALLENGE_SUPPORT */
