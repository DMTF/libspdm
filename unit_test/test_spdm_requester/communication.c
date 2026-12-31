/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_requester_lib.h"
#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_secured_message_lib.h"

static const uint32_t m_session_id = 0xFFFFFFFF;

/* The only SPDM version that the Responder supports. */
static uint8_t m_responder_version;

/* The number of requests sent since the state was last set. */
static size_t m_request_count;

/* The last request, as send_message decoded it. */
static uint8_t m_request[LIBSPDM_MAX_SPDM_MSG_SIZE];
static size_t m_request_size;
static bool m_request_is_secured;
static bool m_request_is_app_message;

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
static const uint8_t m_app_request[] = {0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8};
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
static const uint8_t m_app_response[] = {
    0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC
};
/* Application data whose second and third bytes, where an SPDM message has its request response
 * code and Param1, are those of an ERROR message with ErrorCode=DecryptError. */
static const uint8_t m_app_response_decrypt_error[] = {
    0xB1, SPDM_ERROR, SPDM_ERROR_CODE_DECRYPT_ERROR, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8
};

static void set_standard_state(libspdm_context_t *spdm_context)
{
    m_responder_version = SPDM_MESSAGE_VERSION_10;
    m_request_count = 0;

    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NOT_STARTED;
    spdm_context->connection_info.capability.flags = 0;
    spdm_context->local_context.capability.flags = 0;

    spdm_context->local_context.algorithm.measurement_spec = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    spdm_context->local_context.algorithm.measurement_hash_algo =
        g_libspdm_use_measurement_hash_algo;
    spdm_context->local_context.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->local_context.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
}

/* Sets up an SPDM 1.2 connection that can carry secured messages. */
static void set_connection_state(libspdm_context_t *spdm_context)
{
    m_request_count = 0;

    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_12 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_NEGOTIATED;
    spdm_context->connection_info.capability.flags =
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MAC_CAP;
    spdm_context->local_context.capability.flags =
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP;

    spdm_context->connection_info.algorithm.base_hash_algo = g_libspdm_use_hash_algo;
    spdm_context->connection_info.algorithm.base_asym_algo = g_libspdm_use_asym_algo;
    spdm_context->connection_info.algorithm.dhe_named_group = g_libspdm_use_dhe_algo;
    spdm_context->connection_info.algorithm.aead_cipher_suite = g_libspdm_use_aead_algo;
    spdm_context->connection_info.algorithm.key_schedule = g_libspdm_use_key_schedule_algo;
    spdm_context->connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;

    libspdm_reset_message_a(spdm_context);
}

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
/* Sets up an SPDM 1.2 connection with a session in the given state. */
static void set_session_state(libspdm_context_t *spdm_context,
                              libspdm_session_state_t session_state, bool use_psk)
{
    libspdm_session_info_t *session_info;

    set_connection_state(spdm_context);

    session_info = &spdm_context->session_info[0];
    libspdm_session_info_init(spdm_context, session_info, m_session_id,
                              SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT, use_psk);
    libspdm_secured_message_set_session_state(session_info->secured_message_context,
                                              session_state);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

/* One context both encodes and decodes each secured message, so this undoes the increment of the
 * sequence number by the encode. */
static void rewind_sequence_number(libspdm_context_t *spdm_context, bool is_request)
{
    libspdm_session_info_t *session_info;
    libspdm_secured_message_context_t *secured_message_context;

    session_info = libspdm_get_session_info_via_session_id(spdm_context, m_session_id);
    assert_non_null(session_info);
    secured_message_context = session_info->secured_message_context;

    if (libspdm_secured_message_get_session_state(secured_message_context) ==
        LIBSPDM_SESSION_STATE_HANDSHAKING) {
        if (is_request) {
            secured_message_context->handshake_secret.request_handshake_sequence_number--;
        } else {
            secured_message_context->handshake_secret.response_handshake_sequence_number--;
        }
    } else if (is_request) {
        secured_message_context->application_secret.request_data_sequence_number--;
    } else {
        secured_message_context->application_secret.response_data_sequence_number--;
    }
}

static size_t build_version_response(uint8_t *buffer)
{
    spdm_version_response_t *spdm_response;
    spdm_version_number_t version_number_entry;

    spdm_response = (void *)buffer;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_response->header.request_response_code = SPDM_VERSION;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;
    spdm_response->reserved = 0;
    spdm_response->version_number_entry_count = 1;
    version_number_entry = (spdm_version_number_t)(m_responder_version <<
                                                   SPDM_VERSION_NUMBER_SHIFT_BIT);
    libspdm_copy_mem(spdm_response + 1, sizeof(version_number_entry),
                     &version_number_entry, sizeof(version_number_entry));

    return sizeof(spdm_version_response_t) + sizeof(spdm_version_number_t);
}

static size_t build_capabilities_response(uint8_t *buffer, bool supported_algorithms)
{
    spdm_capabilities_response_t *spdm_response;
    spdm_supported_algorithms_block_t *supported_algorithms_block;
    spdm_negotiate_algorithms_common_struct_table_t *struct_table;
    size_t supported_algorithms_size;

    spdm_response = (void *)buffer;
    libspdm_zero_mem(spdm_response, sizeof(spdm_capabilities_response_t));
    spdm_response->header.spdm_version = m_responder_version;
    spdm_response->header.request_response_code = SPDM_CAPABILITIES;
    spdm_response->ct_exponent = 0;
    spdm_response->flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP |
                           SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHAL_CAP |
                           SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MEAS_CAP_SIG;
    spdm_response->data_transfer_size = LIBSPDM_DATA_TRANSFER_SIZE;
    spdm_response->max_spdm_msg_size = LIBSPDM_DATA_TRANSFER_SIZE;

    if (!supported_algorithms) {
        return sizeof(spdm_capabilities_response_t);
    }

    spdm_response->header.param1 = SPDM_CAPABILITIES_RESPONSE_PARAM1_SUPPORTED_ALGORITHMS;
    supported_algorithms_size = sizeof(spdm_supported_algorithms_block_t) +
                                4 * sizeof(spdm_negotiate_algorithms_common_struct_table_t);
    supported_algorithms_block = (void *)(spdm_response + 1);
    libspdm_zero_mem(supported_algorithms_block, supported_algorithms_size);
    supported_algorithms_block->param1 = 4;
    supported_algorithms_block->length = (uint16_t)supported_algorithms_size;
    supported_algorithms_block->measurement_specification = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    supported_algorithms_block->base_asym_algo = g_libspdm_use_asym_algo;
    supported_algorithms_block->base_hash_algo = g_libspdm_use_hash_algo;
    supported_algorithms_block->mel_specification = SPDM_MEL_SPECIFICATION_DMTF;
    struct_table = (void *)(supported_algorithms_block + 1);
    struct_table[0].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_DHE;
    struct_table[0].alg_count = 0x20;
    struct_table[0].alg_supported = SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_256_R1;
    struct_table[1].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_AEAD;
    struct_table[1].alg_count = 0x20;
    struct_table[1].alg_supported = SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM;
    struct_table[2].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_REQ_BASE_ASYM_ALG;
    struct_table[2].alg_count = 0x20;
    struct_table[2].alg_supported = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048;
    struct_table[3].alg_type = SPDM_NEGOTIATE_ALGORITHMS_STRUCT_TABLE_ALG_TYPE_KEY_SCHEDULE;
    struct_table[3].alg_count = 0x20;
    struct_table[3].alg_supported = SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM;

    return sizeof(spdm_capabilities_response_t) + supported_algorithms_size;
}

static size_t build_algorithms_response(uint8_t *buffer)
{
    spdm_algorithms_response_t *spdm_response;

    spdm_response = (void *)buffer;
    libspdm_zero_mem(spdm_response, sizeof(spdm_algorithms_response_t));
    spdm_response->header.spdm_version = m_responder_version;
    spdm_response->header.request_response_code = SPDM_ALGORITHMS;
    spdm_response->length = sizeof(spdm_algorithms_response_t);
    spdm_response->measurement_specification_sel = SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    spdm_response->measurement_hash_algo = g_libspdm_use_measurement_hash_algo;
    spdm_response->base_asym_sel = g_libspdm_use_asym_algo;
    spdm_response->base_hash_sel = g_libspdm_use_hash_algo;

    return sizeof(spdm_algorithms_response_t);
}

#if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
/* Computes ResponderVerifyData over the VCA, the PSK_EXCHANGE request and the response that
 * precedes it. */
static void compute_psk_exchange_rsp_hmac(libspdm_context_t *spdm_context,
                                          const void *spdm_response, size_t spdm_response_size,
                                          uint8_t *hmac)
{
    void *hash_context;
    uint8_t th1_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t bin_str2[128];
    size_t bin_str2_size;
    uint8_t bin_str7[128];
    size_t bin_str7_size;
    uint8_t response_handshake_secret[LIBSPDM_MAX_HASH_SIZE];
    uint8_t response_finished_key[LIBSPDM_MAX_HASH_SIZE];
    uint32_t hash_size;
    bool result;

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);

    hash_context = libspdm_hash_new(g_libspdm_use_hash_algo);
    assert_non_null(hash_context);
    result = libspdm_hash_init(g_libspdm_use_hash_algo, hash_context) &&
             libspdm_hash_update(g_libspdm_use_hash_algo, hash_context,
                                 libspdm_get_managed_buffer(&spdm_context->transcript.message_a),
                                 libspdm_get_managed_buffer_size(
                                     &spdm_context->transcript.message_a)) &&
             libspdm_hash_update(g_libspdm_use_hash_algo, hash_context,
                                 spdm_context->last_spdm_request,
                                 spdm_context->last_spdm_request_size) &&
             libspdm_hash_update(g_libspdm_use_hash_algo, hash_context,
                                 spdm_response, spdm_response_size) &&
             libspdm_hash_final(g_libspdm_use_hash_algo, hash_context, th1_hash);
    libspdm_hash_free(g_libspdm_use_hash_algo, hash_context);
    assert_true(result);

    bin_str2_size = sizeof(bin_str2);
    libspdm_bin_concat(spdm_context->connection_info.version,
                       SPDM_BIN_STR_2_LABEL, sizeof(SPDM_BIN_STR_2_LABEL) - 1,
                       th1_hash, (uint16_t)hash_size, hash_size, bin_str2, &bin_str2_size);
    result = libspdm_psk_handshake_secret_hkdf_expand(
        spdm_context->connection_info.version, g_libspdm_use_hash_algo,
        (const uint8_t *)LIBSPDM_TEST_PSK_HINT_STRING, sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
        bin_str2, bin_str2_size, response_handshake_secret, hash_size);
    assert_true(result);

    bin_str7_size = sizeof(bin_str7);
    libspdm_bin_concat(spdm_context->connection_info.version,
                       SPDM_BIN_STR_7_LABEL, sizeof(SPDM_BIN_STR_7_LABEL) - 1,
                       NULL, (uint16_t)hash_size, hash_size, bin_str7, &bin_str7_size);
    result = libspdm_hkdf_expand(g_libspdm_use_hash_algo, response_handshake_secret, hash_size,
                                 bin_str7, bin_str7_size, response_finished_key, hash_size) &&
             libspdm_hmac_all(g_libspdm_use_hash_algo, th1_hash, hash_size,
                              response_finished_key, hash_size, hmac);
    assert_true(result);
}

/* Builds PSK_EXCHANGE_RSP, with a ResponderContext only if the Responder supports one. */
static size_t build_psk_exchange_response(libspdm_context_t *spdm_context, uint8_t *buffer)
{
    spdm_psk_exchange_response_t *spdm_response;
    uint16_t context_length;
    size_t opaque_data_size;
    uint8_t *ptr;

    if (libspdm_is_capabilities_flag_supported(
            spdm_context, true, 0,
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT)) {
        context_length = LIBSPDM_PSK_CONTEXT_LENGTH;
    } else {
        context_length = 0;
    }
    opaque_data_size = libspdm_get_opaque_data_version_selection_data_size(spdm_context);

    spdm_response = (void *)buffer;
    spdm_response->header.spdm_version = libspdm_get_connection_version(spdm_context);
    spdm_response->header.request_response_code = SPDM_PSK_EXCHANGE_RSP;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;
    spdm_response->rsp_session_id = (uint16_t)(m_session_id >> 16);
    spdm_response->reserved = 0;
    spdm_response->context_length = context_length;
    spdm_response->opaque_length = (uint16_t)opaque_data_size;
    ptr = (uint8_t *)(spdm_response + 1);
    libspdm_set_mem(ptr, context_length, 0xA5);
    ptr += context_length;
    libspdm_build_opaque_data_version_selection_data(
        spdm_context, SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT,
            &opaque_data_size, ptr);
    ptr += opaque_data_size;
    compute_psk_exchange_rsp_hmac(spdm_context, buffer, (size_t)(ptr - buffer), ptr);
    ptr += libspdm_get_hash_size(g_libspdm_use_hash_algo);

    return (size_t)(ptr - buffer);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP)
/* The Requester slot that the Responder selects in ENCAPSULATED_RESPONSE_ACK. */
static const uint8_t m_encap_req_slot_id = 1;

/* The transcript that KEY_EXCHANGE_RSP signs. */
static uint8_t m_th[LIBSPDM_MAX_MESSAGE_TH_BUFFER_SIZE];
static size_t m_th_size;

static void append_th(const void *data, size_t data_size)
{
    libspdm_copy_mem(m_th + m_th_size, sizeof(m_th) - m_th_size, data, data_size);
    m_th_size += data_size;
}

/* Builds KEY_EXCHANGE_RSP for the last KEY_EXCHANGE request. The Responder requests mutual
 * authentication with the encapsulated GET_DIGESTS flow. */
static size_t build_key_exchange_response(libspdm_context_t *spdm_context, uint8_t *buffer)
{
    spdm_key_exchange_response_t *spdm_response;
    uint32_t hash_size;
    size_t dhe_key_size;
    void *dhe_context;
    uint8_t shared_secret[LIBSPDM_MAX_DHE_SS_SIZE];
    size_t shared_secret_size;
    size_t opaque_data_size;
    void *cert_chain;
    size_t cert_chain_size;
    uint8_t cert_chain_hash[LIBSPDM_MAX_HASH_SIZE];
    size_t signature_size;
    uint8_t th1_hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t handshake_secret[LIBSPDM_MAX_HASH_SIZE];
    size_t handshake_secret_size;
    uint8_t request_handshake_secret[LIBSPDM_MAX_HASH_SIZE];
    size_t request_handshake_secret_size;
    uint8_t response_handshake_secret[LIBSPDM_MAX_HASH_SIZE];
    size_t response_handshake_secret_size;
    uint8_t bin_str7[128];
    size_t bin_str7_size;
    uint8_t response_finished_key[LIBSPDM_MAX_HASH_SIZE];
    uint8_t *ptr;
    bool result;

    hash_size = libspdm_get_hash_size(g_libspdm_use_hash_algo);
    dhe_key_size = libspdm_get_dhe_pub_key_size(g_libspdm_use_dhe_algo);
    opaque_data_size = libspdm_get_opaque_data_version_selection_data_size(spdm_context);

    spdm_response = (void *)buffer;
    spdm_response->header.spdm_version = libspdm_get_connection_version(spdm_context);
    spdm_response->header.request_response_code = SPDM_KEY_EXCHANGE_RSP;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 = 0;
    spdm_response->rsp_session_id = (uint16_t)(m_session_id >> 16);
    spdm_response->mut_auth_requested =
        SPDM_KEY_EXCHANGE_RESPONSE_MUT_AUTH_REQUESTED_WITH_GET_DIGESTS;
    spdm_response->req_slot_id_param = 0;
    libspdm_set_mem(spdm_response->random_data, SPDM_RANDOM_DATA_SIZE, 0xA5);
    ptr = (uint8_t *)(spdm_response + 1);

    dhe_context = libspdm_dhe_new(spdm_context->connection_info.version, g_libspdm_use_dhe_algo,
                                  false);
    assert_non_null(dhe_context);
    shared_secret_size = sizeof(shared_secret);
    result = libspdm_dhe_generate_key(g_libspdm_use_dhe_algo, dhe_context, ptr, &dhe_key_size) &&
             libspdm_dhe_compute_key(g_libspdm_use_dhe_algo, dhe_context,
                                     (const uint8_t *)spdm_context->last_spdm_request +
                                     sizeof(spdm_key_exchange_request_t),
                                     dhe_key_size, shared_secret, &shared_secret_size);
    libspdm_dhe_free(g_libspdm_use_dhe_algo, dhe_context);
    assert_true(result);
    ptr += dhe_key_size;

    libspdm_write_uint16(ptr, (uint16_t)opaque_data_size);
    ptr += sizeof(uint16_t);
    libspdm_build_opaque_data_version_selection_data(
        spdm_context, SECURED_SPDM_VERSION_11 << SPDM_VERSION_NUMBER_SHIFT_BIT,
            &opaque_data_size, ptr);
    ptr += opaque_data_size;

    /* The signature covers the VCA, the hash of the certificate chain in slot 0, the request and
     * the response that precedes it. */
    result = libspdm_read_responder_public_certificate_chain(
        g_libspdm_use_hash_algo, g_libspdm_use_asym_algo, &cert_chain, &cert_chain_size,
        NULL, NULL);
    assert_true(result);
    result = libspdm_hash_all(g_libspdm_use_hash_algo, cert_chain, cert_chain_size,
                              cert_chain_hash);
    free(cert_chain);
    assert_true(result);
    m_th_size = 0;
    append_th(libspdm_get_managed_buffer(&spdm_context->transcript.message_a),
              libspdm_get_managed_buffer_size(&spdm_context->transcript.message_a));
    append_th(cert_chain_hash, hash_size);
    append_th(spdm_context->last_spdm_request, spdm_context->last_spdm_request_size);
    append_th(buffer, (size_t)(ptr - buffer));

    signature_size = libspdm_get_asym_signature_size(g_libspdm_use_asym_algo);
    result = libspdm_responder_data_sign(
        spdm_context, spdm_context->connection_info.version, 0, SPDM_KEY_EXCHANGE_RSP,
        g_libspdm_use_asym_algo, 0, g_libspdm_use_hash_algo, false,
        m_th, m_th_size, ptr, &signature_size);
    assert_true(result);
    append_th(ptr, signature_size);
    ptr += signature_size;

    /* ResponderVerifyData covers the same transcript, the signature included. */
    result = libspdm_hash_all(g_libspdm_use_hash_algo, m_th, m_th_size, th1_hash);
    assert_true(result);
    handshake_secret_size = sizeof(handshake_secret);
    request_handshake_secret_size = sizeof(request_handshake_secret);
    response_handshake_secret_size = sizeof(response_handshake_secret);
    result = libspdm_generate_handshake_key(
        spdm_context->connection_info.version, shared_secret, shared_secret_size, false,
        NULL, 0, false, g_libspdm_use_hash_algo, th1_hash,
        handshake_secret, &handshake_secret_size,
        request_handshake_secret, &request_handshake_secret_size,
        response_handshake_secret, &response_handshake_secret_size);
    assert_true(result);

    bin_str7_size = sizeof(bin_str7);
    libspdm_bin_concat(spdm_context->connection_info.version,
                       SPDM_BIN_STR_7_LABEL, sizeof(SPDM_BIN_STR_7_LABEL) - 1,
                       NULL, (uint16_t)hash_size, hash_size, bin_str7, &bin_str7_size);
    result = libspdm_hkdf_expand(g_libspdm_use_hash_algo, response_handshake_secret, hash_size,
                                 bin_str7, bin_str7_size, response_finished_key, hash_size) &&
             libspdm_hmac_all(g_libspdm_use_hash_algo, th1_hash, hash_size,
                              response_finished_key, hash_size, ptr);
    assert_true(result);
    ptr += hash_size;

    return (size_t)(ptr - buffer);
}

/* Builds the ENCAPSULATED_RESPONSE_ACK that ends the encapsulated flow for the
 * DELIVER_ENCAPSULATED_RESPONSE request in m_request. */
static size_t build_encapsulated_response_ack(uint8_t *buffer)
{
    const spdm_deliver_encapsulated_response_request_t *spdm_request;
    spdm_encapsulated_response_ack_response_t *spdm_response;

    spdm_request = (const void *)m_request;
    spdm_response = (void *)buffer;
    spdm_response->header.spdm_version = spdm_request->header.spdm_version;
    spdm_response->header.request_response_code = SPDM_ENCAPSULATED_RESPONSE_ACK;
    spdm_response->header.param1 = 0;
    spdm_response->header.param2 =
        SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_REQ_SLOT_NUMBER;
    spdm_response->ack_request_id = spdm_request->header.param1;
    libspdm_zero_mem(spdm_response->reserved, sizeof(spdm_response->reserved));
    buffer[sizeof(spdm_encapsulated_response_ack_response_t)] = m_encap_req_slot_id;

    return sizeof(spdm_encapsulated_response_ack_response_t) + sizeof(uint8_t);
}

/* Returns the encapsulated response that the DELIVER_ENCAPSULATED_RESPONSE request in m_request
 * delivers. */
static const spdm_message_header_t *get_delivered_response(void)
{
    return (const void *)(m_request + sizeof(spdm_deliver_encapsulated_response_request_t));
}

/* Builds an ENCAPSULATED_RESPONSE_ACK for the DELIVER_ENCAPSULATED_RESPONSE request in m_request
 * that carries CHALLENGE, which session-based mutual authentication does not allow. */
static size_t build_challenge_encapsulated_response_ack(uint8_t *buffer)
{
    const spdm_deliver_encapsulated_response_request_t *spdm_request;
    spdm_encapsulated_response_ack_response_t *spdm_response;
    spdm_challenge_request_t *spdm_challenge;

    spdm_request = (const void *)m_request;
    spdm_response = (void *)buffer;
    spdm_response->header.spdm_version = spdm_request->header.spdm_version;
    spdm_response->header.request_response_code = SPDM_ENCAPSULATED_RESPONSE_ACK;
    spdm_response->header.param1 = 1;
    spdm_response->header.param2 = SPDM_ENCAPSULATED_RESPONSE_ACK_RESPONSE_PAYLOAD_TYPE_PRESENT;
    spdm_response->ack_request_id = spdm_request->header.param1;
    libspdm_zero_mem(spdm_response->reserved, sizeof(spdm_response->reserved));

    spdm_challenge = (void *)(spdm_response + 1);
    spdm_challenge->header.spdm_version = spdm_request->header.spdm_version;
    spdm_challenge->header.request_response_code = SPDM_CHALLENGE;
    spdm_challenge->header.param1 = 0;
    spdm_challenge->header.param2 = SPDM_CHALLENGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH;
    libspdm_set_mem(spdm_challenge->nonce, sizeof(spdm_challenge->nonce), 0xA5);

    return sizeof(spdm_encapsulated_response_ack_response_t) + sizeof(spdm_challenge_request_t);
}

/* Sets up an SPDM 1.2 connection in which the Responder can request session-based mutual
 * authentication. The Responder's certificate chain is in slot 0, and the Requester's certificate
 * chain is provisioned in slots 0 and 1. Returns the Requester's certificate chain. */
static void *set_mut_auth_connection_state(libspdm_context_t *spdm_context)
{
    void *peer_cert_chain;
    size_t peer_cert_chain_size;
    void *local_cert_chain;
    size_t local_cert_chain_size;
    bool result;

    set_connection_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_MUT_AUTH_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_ENCAP_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MUT_AUTH_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCAP_CAP;
    spdm_context->connection_info.algorithm.req_base_asym_alg = g_libspdm_use_req_asym_algo;

    /* The Responder's certificate chain in slot 0. */
    result = libspdm_read_responder_public_certificate_chain(
        g_libspdm_use_hash_algo, g_libspdm_use_asym_algo, &peer_cert_chain,
        &peer_cert_chain_size, NULL, NULL);
    assert_true(result);
    #if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_size = peer_cert_chain_size;
    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[0].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[0].buffer),
                     peer_cert_chain, peer_cert_chain_size);
    #else
    result = libspdm_hash_all(g_libspdm_use_hash_algo, peer_cert_chain, peer_cert_chain_size,
                              spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash);
    assert_true(result);
    spdm_context->connection_info.peer_used_cert_chain[0].buffer_hash_size =
        libspdm_get_hash_size(g_libspdm_use_hash_algo);
    result = libspdm_get_leaf_cert_public_key_from_cert_chain(
        g_libspdm_use_hash_algo, g_libspdm_use_asym_algo, peer_cert_chain, peer_cert_chain_size,
        &spdm_context->connection_info.peer_used_cert_chain[0].leaf_cert_public_key);
    assert_true(result);
    #endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    free(peer_cert_chain);

    /* The Requester's certificate chains in slots 0 and 1. */
    result = libspdm_read_requester_public_certificate_chain(
        g_libspdm_use_hash_algo, g_libspdm_use_req_asym_algo, &local_cert_chain,
        &local_cert_chain_size, NULL, NULL);
    assert_true(result);
    spdm_context->local_context.local_cert_chain_provision[0] = local_cert_chain;
    spdm_context->local_context.local_cert_chain_provision_size[0] = local_cert_chain_size;
    spdm_context->local_context.local_cert_chain_provision[1] = local_cert_chain;
    spdm_context->local_context.local_cert_chain_provision_size[1] = local_cert_chain_size;

    return local_cert_chain;
}

/* Releases what set_mut_auth_connection_state set up. */
static void clear_mut_auth_connection_state(libspdm_context_t *spdm_context,
                                            void *local_cert_chain)
{
    spdm_context->local_context.local_cert_chain_provision[0] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[0] = 0;
    spdm_context->local_context.local_cert_chain_provision[1] = NULL;
    spdm_context->local_context.local_cert_chain_provision_size[1] = 0;
    free(local_cert_chain);
    #if !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
    libspdm_free_peer_leaf_cert_public_key(spdm_context, 0);
    #endif /* !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT) */
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (...) */

/* Builds an ERROR message with ErrorCode=ResponseNotReady for the given request. */
static size_t build_response_not_ready(uint8_t *buffer, uint8_t request_code)
{
    spdm_error_response_data_response_not_ready_t *spdm_response;

    spdm_response = (void *)buffer;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response->header.request_response_code = SPDM_ERROR;
    spdm_response->header.param1 = SPDM_ERROR_CODE_RESPONSE_NOT_READY;
    spdm_response->header.param2 = 0;
    spdm_response->extend_error_data.rd_exponent = 1;
    spdm_response->extend_error_data.rd_tm = 2;
    spdm_response->extend_error_data.request_code = request_code;
    spdm_response->extend_error_data.token = 0;

    return sizeof(spdm_error_response_data_response_not_ready_t);
}

/* Builds an ERROR message with ErrorCode=LargeResponse. */
static size_t build_large_response(uint8_t *buffer)
{
    spdm_error_response_t *spdm_response;
    spdm_error_data_large_response_t *extended_error_data;

    spdm_response = (void *)buffer;
    spdm_response->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_response->header.request_response_code = SPDM_ERROR;
    spdm_response->header.param1 = SPDM_ERROR_CODE_LARGE_RESPONSE;
    spdm_response->header.param2 = 0;
    extended_error_data = (void *)(spdm_response + 1);
    extended_error_data->handle = 0;

    return sizeof(spdm_error_response_t) + sizeof(spdm_error_data_large_response_t);
}

static libspdm_return_t send_message(
    void *spdm_context, size_t request_size, const void *request, uint64_t timeout)
{
    libspdm_return_t status;
    uint32_t *message_session_id;
    uint8_t message[LIBSPDM_MAX_SENDER_RECEIVER_BUFFER_SIZE];
    uint8_t *decoded_request;
    size_t decoded_request_size;

    m_request_count++;
    m_request_is_secured = (((const libspdm_test_message_header_t *)request)->message_type ==
                            LIBSPDM_TEST_MESSAGE_TYPE_SECURED_TEST);
    if (m_request_is_secured) {
        rewind_sequence_number(spdm_context, true);
    }

    libspdm_copy_mem(message, sizeof(message), request, request_size);
    libspdm_get_scratch_buffer(spdm_context, (void **)&decoded_request, &decoded_request_size);
    status = libspdm_transport_test_decode_message(spdm_context, &message_session_id,
                                                   &m_request_is_app_message, true, request_size,
                                                   message, &decoded_request_size,
                                                   (void **)&decoded_request);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    libspdm_copy_mem(m_request, sizeof(m_request), decoded_request, decoded_request_size);
    m_request_size = decoded_request_size;

    return LIBSPDM_STATUS_SUCCESS;
}

/* Answers the last request, as a Responder that supports only m_responder_version would. */
static libspdm_return_t receive_message(
    void *spdm_context, size_t *response_size, void **response, uint64_t timeout)
{
    libspdm_test_context_t *spdm_test_context;
    libspdm_return_t status;
    spdm_message_header_t *spdm_request;
    spdm_message_header_t *spdm_response;
    size_t spdm_response_size;
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;
    uint32_t session_id;
    uint8_t request_code;

    spdm_test_context = libspdm_get_test_context();
    spdm_request = (void *)m_request;
    request_code = m_request_is_app_message ? 0 : spdm_request->request_response_code;

    switch (spdm_test_context->case_id) {
    case 0x3:
    case 0x7:
        if (request_code == SPDM_GET_VERSION) {
            /* {ERROR} The transport fails to receive VERSION. */
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        break;
    case 0x4:
    case 0x9:
        if (request_code == SPDM_GET_CAPABILITIES) {
            /* {ERROR} The transport fails to receive CAPABILITIES. */
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        break;
    case 0x5:
        if (request_code == SPDM_NEGOTIATE_ALGORITHMS) {
            /* {ERROR} The transport fails to receive ALGORITHMS. */
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        break;
    case 0x15:
    case 0x1A:
        /* {ERROR} The transport fails to receive the response. */
        return LIBSPDM_STATUS_RECEIVE_FAIL;
    default:
        break;
    }

    if (m_request_is_secured) {
        /* The encryption of a secured response must not overlap the response, so the response is
         * built in the scratch buffer. */
        libspdm_get_scratch_buffer(spdm_context, (void **)&scratch_buffer, &scratch_buffer_size);
        spdm_response = (void *)(scratch_buffer + LIBSPDM_TEST_TRANSPORT_HEADER_SIZE);
    } else {
        spdm_response = (void *)((uint8_t *)*response + LIBSPDM_TEST_TRANSPORT_HEADER_SIZE);
    }

    if (m_request_is_app_message && (spdm_test_context->case_id == 0x22)) {
        libspdm_copy_mem(spdm_response, sizeof(m_app_response_decrypt_error),
                         m_app_response_decrypt_error, sizeof(m_app_response_decrypt_error));
        spdm_response_size = sizeof(m_app_response_decrypt_error);
    } else if (m_request_is_app_message) {
        libspdm_copy_mem(spdm_response, sizeof(m_app_response),
                         m_app_response, sizeof(m_app_response));
        spdm_response_size = sizeof(m_app_response);
    } else if (((spdm_test_context->case_id == 0x27) && (request_code == SPDM_HEARTBEAT)) ||
               ((spdm_test_context->case_id == 0x28) && (request_code == SPDM_PSK_FINISH)) ||
               ((spdm_test_context->case_id == 0x2B) && (request_code == SPDM_FINISH))) {
        spdm_response_size = build_response_not_ready((void *)spdm_response, request_code);
    } else if ((spdm_test_context->case_id == 0x29) && (request_code == SPDM_HEARTBEAT)) {
        spdm_response_size = build_large_response((void *)spdm_response);
    } else {
        switch (request_code) {
        case SPDM_GET_VERSION:
            spdm_response_size = build_version_response((void *)spdm_response);
            break;
        case SPDM_GET_CAPABILITIES:
            spdm_response_size = build_capabilities_response(
                (void *)spdm_response,
                (spdm_request->param1 &
                 SPDM_GET_CAPABILITIES_REQUEST_PARAM1_SUPPORTED_ALGORITHMS) != 0);
            break;
        case SPDM_NEGOTIATE_ALGORITHMS:
            spdm_response_size = build_algorithms_response((void *)spdm_response);
            break;
        #if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
        case SPDM_PSK_EXCHANGE:
            spdm_response_size = build_psk_exchange_response(spdm_context, (void *)spdm_response);
            break;
        case SPDM_PSK_FINISH:
            spdm_response->spdm_version = spdm_request->spdm_version;
            spdm_response->request_response_code = SPDM_PSK_FINISH_RSP;
            spdm_response->param1 = 0;
            spdm_response->param2 = 0;
            spdm_response_size = sizeof(spdm_psk_finish_response_t);
            break;
        #endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */
        #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && \
            (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP)
        case SPDM_KEY_EXCHANGE:
            spdm_response_size = build_key_exchange_response(spdm_context, (void *)spdm_response);
            break;
        case SPDM_DELIVER_ENCAPSULATED_RESPONSE:
            if ((spdm_test_context->case_id == 0x26) &&
                (get_delivered_response()->request_response_code == SPDM_DIGESTS)) {
                /* {ERROR} The Responder encapsulates CHALLENGE after DIGESTS. */
                spdm_response_size = build_challenge_encapsulated_response_ack(
                    (void *)spdm_response);
            } else {
                spdm_response_size = build_encapsulated_response_ack((void *)spdm_response);
            }
            break;
        case SPDM_FINISH:
            spdm_response->spdm_version = spdm_request->spdm_version;
            spdm_response->request_response_code = SPDM_FINISH_RSP;
            spdm_response->param1 = 0;
            spdm_response->param2 = 0;
            spdm_response_size = sizeof(spdm_finish_response_t);
            break;
        #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (...) */
        case SPDM_END_SESSION:
            spdm_response->spdm_version = spdm_request->spdm_version;
            spdm_response->request_response_code = SPDM_END_SESSION_ACK;
            spdm_response->param1 = 0;
            spdm_response->param2 = 0;
            spdm_response_size = sizeof(spdm_end_session_response_t);
            break;
        default:
            /* These are the only other requests that the test cases send. */
            assert_true((request_code == SPDM_HEARTBEAT) ||
                        (request_code == SPDM_RESPOND_IF_READY) ||
                        (request_code == SPDM_CHUNK_GET) || (request_code == SPDM_CHUNK_SEND));

            /* {ERROR} The Responder could not decrypt the request. */
            spdm_response->spdm_version = spdm_request->spdm_version;
            spdm_response->request_response_code = SPDM_ERROR;
            spdm_response->param1 = SPDM_ERROR_CODE_DECRYPT_ERROR;
            spdm_response->param2 = 0;
            spdm_response_size = sizeof(spdm_error_response_t);
            break;
        }
    }

    if (!m_request_is_secured) {
        return libspdm_transport_test_encode_message(spdm_context, NULL, false, false,
                                                     spdm_response_size, spdm_response,
                                                     response_size, response);
    }

    session_id = m_session_id;
    status = libspdm_transport_test_encode_message(spdm_context, &session_id,
                                                   m_request_is_app_message, false,
                                                   spdm_response_size, spdm_response,
                                                   response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    rewind_sequence_number(spdm_context, false);

    if (((spdm_test_context->case_id == 0x2C) && (request_code == SPDM_PSK_FINISH)) ||
        ((spdm_test_context->case_id == 0x2D) && (request_code == SPDM_FINISH))) {
        /* {ERROR} The encrypted message is corrupted in transit. */
        ((uint8_t *)*response)[LIBSPDM_TEST_TRANSPORT_HEADER_SIZE] ^= 0xFF;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Test 1: libspdm_init_connection is asked to exchange only GET_VERSION.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS with SPDM 1.0 negotiated and the connection in
 *                    the LIBSPDM_CONNECTION_STATE_AFTER_VERSION state.
 **/
static void req_communication_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;

    set_standard_state(spdm_context);

    status = libspdm_init_connection(spdm_context, true);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_AFTER_VERSION);
    assert_int_equal(libspdm_get_connection_version(spdm_context), SPDM_MESSAGE_VERSION_10);
}

/**
 * Test 2: libspdm_init_connection exchanges GET_VERSION, GET_CAPABILITIES and
 *         NEGOTIATE_ALGORITHMS.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS with the connection in the
 *                    LIBSPDM_CONNECTION_STATE_NEGOTIATED state.
 **/
static void req_communication_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;

    set_standard_state(spdm_context);

    status = libspdm_init_connection(spdm_context, false);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_context->connection_info.connection_state,
                     LIBSPDM_CONNECTION_STATE_NEGOTIATED);
    assert_int_equal(spdm_context->connection_info.algorithm.base_hash_algo,
                     g_libspdm_use_hash_algo);
}

/**
 * Test 3: The transport fails to receive VERSION during libspdm_init_connection.
 * Expected Behavior: Returns LIBSPDM_STATUS_RECEIVE_FAIL.
 **/
static void req_communication_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;

    set_standard_state(spdm_context);

    status = libspdm_init_connection(spdm_context, false);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
}

/**
 * Test 4: The transport fails to receive CAPABILITIES during libspdm_init_connection.
 * Expected Behavior: Returns LIBSPDM_STATUS_RECEIVE_FAIL.
 **/
static void req_communication_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;

    set_standard_state(spdm_context);

    status = libspdm_init_connection(spdm_context, false);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
}

/**
 * Test 5: The transport fails to receive ALGORITHMS during libspdm_init_connection.
 * Expected Behavior: Returns LIBSPDM_STATUS_RECEIVE_FAIL.
 **/
static void req_communication_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;

    set_standard_state(spdm_context);

    status = libspdm_init_connection(spdm_context, false);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
}

/**
 * Test 6: The Requester supports no SPDM version that can report supported algorithms in
 *         CAPABILITIES, which SPDM 1.3 introduced.
 * Expected Behavior: libspdm_get_supported_algorithms returns LIBSPDM_STATUS_UNSUPPORTED_CAP
 *                    without sending a request.
 *                    Skipped when CHUNK_CAP support is compiled out.
 **/
static void req_communication_case6(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_device_version_t local_version;
    uint8_t supported_algorithms[256];
    size_t supported_algorithms_length;
    uint8_t spdm_version;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;

    set_standard_state(spdm_context);
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    /* {ERROR} The Requester supports only SPDM 1.2. */
    local_version = spdm_context->local_context.version;
    spdm_context->local_context.version.spdm_version_count = 1;
    spdm_context->local_context.version.spdm_version[0] =
        SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;

    supported_algorithms_length = sizeof(supported_algorithms);
    status = libspdm_get_supported_algorithms(spdm_context, &supported_algorithms_length,
                                              supported_algorithms, &spdm_version);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_request_count, 0);

    spdm_context->local_context.version = local_version;
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
}

/**
 * Test 7: The transport fails to receive VERSION during libspdm_get_supported_algorithms.
 * Expected Behavior: Returns LIBSPDM_STATUS_RECEIVE_FAIL.
 *                    Skipped when CHUNK_CAP support is compiled out.
 **/
static void req_communication_case7(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t supported_algorithms[256];
    size_t supported_algorithms_length;
    uint8_t spdm_version;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;

    set_standard_state(spdm_context);
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;

    supported_algorithms_length = sizeof(supported_algorithms);
    status = libspdm_get_supported_algorithms(spdm_context, &supported_algorithms_length,
                                              supported_algorithms, &spdm_version);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
}

/**
 * Test 8: The Responder supports only SPDM 1.2, which cannot report supported algorithms in
 *         CAPABILITIES.
 * Expected Behavior: libspdm_get_supported_algorithms returns LIBSPDM_STATUS_UNSUPPORTED_CAP after
 *                    the version exchange.
 *                    Skipped when CHUNK_CAP support is compiled out.
 **/
static void req_communication_case8(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t supported_algorithms[256];
    size_t supported_algorithms_length;
    uint8_t spdm_version;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x8;

    set_standard_state(spdm_context);
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    /* {ERROR} The Responder supports only SPDM 1.2. */
    m_responder_version = SPDM_MESSAGE_VERSION_12;

    supported_algorithms_length = sizeof(supported_algorithms);
    status = libspdm_get_supported_algorithms(spdm_context, &supported_algorithms_length,
                                              supported_algorithms, &spdm_version);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(spdm_version, SPDM_MESSAGE_VERSION_12);
    assert_int_equal(m_request_count, 1);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
}

/**
 * Test 9: The transport fails to receive CAPABILITIES during libspdm_get_supported_algorithms.
 * Expected Behavior: Returns LIBSPDM_STATUS_RECEIVE_FAIL.
 *                    Skipped when CHUNK_CAP support is compiled out.
 **/
static void req_communication_case9(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t supported_algorithms[256];
    size_t supported_algorithms_length;
    uint8_t spdm_version;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x9;

    set_standard_state(spdm_context);
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    m_responder_version = SPDM_MESSAGE_VERSION_14;

    supported_algorithms_length = sizeof(supported_algorithms);
    status = libspdm_get_supported_algorithms(spdm_context, &supported_algorithms_length,
                                              supported_algorithms, &spdm_version);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
}

/**
 * Test 10: The Responder supports SPDM 1.4 and reports its supported algorithms in CAPABILITIES.
 * Expected Behavior: libspdm_get_supported_algorithms returns LIBSPDM_STATUS_SUCCESS, SPDM 1.4,
 *                    and the Responder's SupportedAlgorithms block.
 *                    Skipped when CHUNK_CAP support is compiled out.
 **/
static void req_communication_case10(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint8_t supported_algorithms[256];
    size_t supported_algorithms_length;
    uint8_t spdm_version;
    const spdm_supported_algorithms_block_t *supported_algorithms_block;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xA;

    set_standard_state(spdm_context);
    spdm_context->local_context.capability.flags = SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    m_responder_version = SPDM_MESSAGE_VERSION_14;

    supported_algorithms_length = sizeof(supported_algorithms);
    status = libspdm_get_supported_algorithms(spdm_context, &supported_algorithms_length,
                                              supported_algorithms, &spdm_version);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(spdm_version, SPDM_MESSAGE_VERSION_14);
    supported_algorithms_block = (const void *)supported_algorithms;
    assert_int_equal(supported_algorithms_length, supported_algorithms_block->length);
    assert_int_equal(supported_algorithms_block->base_hash_algo, g_libspdm_use_hash_algo);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
}

#if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
/**
 * Test 11: libspdm_start_session with KEY_EXCHANGE to a Responder without KEY_EX_CAP.
 * Expected Behavior: Returns LIBSPDM_STATUS_UNSUPPORTED_CAP without sending a request.
 **/
static void req_communication_case11(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xB;

    set_connection_state(spdm_context);
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    /* {ERROR} The Responder does not support KEY_EXCHANGE. */
    status = libspdm_start_session(spdm_context, false, NULL, 0,
                                   SPDM_KEY_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
                                   &session_id, &heartbeat_period, measurement_hash);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_request_count, 0);
}

/**
 * Test 12: libspdm_start_session_exchange with KEY_EXCHANGE to a Responder without KEY_EX_CAP.
 * Expected Behavior: Returns LIBSPDM_STATUS_UNSUPPORTED_CAP without sending a request.
 **/
static void req_communication_case12(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xC;

    set_connection_state(spdm_context);
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    /* {ERROR} The Responder does not support KEY_EXCHANGE. */
    status = libspdm_start_session_exchange(
        spdm_context, false, NULL, 0, SPDM_KEY_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
        &session_id, &heartbeat_period, measurement_hash,
        NULL, 0, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_request_count, 0);
}

/**
 * Test 13: libspdm_start_session_finish for a KEY_EXCHANGE session with a Responder without
 *          KEY_EX_CAP.
 * Expected Behavior: Returns LIBSPDM_STATUS_UNSUPPORTED_CAP without sending FINISH, and the
 *                    session is freed.
 **/
static void req_communication_case13(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xD;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_HANDSHAKING, false);
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_EX_CAP;

    /* {ERROR} The Responder does not support KEY_EXCHANGE. */
    status = libspdm_start_session_finish(spdm_context, m_session_id, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_request_count, 0);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
/**
 * Test 14: libspdm_start_session with PSK_EXCHANGE to a Responder without PSK_CAP.
 * Expected Behavior: Returns LIBSPDM_STATUS_UNSUPPORTED_CAP without sending a request.
 **/
static void req_communication_case14(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xE;

    set_connection_state(spdm_context);
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER;

    /* {ERROR} The Responder does not support PSK_EXCHANGE. */
    status = libspdm_start_session(spdm_context, true, LIBSPDM_TEST_PSK_HINT_STRING,
                                   sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
                                   SPDM_PSK_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
                                   &session_id, &heartbeat_period, measurement_hash);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_request_count, 0);
}

/**
 * Test 15: libspdm_start_session_exchange with PSK_EXCHANGE to a Responder without PSK_CAP.
 * Expected Behavior: Returns LIBSPDM_STATUS_UNSUPPORTED_CAP without sending a request.
 **/
static void req_communication_case15(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0xF;

    set_connection_state(spdm_context);
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER;

    /* {ERROR} The Responder does not support PSK_EXCHANGE. */
    status = libspdm_start_session_exchange(
        spdm_context, true, LIBSPDM_TEST_PSK_HINT_STRING, sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
        SPDM_PSK_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
        &session_id, &heartbeat_period, measurement_hash,
        NULL, 0, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_request_count, 0);
}

/**
 * Test 16: libspdm_start_session_finish for a PSK session with a Responder that supports context,
 *          but the Requester does not support PSK_CAP.
 * Expected Behavior: Returns LIBSPDM_STATUS_UNSUPPORTED_CAP without sending PSK_FINISH, and the
 *                    session is freed.
 **/
static void req_communication_case16(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x10;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_HANDSHAKING, true);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT;

    /* {ERROR} The Requester does not support pre-shared keys. */
    status = libspdm_start_session_finish(spdm_context, m_session_id, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_UNSUPPORTED_CAP);
    assert_int_equal(m_request_count, 0);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
/**
 * Test 17: libspdm_stop_session ends an established session.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS after END_SESSION_ACK, and the session is
 *                    freed.
 **/
static void req_communication_case17(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x11;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);

    status = libspdm_stop_session(spdm_context, m_session_id, 0);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_END_SESSION);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));
}

/**
 * Test 18: libspdm_send_receive_data exchanges application data in an established session.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS. The Responder receives the application data
 *                    of the request, and the Requester receives that of the response.
 **/
static void req_communication_case18(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t response[sizeof(m_app_response)];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x12;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);

    session_id = m_session_id;
    response_size = sizeof(response);
    status = libspdm_send_receive_data(spdm_context, &session_id, true,
                                       m_app_request, sizeof(m_app_request),
                                       response, &response_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_true(m_request_is_app_message);
    assert_int_equal(m_request_size, sizeof(m_app_request));
    assert_memory_equal(m_request, m_app_request, sizeof(m_app_request));
    assert_int_equal(response_size, sizeof(m_app_response));
    assert_memory_equal(response, m_app_response, sizeof(m_app_response));

    libspdm_free_session_id(spdm_context, m_session_id);
}

/**
 * Test 19: The Requester cannot acquire the sender buffer for application data.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_ACQUIRE_FAIL without sending a
 *                    request.
 **/
static void req_communication_case19(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t response[sizeof(m_app_response)];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x13;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);

    session_id = m_session_id;
    response_size = sizeof(response);
    /* {ERROR} Acquiring the sender buffer fails. */
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);
    status = libspdm_send_receive_data(spdm_context, &session_id, true,
                                       m_app_request, sizeof(m_app_request),
                                       response, &response_size);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);
    assert_int_equal(status, LIBSPDM_STATUS_ACQUIRE_FAIL);
    assert_int_equal(m_request_count, 0);

    libspdm_free_session_id(spdm_context, m_session_id);
}

/**
 * Test 20: Application data is sent but the Requester cannot acquire the receiver buffer.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_ACQUIRE_FAIL.
 **/
static void req_communication_case20(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t response[sizeof(m_app_response)];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x14;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);

    session_id = m_session_id;
    response_size = sizeof(response);
    /* {ERROR} Acquiring the receiver buffer fails. */
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);
    status = libspdm_send_receive_data(spdm_context, &session_id, true,
                                       m_app_request, sizeof(m_app_request),
                                       response, &response_size);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);
    assert_int_equal(status, LIBSPDM_STATUS_ACQUIRE_FAIL);
    assert_int_equal(m_request_count, 1);
    assert_true(m_request_is_app_message);

    libspdm_free_session_id(spdm_context, m_session_id);
}

/**
 * Test 21: The transport fails to receive the application data of the response.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_RECEIVE_FAIL.
 **/
static void req_communication_case21(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t response[sizeof(m_app_response)];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x15;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);

    session_id = m_session_id;
    response_size = sizeof(response);
    status = libspdm_send_receive_data(spdm_context, &session_id, true,
                                       m_app_request, sizeof(m_app_request),
                                       response, &response_size);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);

    libspdm_free_session_id(spdm_context, m_session_id);
}

/**
 * Test 22: The Requester's buffer is one byte smaller than the application data of the response.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_BUFFER_TOO_SMALL and the
 *                    size of the application data.
 **/
static void req_communication_case22(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t response[sizeof(m_app_response)];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x16;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);

    session_id = m_session_id;
    /* {ERROR} The buffer cannot hold the response. */
    response_size = sizeof(response) - 1;
    status = libspdm_send_receive_data(spdm_context, &session_id, true,
                                       m_app_request, sizeof(m_app_request),
                                       response, &response_size);
    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
    assert_int_equal(response_size, sizeof(m_app_response));

    libspdm_free_session_id(spdm_context, m_session_id);
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

/**
 * Test 23: libspdm_send_receive_data sends GET_VERSION as SPDM data outside a session.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS and the VERSION response unchanged.
 **/
static void req_communication_case23(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_get_version_request_t spdm_request;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;
    const spdm_version_response_t *spdm_response;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x17;

    set_standard_state(spdm_context);

    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 = 0;

    response_size = sizeof(response);
    status = libspdm_send_receive_data(spdm_context, NULL, false,
                                       &spdm_request, sizeof(spdm_request),
                                       response, &response_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_false(m_request_is_secured);
    assert_memory_equal(m_request, &spdm_request, sizeof(spdm_request));
    assert_int_equal(response_size,
                     sizeof(spdm_version_response_t) + sizeof(spdm_version_number_t));
    spdm_response = (const void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_VERSION);
    assert_int_equal(spdm_response->version_number_entry_count, 1);
}

/**
 * Test 24: The Requester cannot acquire the sender buffer for SPDM data.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_ACQUIRE_FAIL without sending a
 *                    request.
 **/
static void req_communication_case24(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_get_version_request_t spdm_request;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x18;

    set_standard_state(spdm_context);

    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 = 0;

    response_size = sizeof(response);
    /* {ERROR} Acquiring the sender buffer fails. */
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);
    status = libspdm_send_receive_data(spdm_context, NULL, false,
                                       &spdm_request, sizeof(spdm_request),
                                       response, &response_size);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_SENDER_BUFFER);
    assert_int_equal(status, LIBSPDM_STATUS_ACQUIRE_FAIL);
    assert_int_equal(m_request_count, 0);
}

/**
 * Test 25: SPDM data is sent but the Requester cannot acquire the receiver buffer.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_ACQUIRE_FAIL.
 **/
static void req_communication_case25(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_get_version_request_t spdm_request;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x19;

    set_standard_state(spdm_context);

    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 = 0;

    response_size = sizeof(response);
    /* {ERROR} Acquiring the receiver buffer fails. */
    libspdm_force_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);
    status = libspdm_send_receive_data(spdm_context, NULL, false,
                                       &spdm_request, sizeof(spdm_request),
                                       response, &response_size);
    libspdm_release_error(LIBSPDM_ERR_ACQUIRE_RECEIVER_BUFFER);
    assert_int_equal(status, LIBSPDM_STATUS_ACQUIRE_FAIL);
    assert_int_equal(m_request_count, 1);
}

/**
 * Test 26: The transport fails to receive the response to SPDM data.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_RECEIVE_FAIL.
 **/
static void req_communication_case26(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_get_version_request_t spdm_request;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1A;

    set_standard_state(spdm_context);

    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 = 0;

    response_size = sizeof(response);
    status = libspdm_send_receive_data(spdm_context, NULL, false,
                                       &spdm_request, sizeof(spdm_request),
                                       response, &response_size);
    assert_int_equal(status, LIBSPDM_STATUS_RECEIVE_FAIL);
}

/**
 * Test 27: The Requester's buffer is one byte smaller than the SPDM response.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_BUFFER_TOO_SMALL and the
 *                    size of the response.
 **/
static void req_communication_case27(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    spdm_get_version_request_t spdm_request;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1B;

    set_standard_state(spdm_context);

    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_10;
    spdm_request.header.request_response_code = SPDM_GET_VERSION;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 = 0;

    /* {ERROR} The buffer cannot hold VERSION. */
    response_size = sizeof(spdm_version_response_t) + sizeof(spdm_version_number_t) - 1;
    status = libspdm_send_receive_data(spdm_context, NULL, false,
                                       &spdm_request, sizeof(spdm_request),
                                       response, &response_size);
    assert_int_equal(status, LIBSPDM_STATUS_BUFFER_TOO_SMALL);
    assert_int_equal(response_size,
                     sizeof(spdm_version_response_t) + sizeof(spdm_version_number_t));
}

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
/**
 * Test 28: The Responder returns an ERROR message with ErrorCode=DecryptError to SPDM data in a
 *          session.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_SESSION_MSG_ERROR and frees
 *                    the session.
 **/
static void req_communication_case28(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    spdm_heartbeat_request_t spdm_request;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1C;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);

    spdm_request.header.spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request.header.request_response_code = SPDM_HEARTBEAT;
    spdm_request.header.param1 = 0;
    spdm_request.header.param2 = 0;

    session_id = m_session_id;
    response_size = sizeof(response);
    status = libspdm_send_receive_data(spdm_context, &session_id, false,
                                       &spdm_request, sizeof(spdm_request),
                                       response, &response_size);
    assert_int_equal(status, LIBSPDM_STATUS_SESSION_MSG_ERROR);
    assert_true(m_request_is_secured);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

#if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
/**
 * Test 29: libspdm_start_session with PSK_EXCHANGE to a Responder that does not support a context.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS without sending PSK_FINISH, and the session is
 *                    established.
 **/
static void req_communication_case29(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1D;

    set_connection_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER;

    status = libspdm_start_session(spdm_context, true, LIBSPDM_TEST_PSK_HINT_STRING,
                                   sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
                                   SPDM_PSK_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
                                   &session_id, &heartbeat_period, measurement_hash);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(session_id, m_session_id);
    assert_int_equal(m_request_count, 1);
    assert_false(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_PSK_EXCHANGE);
    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    assert_non_null(session_info);
    assert_int_equal(
        libspdm_secured_message_get_session_state(session_info->secured_message_context),
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_free_session_id(spdm_context, session_id);
}

/**
 * Test 30: libspdm_start_session with PSK_EXCHANGE to a Responder that supports a context.
 * Expected Behavior: Returns LIBSPDM_STATUS_SUCCESS after PSK_FINISH is sent in the session, and
 *                    the session is established.
 **/
static void req_communication_case30(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1E;

    set_connection_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER;

    status = libspdm_start_session(spdm_context, true, LIBSPDM_TEST_PSK_HINT_STRING,
                                   sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
                                   SPDM_PSK_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
                                   &session_id, &heartbeat_period, measurement_hash);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(session_id, m_session_id);
    assert_int_equal(m_request_count, 2);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_PSK_FINISH);
    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    assert_non_null(session_info);
    assert_int_equal(
        libspdm_secured_message_get_session_state(session_info->secured_message_context),
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_free_session_id(spdm_context, session_id);
}

/**
 * Test 31: libspdm_start_session_exchange with PSK_EXCHANGE to a Responder that supports a context,
 *          followed by libspdm_start_session_finish.
 * Expected Behavior: The exchange returns LIBSPDM_STATUS_SUCCESS with the session handshaking. The
 *                    finish returns LIBSPDM_STATUS_SUCCESS after PSK_FINISH, and the session is
 *                    established.
 **/
static void req_communication_case31(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1F;

    set_connection_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER;

    status = libspdm_start_session_exchange(
        spdm_context, true, LIBSPDM_TEST_PSK_HINT_STRING, sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
        SPDM_PSK_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
        &session_id, &heartbeat_period, measurement_hash,
        NULL, 0, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(session_id, m_session_id);
    assert_int_equal(m_request_count, 1);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_PSK_EXCHANGE);
    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    assert_non_null(session_info);
    assert_int_equal(
        libspdm_secured_message_get_session_state(session_info->secured_message_context),
        LIBSPDM_SESSION_STATE_HANDSHAKING);

    status = libspdm_start_session_finish(spdm_context, session_id, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_request_count, 2);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_PSK_FINISH);
    assert_int_equal(
        libspdm_secured_message_get_session_state(session_info->secured_message_context),
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_free_session_id(spdm_context, session_id);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */

/**
 * Test 32: libspdm_start_session_exchange with PSK_EXCHANGE to a Responder that does not support a
 *          context, followed by libspdm_start_session_finish.
 * Expected Behavior: The exchange returns LIBSPDM_STATUS_SUCCESS with the session established. The
 *                    finish returns LIBSPDM_STATUS_SUCCESS without sending PSK_FINISH.
 *                    Skipped when PSK_CAP support is compiled out.
 **/
static void req_communication_case32(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x20;

    set_connection_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER;

    status = libspdm_start_session_exchange(
        spdm_context, true, LIBSPDM_TEST_PSK_HINT_STRING, sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
        SPDM_PSK_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
        &session_id, &heartbeat_period, measurement_hash,
        NULL, 0, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(session_id, m_session_id);
    assert_int_equal(m_request_count, 1);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_PSK_EXCHANGE);
    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    assert_non_null(session_info);
    assert_int_equal(
        libspdm_secured_message_get_session_state(session_info->secured_message_context),
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    status = libspdm_start_session_finish(spdm_context, session_id, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_request_count, 1);
    assert_int_equal(
        libspdm_secured_message_get_session_state(session_info->secured_message_context),
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_free_session_id(spdm_context, session_id);
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */
}

/**
 * Test 33: libspdm_start_session_exchange with KEY_EXCHANGE to a Responder that requests mutual
 *          authentication with the encapsulated GET_DIGESTS flow and selects slot 1 in
 *          ENCAPSULATED_RESPONSE_ACK, followed by libspdm_start_session_finish.
 * Expected Behavior: Both return LIBSPDM_STATUS_SUCCESS. FINISH is for slot 1, and the session is
 *                    established.
 *                    Skipped when KEY_EX_CAP, MUT_AUTH_CAP, ENCAP_CAP or CERT_CAP support is
 *                    compiled out.
 **/
static void req_communication_case33(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    libspdm_session_info_t *session_info;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *local_cert_chain;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x21;

    local_cert_chain = set_mut_auth_connection_state(spdm_context);

    status = libspdm_start_session_exchange(
        spdm_context, false, NULL, 0, SPDM_KEY_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
        &session_id, &heartbeat_period, measurement_hash,
        NULL, 0, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(session_id, m_session_id);
    assert_int_equal(m_request_count, 2);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_DELIVER_ENCAPSULATED_RESPONSE);

    status = libspdm_start_session_finish(spdm_context, session_id, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(m_request_count, 3);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code, SPDM_FINISH);
    assert_int_equal(((spdm_message_header_t *)m_request)->param2, m_encap_req_slot_id);
    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    assert_non_null(session_info);
    assert_int_equal(
        libspdm_secured_message_get_session_state(session_info->secured_message_context),
        LIBSPDM_SESSION_STATE_ESTABLISHED);

    libspdm_free_session_id(spdm_context, session_id);
    clear_mut_auth_connection_state(spdm_context, local_cert_chain);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (...) */
}

/**
 * Test 34: The Responder answers application data with application data whose second and third
 *          bytes are those of an ERROR message with ErrorCode=DecryptError.
 * Expected Behavior: libspdm_send_receive_data returns LIBSPDM_STATUS_SUCCESS and the application
 *                    data, and the session remains.
 **/
static void req_communication_case34(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t response[sizeof(m_app_response_decrypt_error)];
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x22;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);

    session_id = m_session_id;
    response_size = sizeof(response);
    status = libspdm_send_receive_data(spdm_context, &session_id, true,
                                       m_app_request, sizeof(m_app_request),
                                       response, &response_size);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(m_app_response_decrypt_error));
    assert_memory_equal(response, m_app_response_decrypt_error,
                        sizeof(m_app_response_decrypt_error));
    assert_non_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));

    libspdm_free_session_id(spdm_context, m_session_id);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 35: libspdm_start_session_finish with an invalid session ID.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_STATE_LOCAL.
 * Skipped if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP and LIBSPDM_ENABLE_CAPABILITY_PSK_CAP are both
 * disabled.
 **/
static void req_communication_case35(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x23;

    set_connection_state(spdm_context);

    session_id = 0xFFFFFFFF;
    status = libspdm_start_session_finish(spdm_context, session_id, NULL, 0, NULL, NULL);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
}

/**
 * Test 36: libspdm_send_spdm_request with an invalid session ID when HANDSHAKE_IN_THE_CLEAR_CAP is set.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_STATE_LOCAL.
 **/
static void req_communication_case36(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    spdm_message_header_t request;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x24;

    set_connection_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;

    session_id = 0xFFFFFFFF;
    libspdm_zero_mem(&request, sizeof(request));
    request.spdm_version = SPDM_MESSAGE_VERSION_12;
    request.request_response_code = SPDM_GET_VERSION;

    status = libspdm_send_spdm_request(spdm_context, &session_id, sizeof(request), &request);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
}

/**
 * Test 37: libspdm_receive_spdm_response with an invalid session ID when HANDSHAKE_IN_THE_CLEAR_CAP is set.
 * Expected Behavior: Returns LIBSPDM_STATUS_INVALID_STATE_LOCAL.
 **/
static void req_communication_case37(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    void *response;
    size_t response_size;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x25;

    set_connection_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP;

    session_id = 0xFFFFFFFF;
    response = NULL;
    response_size = 0;

    status = libspdm_receive_spdm_response(spdm_context, &session_id, &response_size, &response);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_STATE_LOCAL);
}

/**
 * Test 38: libspdm_start_session with KEY_EXCHANGE to a Responder that requests mutual
 *          authentication with the encapsulated GET_DIGESTS flow, and then encapsulates CHALLENGE
 *          in ENCAPSULATED_RESPONSE_ACK. DSP0274 allows only GET_DIGESTS and GET_CERTIFICATE in
 *          session-based mutual authentication, and the Requester shall terminate the session if
 *          it receives other requests.
 * Expected Behavior: The Requester answers CHALLENGE with ERROR(UnexpectedRequest), returns
 *                    LIBSPDM_STATUS_INVALID_MSG_FIELD without sending FINISH, and frees the
 *                    session.
 *                    Skipped when KEY_EX_CAP, MUT_AUTH_CAP, ENCAP_CAP or CERT_CAP support is
 *                    compiled out.
 **/
static void req_communication_case38(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *local_cert_chain;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x26;

    local_cert_chain = set_mut_auth_connection_state(spdm_context);

    status = libspdm_start_session(spdm_context, false, NULL, 0,
                                   SPDM_KEY_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
                                   &session_id, &heartbeat_period, measurement_hash);
    assert_int_equal(status, LIBSPDM_STATUS_INVALID_MSG_FIELD);
    assert_int_equal(m_request_count, 3);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_DELIVER_ENCAPSULATED_RESPONSE);
    assert_int_equal(get_delivered_response()->request_response_code, SPDM_ERROR);
    assert_int_equal(get_delivered_response()->param1, SPDM_ERROR_CODE_UNEXPECTED_REQUEST);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, session_id));

    clear_mut_auth_connection_state(spdm_context, local_cert_chain);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (...) */
}

/**
 * Test 39: The Responder answers HEARTBEAT with ERROR(ResponseNotReady), and then RESPOND_IF_READY
 *          with ERROR(DecryptError).
 * Expected Behavior: libspdm_heartbeat returns LIBSPDM_STATUS_SESSION_MSG_ERROR and the session is
 *                    freed.
 *                    Skipped when HBEAT_CAP or RESPOND_IF_READY support is compiled out.
 **/
static void req_communication_case39(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP) && (LIBSPDM_RESPOND_IF_READY_SUPPORT) && \
    ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x27;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HBEAT_CAP;
    spdm_context->session_info[0].heartbeat_period = 1;

    status = libspdm_heartbeat(spdm_context, m_session_id);
    assert_int_equal(status, LIBSPDM_STATUS_SESSION_MSG_ERROR);
    assert_int_equal(m_request_count, 2);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_RESPOND_IF_READY);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP) && (...) */
}

/**
 * Test 40: The Responder answers PSK_FINISH with ERROR(ResponseNotReady), and then RESPOND_IF_READY
 *          with ERROR(DecryptError). PSK_FINISH frees the session when it fails.
 * Expected Behavior: libspdm_start_session returns LIBSPDM_STATUS_SESSION_MSG_ERROR and the session
 *                    is freed only once.
 *                    Skipped when PSK_CAP or RESPOND_IF_READY support is compiled out.
 **/
static void req_communication_case40(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) && (LIBSPDM_RESPOND_IF_READY_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x28;

    set_connection_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER;

    status = libspdm_start_session(spdm_context, true, LIBSPDM_TEST_PSK_HINT_STRING,
                                   sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
                                   SPDM_PSK_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
                                   &session_id, &heartbeat_period, measurement_hash);
    assert_int_equal(status, LIBSPDM_STATUS_SESSION_MSG_ERROR);
    assert_int_equal(m_request_count, 3);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_RESPOND_IF_READY);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) && (LIBSPDM_RESPOND_IF_READY_SUPPORT) */
}

/**
 * Test 41: The Responder answers HEARTBEAT with ERROR(LargeResponse), and then CHUNK_GET with
 *          ERROR(DecryptError).
 * Expected Behavior: libspdm_heartbeat returns LIBSPDM_STATUS_SESSION_MSG_ERROR and the session is
 *                    freed.
 *                    Skipped when HBEAT_CAP or CHUNK_CAP support is compiled out.
 **/
static void req_communication_case41(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP) && \
    ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x29;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HBEAT_CAP |
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HBEAT_CAP |
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    spdm_context->session_info[0].heartbeat_period = 1;

    status = libspdm_heartbeat(spdm_context, m_session_id);
    assert_int_equal(status, LIBSPDM_STATUS_SESSION_MSG_ERROR);
    assert_int_equal(m_request_count, 2);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code, SPDM_CHUNK_GET);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));
    assert_false(spdm_context->chunk_context.get.chunk_in_use);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_HBEAT_CAP) && (...) */
}

/**
 * Test 42: The Requester sends a large request in a session, and the Responder answers the first
 *          CHUNK_SEND with ERROR(DecryptError).
 * Expected Behavior: libspdm_send_spdm_request returns LIBSPDM_STATUS_SESSION_MSG_ERROR and the
 *                    session is freed.
 *                    Skipped when CHUNK_CAP support is compiled out.
 **/
static void req_communication_case42(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP) && \
    ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t data_transfer_size;
    uint8_t request[2 * SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12];
    spdm_message_header_t *spdm_request;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2A;

    set_session_state(spdm_context, LIBSPDM_SESSION_STATE_ESTABLISHED, false);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP;
    spdm_context->local_context.capability.flags |= SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP;
    data_transfer_size = spdm_context->connection_info.capability.data_transfer_size;
    spdm_context->connection_info.capability.data_transfer_size =
        SPDM_MIN_DATA_TRANSFER_SIZE_VERSION_12;

    libspdm_zero_mem(request, sizeof(request));
    spdm_request = (void *)request;
    spdm_request->spdm_version = SPDM_MESSAGE_VERSION_12;
    spdm_request->request_response_code = SPDM_VENDOR_DEFINED_REQUEST;

    status = libspdm_send_spdm_request(spdm_context, &m_session_id, sizeof(request), request);
    assert_int_equal(status, LIBSPDM_STATUS_SESSION_MSG_ERROR);
    assert_int_equal(m_request_count, 1);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code, SPDM_CHUNK_SEND);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));
    assert_false(spdm_context->chunk_context.send.chunk_in_use);

    spdm_context->connection_info.capability.data_transfer_size = data_transfer_size;
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP) && (...) */
}

/**
 * Test 43: The Responder answers FINISH with ERROR(ResponseNotReady), and then RESPOND_IF_READY with
 *          ERROR(DecryptError). FINISH frees the session when it fails.
 * Expected Behavior: libspdm_start_session returns LIBSPDM_STATUS_SESSION_MSG_ERROR and the session
 *                    is freed only once.
 *                    Skipped when KEY_EX_CAP, MUT_AUTH_CAP, ENCAP_CAP, CERT_CAP or RESPOND_IF_READY
 *                    support is compiled out.
 **/
static void req_communication_case43(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP) && \
    (LIBSPDM_RESPOND_IF_READY_SUPPORT)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *local_cert_chain;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2B;

    local_cert_chain = set_mut_auth_connection_state(spdm_context);

    status = libspdm_start_session(spdm_context, false, NULL, 0,
                                   SPDM_KEY_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
                                   &session_id, &heartbeat_period, measurement_hash);
    assert_int_equal(status, LIBSPDM_STATUS_SESSION_MSG_ERROR);
    assert_true(m_request_is_secured);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_RESPOND_IF_READY);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));

    clear_mut_auth_connection_state(spdm_context, local_cert_chain);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (...) */
}

/**
 * Test 44: PSK_FINISH_RSP is corrupted in transit, so the Requester cannot decrypt it. The session is
 *          freed when the response is received, and PSK_FINISH frees the session when it fails.
 * Expected Behavior: libspdm_start_session fails and the session is freed only once.
 *                    Skipped when PSK_CAP support is compiled out.
 **/
static void req_communication_case44(void **state)
{
    #if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2C;

    set_connection_state(spdm_context);
    spdm_context->connection_info.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_PSK_CAP_RESPONDER_WITH_CONTEXT;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_REQUEST_FLAGS_PSK_CAP_REQUESTER;

    status = libspdm_start_session(spdm_context, true, LIBSPDM_TEST_PSK_HINT_STRING,
                                   sizeof(LIBSPDM_TEST_PSK_HINT_STRING),
                                   SPDM_PSK_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
                                   &session_id, &heartbeat_period, measurement_hash);
    assert_true(LIBSPDM_STATUS_IS_ERROR(status));
    assert_int_equal(m_request_count, 2);
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code,
                     SPDM_PSK_FINISH);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));
    #else
    skip();
    #endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */
}

/**
 * Test 45: FINISH_RSP is corrupted in transit, so the Requester cannot decrypt it. The session is
 *          freed when the response is received, and FINISH frees the session when it fails.
 * Expected Behavior: libspdm_start_session fails and the session is freed only once.
 *                    Skipped when KEY_EX_CAP, MUT_AUTH_CAP, ENCAP_CAP or CERT_CAP support is
 *                    compiled out.
 **/
static void req_communication_case45(void **state)
{
    #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_ENABLE_CAPABILITY_CERT_CAP)
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    uint32_t session_id;
    uint8_t heartbeat_period;
    uint8_t measurement_hash[LIBSPDM_MAX_HASH_SIZE];
    void *local_cert_chain;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2D;

    local_cert_chain = set_mut_auth_connection_state(spdm_context);

    status = libspdm_start_session(spdm_context, false, NULL, 0,
                                   SPDM_KEY_EXCHANGE_REQUEST_NO_MEASUREMENT_SUMMARY_HASH, 0, 0,
                                   &session_id, &heartbeat_period, measurement_hash);
    assert_true(LIBSPDM_STATUS_IS_ERROR(status));
    assert_int_equal(((spdm_message_header_t *)m_request)->request_response_code, SPDM_FINISH);
    assert_null(libspdm_get_session_info_via_session_id(spdm_context, m_session_id));

    clear_mut_auth_connection_state(spdm_context, local_cert_chain);
    #else
    skip();
    #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) && (...) */
}

int libspdm_req_communication_test(void)
{
    const struct CMUnitTest test_cases[] = {
        cmocka_unit_test(req_communication_case1),
        cmocka_unit_test(req_communication_case2),
        cmocka_unit_test(req_communication_case3),
        cmocka_unit_test(req_communication_case4),
        cmocka_unit_test(req_communication_case5),
        cmocka_unit_test(req_communication_case6),
        cmocka_unit_test(req_communication_case7),
        cmocka_unit_test(req_communication_case8),
        cmocka_unit_test(req_communication_case9),
        cmocka_unit_test(req_communication_case10),
        #if LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP
        cmocka_unit_test(req_communication_case11),
        cmocka_unit_test(req_communication_case12),
        cmocka_unit_test(req_communication_case13),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP */
        #if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
        cmocka_unit_test(req_communication_case14),
        cmocka_unit_test(req_communication_case15),
        cmocka_unit_test(req_communication_case16),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */
        #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
        cmocka_unit_test(req_communication_case17),
        cmocka_unit_test(req_communication_case18),
        cmocka_unit_test(req_communication_case19),
        cmocka_unit_test(req_communication_case20),
        cmocka_unit_test(req_communication_case21),
        cmocka_unit_test(req_communication_case22),
        #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
        cmocka_unit_test(req_communication_case23),
        cmocka_unit_test(req_communication_case24),
        cmocka_unit_test(req_communication_case25),
        cmocka_unit_test(req_communication_case26),
        cmocka_unit_test(req_communication_case27),
        #if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
        cmocka_unit_test(req_communication_case28),
        #endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */
        #if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
        cmocka_unit_test(req_communication_case29),
        cmocka_unit_test(req_communication_case30),
        cmocka_unit_test(req_communication_case31),
        #endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */
        cmocka_unit_test(req_communication_case32),
        cmocka_unit_test(req_communication_case33),
        cmocka_unit_test(req_communication_case34),
        cmocka_unit_test(req_communication_case35),
        cmocka_unit_test(req_communication_case36),
        cmocka_unit_test(req_communication_case37),
        cmocka_unit_test(req_communication_case38),
        cmocka_unit_test(req_communication_case39),
        cmocka_unit_test(req_communication_case40),
        cmocka_unit_test(req_communication_case41),
        cmocka_unit_test(req_communication_case42),
        cmocka_unit_test(req_communication_case43),
        cmocka_unit_test(req_communication_case44),
        cmocka_unit_test(req_communication_case45),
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
