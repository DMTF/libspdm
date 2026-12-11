/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_responder_lib.h"

#if (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT)

libspdm_return_t libspdm_get_encap_request_get_certificate(void *context,
                                                           const uint32_t *session_id,
                                                           uint8_t req_slot_id,
                                                           size_t cert_chain_size,
                                                           void *cert_chain,
                                                           size_t *encap_request_size,
                                                           void *encap_request)
{
    libspdm_context_t *spdm_context;
    libspdm_encap_context_t *encap_context;

    spdm_context = context;

    if ((cert_chain == NULL) || (cert_chain_size == 0)) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    if (req_slot_id >= SPDM_MAX_SLOT_COUNT) {
        /* The slot indexes per-slot state of SPDM_MAX_SLOT_COUNT entries, in which the
         * Requester's certificate chain is recorded once retrieved. GET_CERTIFICATE has no slot
         * value that designates a provisioned public key. */
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    encap_context = libspdm_get_encap_context(spdm_context, session_id);
    if (encap_context == NULL) {
        /* session_id does not refer to an existing session. */
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    /* This starts a fresh retrieval of the Requester's certificate chain. libspdm issues the
     * remaining requests itself, accumulating into this buffer. */
    encap_context->payload_buffer = cert_chain;
    encap_context->payload_buffer_max_size = cert_chain_size;
    encap_context->payload_buffer_size = 0;

    return libspdm_get_encap_request_get_certificate_continue(
        spdm_context, session_id, req_slot_id, encap_request_size, encap_request);
}

/**
 * Returns the Length to ask for in an encapsulated GET_CERTIFICATE request: as much of the
 * certificate chain as a DELIVER_ENCAPSULATED_RESPONSE to the Responder can carry.
 *
 * @param  spdm_context          A pointer to the SPDM context.
 * @param  rsp_msg_header_size   The size of the CERTIFICATE response's header.
 * @param  use_large_cert_chain  Whether the request uses the large certificate chain format.
 **/
static uint32_t libspdm_get_encap_certificate_length(libspdm_context_t *spdm_context,
                                                     uint32_t rsp_msg_header_size,
                                                     bool use_large_cert_chain)
{
    uint32_t max_message_size;
    uint32_t length;

    max_message_size = spdm_context->local_context.capability.max_spdm_msg_size;
    /* Without chunking the DELIVER_ENCAPSULATED_RESPONSE must fit in the Responder's
     * DataTransferSize. */
    if (!libspdm_is_capabilities_flag_supported(
            spdm_context, false, SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CHUNK_CAP,
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CHUNK_CAP)) {
        max_message_size = LIBSPDM_MIN(max_message_size,
                                       spdm_context->local_context.capability.data_transfer_size);
    }

    /* certificate response is encapsulate in deliver encapsulated response msg */
    length = max_message_size - sizeof(spdm_deliver_encapsulated_response_request_t) -
             rsp_msg_header_size;
    if (!use_large_cert_chain) {
        length = LIBSPDM_MIN(length, SPDM_MAX_CERTIFICATE_CHAIN_SIZE);
    }

    return length;
}

libspdm_return_t libspdm_get_encap_request_get_certificate_continue(
    libspdm_context_t *context,
    const uint32_t *session_id,
    uint8_t req_slot_id,
    size_t *encap_request_size,
    void *encap_request)
{
    libspdm_encap_context_t *encap_context;
    libspdm_context_t *spdm_context;
    spdm_get_certificate_large_request_t *spdm_request;
    libspdm_return_t status;
    uint32_t req_msg_length;
    uint32_t req_msg_offset;
    bool use_large_cert_chain;
    uint32_t req_msg_header_size;
    uint32_t rsp_msg_header_size;

    spdm_context = context;

    encap_context = libspdm_get_encap_context(spdm_context, session_id);
    if (encap_context == NULL) {
        /* session_id does not refer to an existing session. */
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    encap_context->has_last_encap_request = false;

    if (libspdm_get_connection_version(spdm_context) < SPDM_MESSAGE_VERSION_11) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    if (!libspdm_is_capabilities_flag_supported(
            spdm_context, false,
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_CERT_CAP, 0)) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    if ((libspdm_get_connection_version (spdm_context) >= SPDM_MESSAGE_VERSION_14) &&
        libspdm_is_capabilities_flag_supported(
            spdm_context, false,
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_LARGE_RESP_CAP, 0)) {
        use_large_cert_chain = true;
        encap_context->use_large_cert_chain = true;
    } else {
        use_large_cert_chain = false;
        encap_context->use_large_cert_chain = false;
    }

    if (use_large_cert_chain) {
        req_msg_header_size = sizeof(spdm_get_certificate_large_request_t);
        rsp_msg_header_size = sizeof(spdm_certificate_large_response_t);
    } else {
        req_msg_header_size = sizeof(spdm_get_certificate_request_t);
        rsp_msg_header_size = sizeof(spdm_certificate_response_t);
    }

    LIBSPDM_ASSERT(*encap_request_size >= req_msg_header_size);
    *encap_request_size = req_msg_header_size;

    spdm_request = encap_request;

    spdm_request->header.spdm_version = libspdm_get_connection_version (spdm_context);
    spdm_request->header.request_response_code = SPDM_GET_CERTIFICATE;
    spdm_request->header.param1 = req_slot_id;
    spdm_request->header.param2 = 0;
    req_msg_offset = (uint32_t)encap_context->payload_buffer_size;

    req_msg_length = libspdm_get_encap_certificate_length(spdm_context, rsp_msg_header_size,
                                                          use_large_cert_chain);

    if (use_large_cert_chain) {
        spdm_request->header.param1 |= SPDM_GET_CERTIFICATE_REQUEST_LARGE_CERT_CHAIN;
        spdm_request->offset = 0;
        spdm_request->length = 0;
        spdm_request->large_offset = req_msg_offset;
        spdm_request->large_length = req_msg_length;
    } else {
        spdm_request->offset = (uint16_t)req_msg_offset;
        spdm_request->length = (uint16_t)req_msg_length;
    }
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "request (offset 0x%x, size 0x%x):\n",
                   req_msg_offset, req_msg_length));

    /* Cache data*/
    status = libspdm_append_message_mut_b(spdm_context, spdm_request, *encap_request_size);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return LIBSPDM_STATUS_BUFFER_FULL;
    }

    encap_context->req_slot_id = req_slot_id;
    libspdm_copy_mem(&encap_context->last_encap_request_header,
                     sizeof(encap_context->last_encap_request_header),
                     &spdm_request->header, sizeof(spdm_message_header_t));
    encap_context->has_last_encap_request = true;

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Determines whether a mutual authentication other than the one that encap_context belongs to is
 * in progress. Its CHALLENGE_AUTH or FINISH is verified against the certificate chains already
 * recorded, so no other flow can replace one until it ends.
 *
 * @param  spdm_context   A pointer to the SPDM context.
 * @param  encap_context  The encapsulated context of the flow that retrieved a certificate chain.
 *
 * @retval true   Another mutual authentication is in progress.
 * @retval false  No other mutual authentication is in progress.
 **/
static bool libspdm_is_other_mut_auth_in_progress(libspdm_context_t *spdm_context,
                                                  const libspdm_encap_context_t *encap_context)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_session_info_t *session_info;
    size_t index;
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    if (encap_context != &spdm_context->encap_context) {
        /* A basic flow is in progress until it ends, including while ResponseNotReady has
         * suspended it. */
        if (spdm_context->encap_context.flow_type == LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH) {
            return true;
        }
        #if LIBSPDM_RESPOND_IF_READY_SUPPORT
        if (spdm_context->encap_context.response_not_ready &&
            (spdm_context->encap_context.response_not_ready_flow_type ==
             LIBSPDM_ENCAP_FLOW_BASIC_MUT_AUTH)) {
            return true;
        }
        #endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
    }

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    /* A session that requested mutual authentication is in progress until FINISH completes its
     * handshake. Only its own session-based flow can record a certificate chain meanwhile. */
    for (index = 0; index < LIBSPDM_MAX_SESSION_COUNT; index++) {
        session_info = &spdm_context->session_info[index];
        if ((session_info->session_id == INVALID_SESSION_ID) ||
            (session_info->mut_auth_requested == 0) ||
            (libspdm_secured_message_get_session_state(session_info->secured_message_context) !=
             LIBSPDM_SESSION_STATE_HANDSHAKING)) {
            continue;
        }
        if ((encap_context == &session_info->encap_context) &&
            (encap_context->flow_type == LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH)) {
            continue;
        }
        return true;
    }
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    return false;
}

/**
 * Determines whether recording a certificate chain would replace a different certificate chain
 * that is already recorded for the slot.
 *
 * @param  spdm_context     A pointer to the SPDM context.
 * @param  slot_id          The slot that the certificate chain would be recorded for.
 * @param  cert_chain       The certificate chain.
 * @param  cert_chain_size  The size, in bytes, of cert_chain.
 *
 * @retval true   A different certificate chain is recorded for the slot.
 * @retval false  No certificate chain, or the same certificate chain, is recorded for the slot.
 **/
static bool libspdm_replaces_recorded_cert_chain(libspdm_context_t *spdm_context,
                                                 uint8_t slot_id,
                                                 const uint8_t *cert_chain,
                                                 size_t cert_chain_size)
{
    const libspdm_peer_used_cert_chain_t *peer_used_cert_chain;
#if !LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    uint8_t cert_chain_hash[LIBSPDM_MAX_HASH_SIZE];
#endif /* !LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

    peer_used_cert_chain = &spdm_context->connection_info.peer_used_cert_chain[slot_id];

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    if (peer_used_cert_chain->buffer_size == 0) {
        return false;
    }
    return (peer_used_cert_chain->buffer_size != cert_chain_size) ||
           !libspdm_consttime_is_mem_equal(peer_used_cert_chain->buffer, cert_chain,
                                           cert_chain_size);
#else
    if (peer_used_cert_chain->buffer_hash_size == 0) {
        return false;
    }
    if (!libspdm_hash_all(spdm_context->connection_info.algorithm.base_hash_algo,
                          cert_chain, cert_chain_size, cert_chain_hash)) {
        /* The certificate chains cannot be compared, so they are treated as different. */
        return true;
    }
    return !libspdm_consttime_is_mem_equal(peer_used_cert_chain->buffer_hash, cert_chain_hash,
                                           peer_used_cert_chain->buffer_hash_size);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
}

libspdm_return_t libspdm_process_encap_response_certificate(
    libspdm_context_t *spdm_context, size_t encap_response_size,
    const void *encap_response, bool *need_continue)
{
    libspdm_encap_context_t *encap_context;
    const spdm_certificate_large_response_t *spdm_response;
    size_t spdm_response_size;
    bool result;
    libspdm_return_t status;
    uint32_t request_offset;
    uint8_t slot_id;
    uint8_t *cert_chain_buffer;
    size_t cert_chain_buffer_size;
    size_t cert_chain_buffer_max_size;
    uint8_t cert_model;
    uint32_t rsp_msg_portion_length;
    uint32_t rsp_msg_remainder_length;
    bool use_large_cert_chain;
    uint32_t rsp_msg_header_size;
    uint32_t max_cert_chain_size;
    uint32_t req_msg_length;

    spdm_response = encap_response;
    spdm_response_size = encap_response_size;

    if (spdm_response_size < sizeof(spdm_message_header_t)) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }
    if (spdm_response->header.spdm_version != libspdm_get_connection_version (spdm_context)) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }
    if (spdm_response->header.request_response_code == SPDM_ERROR) {
        status = libspdm_handle_encap_error_response_main(spdm_response->header.param1);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return status;
        }
    } else if (spdm_response->header.request_response_code != SPDM_CERTIFICATE) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }
    encap_context = libspdm_get_encap_context_via_last_request(spdm_context);

    cert_chain_buffer = (uint8_t *)encap_context->payload_buffer;
    cert_chain_buffer_size = encap_context->payload_buffer_size;
    cert_chain_buffer_max_size = encap_context->payload_buffer_max_size;

    use_large_cert_chain = encap_context->use_large_cert_chain;
    if (use_large_cert_chain) {
        if ((spdm_response->header.param1 & SPDM_CERTIFICATE_RESPONSE_LARGE_CERT_CHAIN) == 0) {
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
    } else {
        if ((spdm_response->header.spdm_version >= SPDM_MESSAGE_VERSION_14) &&
            ((spdm_response->header.param1 & SPDM_CERTIFICATE_RESPONSE_LARGE_CERT_CHAIN) != 0)) {
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
    }

    if (use_large_cert_chain) {
        max_cert_chain_size = SPDM_MAX_CERTIFICATE_CHAIN_SIZE_14;
        rsp_msg_header_size = sizeof(spdm_certificate_large_response_t);
    } else {
        max_cert_chain_size = SPDM_MAX_CERTIFICATE_CHAIN_SIZE;
        rsp_msg_header_size = sizeof(spdm_certificate_response_t);
    }

    req_msg_length = libspdm_get_encap_certificate_length(spdm_context, rsp_msg_header_size,
                                                          use_large_cert_chain);

    if (encap_response_size < rsp_msg_header_size) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }
    if (use_large_cert_chain) {
        rsp_msg_portion_length = spdm_response->large_portion_length;
        rsp_msg_remainder_length = spdm_response->large_remainder_length;
    } else {
        rsp_msg_portion_length = spdm_response->portion_length;
        rsp_msg_remainder_length = spdm_response->remainder_length;
    }

    if ((rsp_msg_portion_length > req_msg_length) ||
        (rsp_msg_portion_length == 0)) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    request_offset = (uint32_t)cert_chain_buffer_size;

    if (rsp_msg_portion_length > max_cert_chain_size - request_offset) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }
    if (rsp_msg_remainder_length > max_cert_chain_size - request_offset - rsp_msg_portion_length) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }
    if (request_offset == 0) {
        encap_context->cert_chain_total_len = rsp_msg_portion_length + rsp_msg_remainder_length;
    } else if (encap_context->cert_chain_total_len !=
               request_offset + rsp_msg_portion_length + rsp_msg_remainder_length) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }
    slot_id = encap_context->req_slot_id;
    if ((spdm_response->header.param1 & SPDM_CERTIFICATE_RESPONSE_SLOT_ID_MASK) != slot_id) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    if (encap_context->cert_chain_total_len >
        sizeof(spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer)) {
        return LIBSPDM_STATUS_BUFFER_FULL;
    }
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */
    if (spdm_response->header.spdm_version >= SPDM_MESSAGE_VERSION_13) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "cert_info - 0x%02x\n",
                       spdm_response->header.param2));
        cert_model = spdm_response->header.param2 &
                     SPDM_CERTIFICATE_RESPONSE_ATTRIBUTES_CERTIFICATE_INFO_MASK;
        if (spdm_context->connection_info.multi_key_conn_req) {
            if (cert_model > SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT) {
                return LIBSPDM_STATUS_INVALID_MSG_FIELD;
            }
            if ((slot_id == 0) &&
                (cert_model == SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT)) {
                return LIBSPDM_STATUS_INVALID_MSG_FIELD;
            }
            if ((cert_model == SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE) &&
                (spdm_response->portion_length != 0)) {
                return LIBSPDM_STATUS_INVALID_MSG_FIELD;
            }
        } else {
            if (cert_model != SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE) {
                return LIBSPDM_STATUS_INVALID_MSG_FIELD;
            }
        }
        /* The certificate model is recorded with the certificate chain, so it must be the same in
         * every CERTIFICATE response that carries the chain. */
        if (request_offset == 0) {
            encap_context->cert_model = cert_model;
        } else if (encap_context->cert_model != cert_model) {
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
        if ((spdm_context->connection_info.peer_cert_info[slot_id] !=
             SPDM_CERTIFICATE_INFO_CERT_MODEL_NONE) &&
            (spdm_context->connection_info.peer_cert_info[slot_id] != cert_model)) {
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
    }

    if (spdm_response_size < rsp_msg_header_size + rsp_msg_portion_length) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }
    spdm_response_size = rsp_msg_header_size + rsp_msg_portion_length;

    /* Cache data*/

    status = libspdm_append_message_mut_b(spdm_context, spdm_response, spdm_response_size);
    if (LIBSPDM_STATUS_IS_ERROR(status)) {
        return LIBSPDM_STATUS_BUFFER_FULL;
    }

    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "Certificate (offset 0x%x, size 0x%x):\n",
                   request_offset, rsp_msg_portion_length));
    LIBSPDM_INTERNAL_DUMP_HEX((const uint8_t *)spdm_response + rsp_msg_header_size,
                              rsp_msg_portion_length);

    if (cert_chain_buffer_size + rsp_msg_portion_length > cert_chain_buffer_max_size) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "cert_chain buffer too small\n"));
        return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
    }

    libspdm_copy_mem(cert_chain_buffer + cert_chain_buffer_size,
                     cert_chain_buffer_max_size - cert_chain_buffer_size,
                     (const uint8_t *)spdm_response + rsp_msg_header_size,
                     rsp_msg_portion_length);

    cert_chain_buffer_size += rsp_msg_portion_length;
    encap_context->payload_buffer_size = cert_chain_buffer_size;

    if (rsp_msg_remainder_length != 0) {
        *need_continue = true;

        return LIBSPDM_STATUS_SUCCESS;
    }

    *need_continue = false;

    if (libspdm_is_other_mut_auth_in_progress(spdm_context, encap_context) &&
        libspdm_replaces_recorded_cert_chain(spdm_context, slot_id, cert_chain_buffer,
                                             cert_chain_buffer_size)) {
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    if (spdm_context->local_context.verify_peer_spdm_cert_chain != NULL) {
        result = spdm_context->local_context.verify_peer_spdm_cert_chain (
            spdm_context, encap_context->req_slot_id,
            cert_chain_buffer_size, cert_chain_buffer, NULL, NULL);
        if (!result) {
            return LIBSPDM_STATUS_VERIF_FAIL;
        }
    } else {
        result = libspdm_verify_peer_cert_chain_buffer_integrity(
            spdm_context, encap_context->req_slot_id, cert_chain_buffer, cert_chain_buffer_size);
        if (!result) {
            return LIBSPDM_STATUS_VERIF_FAIL;
        }

        /*verify peer cert chain authority*/
        result = libspdm_verify_peer_cert_chain_buffer_authority(
            spdm_context, cert_chain_buffer, cert_chain_buffer_size, NULL, NULL);
        if (!result) {
            status = LIBSPDM_STATUS_VERIF_NO_AUTHORITY;
        }
    }

    slot_id = encap_context->req_slot_id;
    LIBSPDM_ASSERT(slot_id < SPDM_MAX_SLOT_COUNT);
    encap_context->recorded_cert_chain_slot_mask |= (uint8_t)(1 << slot_id);
    if (spdm_response->header.spdm_version >= SPDM_MESSAGE_VERSION_13) {
        spdm_context->connection_info.peer_cert_info[slot_id] = encap_context->cert_model;
    }

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer_size =
        cert_chain_buffer_size;

    libspdm_copy_mem(spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer,
                     sizeof(spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer),
                     cert_chain_buffer, cert_chain_buffer_size);
#else
    result = libspdm_hash_all(
        spdm_context->connection_info.algorithm.base_hash_algo,
        cert_chain_buffer, cert_chain_buffer_size,
        spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer_hash);
    if (!result) {
        return LIBSPDM_STATUS_CRYPTO_ERROR;
    }
    spdm_context->connection_info.peer_used_cert_chain[slot_id].buffer_hash_size =
        libspdm_get_hash_size(spdm_context->connection_info.algorithm.base_hash_algo);

    libspdm_free_peer_leaf_cert_public_key(spdm_context, slot_id);
    if (spdm_context->connection_info.algorithm.req_pqc_asym_alg != 0) {
        result = libspdm_get_pqc_leaf_cert_public_key_from_cert_chain(
            spdm_context->connection_info.algorithm.base_hash_algo,
            spdm_context->connection_info.algorithm.req_pqc_asym_alg,
            cert_chain_buffer, cert_chain_buffer_size,
            &spdm_context->connection_info.peer_used_cert_chain[slot_id].leaf_cert_public_key);
    } else {
        result = libspdm_get_leaf_cert_public_key_from_cert_chain(
            spdm_context->connection_info.algorithm.base_hash_algo,
            spdm_context->connection_info.algorithm.req_base_asym_alg,
            cert_chain_buffer, cert_chain_buffer_size,
            &spdm_context->connection_info.peer_used_cert_chain[slot_id].leaf_cert_public_key);
    }
    if (!result) {
        return LIBSPDM_STATUS_INVALID_CERT;
    }
#endif
    if (status != LIBSPDM_STATUS_VERIF_NO_AUTHORITY) {
        return LIBSPDM_STATUS_SUCCESS;
    } else {
        return LIBSPDM_STATUS_VERIF_NO_AUTHORITY;
    }
}

#endif /* (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && (...) */
