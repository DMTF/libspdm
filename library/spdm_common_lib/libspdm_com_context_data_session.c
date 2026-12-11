/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_secured_message_lib.h"

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
void libspdm_session_info_init(libspdm_context_t *spdm_context,
                               libspdm_session_info_t *session_info,
                               uint32_t session_id, spdm_version_number_t secured_message_version,
                               bool use_psk)
{
    libspdm_session_type_t session_type;
    uint32_t capabilities_flag;

    if (session_id != INVALID_SESSION_ID) {
        if (use_psk) {
            LIBSPDM_ASSERT((spdm_context->max_psk_session_count == 0) ||
                           (spdm_context->current_psk_session_count <
                            spdm_context->max_psk_session_count));
            spdm_context->current_psk_session_count++;
        } else {
            LIBSPDM_ASSERT((spdm_context->max_dhe_session_count == 0) ||
                           (spdm_context->current_dhe_session_count <
                            spdm_context->max_dhe_session_count));
            spdm_context->current_dhe_session_count++;
        }
    } else {
        if (use_psk) {
            if (spdm_context->current_psk_session_count > 0) {
                spdm_context->current_psk_session_count--;
            }
        } else {
            if (spdm_context->current_dhe_session_count > 0) {
                spdm_context->current_dhe_session_count--;
            }
        }
    }

    capabilities_flag = spdm_context->connection_info.capability.flags &
                        spdm_context->local_context.capability.flags;
    switch (capabilities_flag &
            (SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
             SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP)) {
    case 0:
        session_type = LIBSPDM_SESSION_TYPE_NONE;
        break;
    case (SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP |
          SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP):
        session_type = LIBSPDM_SESSION_TYPE_ENC_MAC;
        break;
    case SPDM_GET_CAPABILITIES_REQUEST_FLAGS_MAC_CAP:
        session_type = LIBSPDM_SESSION_TYPE_MAC_ONLY;
        break;
    case SPDM_GET_CAPABILITIES_REQUEST_FLAGS_ENCRYPT_CAP:
        /* Setting ENCRYPT_CAP and clearing MAC_CAP is legal according to DSP0274, and is
         * accepted in CAPABILITIES, but DSP0277 secure messages require MAC_CAP so libspdm
         * refuses to start a session (see KEY_EXCHANGE and PSK_EXCHANGE). This is still reached
         * for the unused session slots when the connection is reset (for example by a
         * GET_VERSION from the peer), so don't assert on the peer's capabilities. */
        session_type = LIBSPDM_SESSION_TYPE_MAX;
        break;
    default:
        LIBSPDM_ASSERT(false);
        session_type = LIBSPDM_SESSION_TYPE_MAX;
        break;
    }

#if !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
    if (session_info->session_transcript.digest_context_th != NULL) {
        libspdm_hash_free (spdm_context->connection_info.algorithm.base_hash_algo,
                           session_info->session_transcript.digest_context_th);
        session_info->session_transcript.digest_context_th = NULL;
    }
    if (session_info->session_transcript.digest_context_th_backup != NULL) {
        libspdm_hash_free (spdm_context->connection_info.algorithm.base_hash_algo,
                           session_info->session_transcript.digest_context_th_backup);
        session_info->session_transcript.digest_context_th_backup = NULL;
    }
    if (session_info->session_transcript.digest_context_l1l2 != NULL) {
        libspdm_hash_free (spdm_context->connection_info.algorithm.base_hash_algo,
                           session_info->session_transcript.digest_context_l1l2);
        session_info->session_transcript.digest_context_l1l2 = NULL;
    }
    if (session_info->session_transcript.digest_context_il1il2 != NULL) {
        libspdm_hash_free (spdm_context->connection_info.algorithm.base_hash_algo,
                           session_info->session_transcript.digest_context_il1il2);
        session_info->session_transcript.digest_context_il1il2 = NULL;
    }
    if (session_info->session_transcript.digest_context_encap_il1il2 != NULL) {
        libspdm_hash_free (spdm_context->connection_info.algorithm.base_hash_algo,
                           session_info->session_transcript.digest_context_encap_il1il2);
        session_info->session_transcript.digest_context_encap_il1il2 = NULL;
    }
#endif

    libspdm_zero_mem (&(session_info->last_key_update_request), sizeof(spdm_key_update_request_t));
    libspdm_zero_mem(session_info, offsetof(libspdm_session_info_t, secured_message_context));
    /* The fields below follow secured_message_context, so they are not covered by the zeroing
     * above and would otherwise retain values from a previous use of this session slot. */
    session_info->local_used_cert_chain_slot_id = 0;
    session_info->peer_used_cert_chain_slot_id = 0;
#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
    libspdm_zero_mem(&session_info->encap_context, sizeof(libspdm_encap_context_t));
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */
    libspdm_secured_message_init_context(session_info->secured_message_context);
    session_info->session_id = session_id;
    session_info->use_psk = use_psk;
    libspdm_secured_message_set_use_psk(session_info->secured_message_context, use_psk);
    libspdm_secured_message_set_session_type(session_info->secured_message_context, session_type);

    /* DSP0277 1.2 explicitly specifies a little-endian sequence number. 1.0 and 1.1 leave it up to
     * the Integrator to specify. */
    if ((secured_message_version >> SPDM_VERSION_NUMBER_SHIFT_BIT) >= SECURED_SPDM_VERSION_12) {
        libspdm_secured_message_set_sequence_number_endian(
            session_info->secured_message_context,
            LIBSPDM_DATA_SESSION_SEQ_NUM_ENC_LITTLE_DEC_LITTLE);
    } else {
        libspdm_secured_message_set_sequence_number_endian(session_info->secured_message_context,
                                                           spdm_context->sequence_number_endian);
    }

    libspdm_secured_message_set_max_spdm_session_sequence_number(
        session_info->secured_message_context, spdm_context->max_spdm_session_sequence_number);
    libspdm_secured_message_set_algorithms(
        session_info->secured_message_context,
        spdm_context->connection_info.version,
        secured_message_version,
        spdm_context->connection_info.algorithm.base_hash_algo,
        spdm_context->connection_info.algorithm.dhe_named_group,
        spdm_context->connection_info.algorithm.kem_alg,
        spdm_context->connection_info.algorithm.aead_cipher_suite,
        spdm_context->connection_info.algorithm.key_schedule);
    session_info->session_transcript.message_encap_d.max_buffer_size =
        sizeof(session_info->session_transcript.message_encap_d.buffer);
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    session_info->session_transcript.message_k.max_buffer_size =
        sizeof(session_info->session_transcript.message_k.buffer);
    session_info->session_transcript.message_f.max_buffer_size =
        sizeof(session_info->session_transcript.message_f.buffer);
    session_info->session_transcript.message_m.max_buffer_size =
        sizeof(session_info->session_transcript.message_m.buffer);
    session_info->session_transcript.message_e.max_buffer_size =
        sizeof(session_info->session_transcript.message_e.buffer);
    session_info->session_transcript.message_encap_e.max_buffer_size =
        sizeof(session_info->session_transcript.message_encap_e.buffer);
#endif
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

#if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
void libspdm_session_info_set_psk_hint(libspdm_session_info_t *session_info,
                                       const void *psk_hint,
                                       size_t psk_hint_size)
{
    libspdm_secured_message_set_psk_hint(
        session_info->secured_message_context,
        psk_hint,
        psk_hint_size);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */

void *libspdm_get_session_info_via_session_id(void *spdm_context, uint32_t session_id)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_context_t *context;
    libspdm_session_info_t *session_info;
    size_t index;
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    if (session_id == INVALID_SESSION_ID) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "libspdm_get_session_info_via_session_id - Invalid session_id\n"));
        return NULL;
    }

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    context = spdm_context;

    session_info = (libspdm_session_info_t *)context->session_info;
    for (index = 0; index < LIBSPDM_MAX_SESSION_COUNT; index++) {
        if (session_info[index].session_id == session_id) {
            return &session_info[index];
        }
    }
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                   "libspdm_get_session_info_via_session_id - not found session_id\n"));
    return NULL;
}

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
libspdm_encap_context_t *libspdm_get_encap_context(libspdm_context_t *spdm_context,
                                                   const uint32_t *session_id)
{
    libspdm_session_info_t *session_info;

    if (session_id == NULL) {
        return &spdm_context->encap_context;
    }

    session_info = libspdm_get_session_info_via_session_id(spdm_context, *session_id);
    if (session_info == NULL) {
        return NULL;
    }

    return &session_info->encap_context;
}

const uint32_t *libspdm_get_encap_session_id_via_last_request(libspdm_context_t *spdm_context)
{
    if (spdm_context->last_spdm_request_session_id_valid) {
        return &spdm_context->last_spdm_request_session_id;
    }

#if LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP
    /* When both endpoints have set HANDSHAKE_IN_THE_CLEAR_CAP the session-based mutual
     * authentication flow is conducted outside of a session. The flow is still tracked in the
     * session's encapsulated context, so resolve it from the session that is handshaking. The
     * flow type is checked so that this does not capture a general flow that legitimately
     * runs outside of a session. */
    if ((spdm_context->latest_session_id != INVALID_SESSION_ID) &&
        libspdm_is_capabilities_flag_supported(
            spdm_context, false,
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP,
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_HANDSHAKE_IN_THE_CLEAR_CAP)) {
        libspdm_session_info_t *session_info;

        session_info = libspdm_get_session_info_via_session_id(spdm_context,
                                                               spdm_context->latest_session_id);
        if ((session_info != NULL) &&
            (session_info->encap_context.flow_type == LIBSPDM_ENCAP_FLOW_SESS_MUT_AUTH)) {
            return &spdm_context->latest_session_id;
        }
    }
#endif /* LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP */

    return NULL;
}

libspdm_encap_context_t *libspdm_get_encap_context_via_last_request(libspdm_context_t *spdm_context)
{
    libspdm_encap_context_t *encap_context;

    encap_context = libspdm_get_encap_context(
        spdm_context, libspdm_get_encap_session_id_via_last_request(spdm_context));

    /* The session that the request arrived on is necessarily valid. */
    LIBSPDM_ASSERT(encap_context != NULL);

    return encap_context;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

void *libspdm_get_secured_message_context_via_session_id(void *spdm_context, uint32_t session_id)
{
    libspdm_session_info_t *session_info;

    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    if (session_info == NULL) {
        return NULL;
    } else {
        return session_info->secured_message_context;
    }
}

void *libspdm_get_secured_message_context_via_session_info(void *spdm_session_info)
{
    libspdm_session_info_t *session_info;

    session_info = spdm_session_info;
    if (session_info == NULL) {
        return NULL;
    } else {
        return session_info->secured_message_context;
    }
}

uint32_t libspdm_generate_session_id(uint16_t req_session_id, uint16_t rsp_session_id)
{
    uint32_t session_id;
    session_id = ((uint32_t)rsp_session_id << 16) | req_session_id;
    return session_id;
}

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
libspdm_session_info_t *libspdm_assign_session_id(libspdm_context_t *spdm_context,
                                                  uint32_t session_id,
                                                  spdm_version_number_t secured_message_version,
                                                  bool use_psk)
{
    libspdm_session_info_t *session_info;
    size_t index;

    if (session_id == INVALID_SESSION_ID) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "libspdm_assign_session_id - Invalid session_id\n"));
        LIBSPDM_ASSERT(false);
        return NULL;
    }

    session_info = spdm_context->session_info;

    for (index = 0; index < LIBSPDM_MAX_SESSION_COUNT; index++) {
        if (session_info[index].session_id == session_id) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "libspdm_assign_session_id - Duplicated session_id\n"));
            LIBSPDM_ASSERT(false);
            return NULL;
        }
    }

    for (index = 0; index < LIBSPDM_MAX_SESSION_COUNT; index++) {
        if (session_info[index].session_id == INVALID_SESSION_ID) {
            libspdm_session_info_init(spdm_context,
                                      &session_info[index], session_id, secured_message_version,
                                      use_psk);
            spdm_context->latest_session_id = session_id;
            return &session_info[index];
        }
    }

    LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "libspdm_assign_session_id - MAX session_id\n"));
    return NULL;
}
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

void libspdm_free_session_id(libspdm_context_t *spdm_context, uint32_t session_id)
{
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_session_info_t *session_info;
    size_t index;
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    if (session_id == INVALID_SESSION_ID) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "libspdm_free_session_id - Invalid session_id\n"));
        LIBSPDM_ASSERT(false);
        return;
    }

    if (spdm_context->latest_session_id == session_id) {
        spdm_context->latest_session_id = INVALID_SESSION_ID;
    }

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    /* A chunk transfer belongs to the session that started it. */
    if (spdm_context->chunk_context.get.chunk_in_use &&
        spdm_context->chunk_context.get.session_id_valid &&
        (spdm_context->chunk_context.get.session_id == session_id)) {
        libspdm_reset_chunk_info(&spdm_context->chunk_context.get);
    }
    if (spdm_context->chunk_context.send.chunk_in_use &&
        spdm_context->chunk_context.send.session_id_valid &&
        (spdm_context->chunk_context.send.session_id == session_id)) {
        libspdm_reset_chunk_info(&spdm_context->chunk_context.send);
    }
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    session_info = spdm_context->session_info;
    for (index = 0; index < LIBSPDM_MAX_SESSION_COUNT; index++) {
        if (session_info[index].session_id == session_id) {
            libspdm_session_info_init(spdm_context,
                                      &session_info[index],
                                      INVALID_SESSION_ID, 0,
                                      session_info[index].use_psk);
            return;
        }
    }
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "libspdm_free_session_id - MAX session_id\n"));
    LIBSPDM_ASSERT(false);
}
