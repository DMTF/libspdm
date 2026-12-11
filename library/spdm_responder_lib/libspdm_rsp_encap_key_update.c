/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_secured_message_lib.h"

#if (LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP) && \
    ((LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP))

libspdm_return_t libspdm_get_encap_request_key_update(void *context,
                                                      uint32_t session_id,
                                                      uint8_t operation,
                                                      size_t *encap_request_size,
                                                      void *encap_request)
{
    libspdm_encap_context_t *encap_context;
    libspdm_context_t *spdm_context;
    spdm_key_update_request_t *spdm_request;
    libspdm_session_info_t *session_info;
    libspdm_session_state_t session_state;
    bool result;

    /* UpdateAllKeys is currently not legal in the encapsulated flow. */
    if ((operation != SPDM_KEY_UPDATE_OPERATIONS_UPDATE_KEY) &&
        (operation != SPDM_KEY_UPDATE_OPERATIONS_VERIFY_NEW_KEY)) {
        return LIBSPDM_STATUS_INVALID_PARAMETER;
    }

    spdm_context = context;

    encap_context = libspdm_get_encap_context(spdm_context, &session_id);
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
            SPDM_GET_CAPABILITIES_REQUEST_FLAGS_KEY_UPD_CAP,
            SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_KEY_UPD_CAP)) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    if (session_info == NULL) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }
    session_state = libspdm_secured_message_get_session_state(
        session_info->secured_message_context);
    if (session_state != LIBSPDM_SESSION_STATE_ESTABLISHED) {
        return LIBSPDM_STATUS_INVALID_STATE_LOCAL;
    }

    LIBSPDM_ASSERT(*encap_request_size >= sizeof(spdm_key_update_request_t));
    *encap_request_size = sizeof(spdm_key_update_request_t);

    spdm_request = encap_request;

    spdm_request->header.spdm_version = libspdm_get_connection_version (spdm_context);
    spdm_request->header.request_response_code = SPDM_KEY_UPDATE;

    if (operation == SPDM_KEY_UPDATE_OPERATIONS_UPDATE_KEY) {
        spdm_request->header.param1 = SPDM_KEY_UPDATE_OPERATIONS_UPDATE_KEY;
        spdm_request->header.param2 = 0;
        if (!libspdm_get_random_number(sizeof(spdm_request->header.param2),
                                       &spdm_request->header.param2)) {
            return LIBSPDM_STATUS_LOW_ENTROPY;
        }
    } else {
        spdm_request->header.param1 = SPDM_KEY_UPDATE_OPERATIONS_VERIFY_NEW_KEY;
        spdm_request->header.param2 = 1;
        if (!libspdm_get_random_number(sizeof(spdm_request->header.param2),
                                       &spdm_request->header.param2)) {
            return LIBSPDM_STATUS_LOW_ENTROPY;
        }

        /* Create new key*/
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                       "libspdm_create_update_session_data_key[%x] Responder\n", session_id));
        result = libspdm_create_update_session_data_key(
            session_info->secured_message_context,
            LIBSPDM_KEY_UPDATE_ACTION_RESPONDER);
        if (!result) {
            return LIBSPDM_STATUS_CRYPTO_ERROR;
        }
        libspdm_trigger_key_update_callback(
            spdm_context, session_id, LIBSPDM_KEY_UPDATE_OPERATION_CREATE_UPDATE,
            LIBSPDM_KEY_UPDATE_ACTION_RESPONDER);

        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO,
                       "libspdm_activate_update_session_data_key[%x] Responder new\n", session_id));
        result = libspdm_activate_update_session_data_key(
            session_info->secured_message_context, LIBSPDM_KEY_UPDATE_ACTION_RESPONDER, true);
        if (!result) {
            return LIBSPDM_STATUS_CRYPTO_ERROR;
        }
        libspdm_trigger_key_update_callback(
            spdm_context, session_id, LIBSPDM_KEY_UPDATE_OPERATION_COMMIT_UPDATE,
            LIBSPDM_KEY_UPDATE_ACTION_RESPONDER);
    }

    libspdm_copy_mem(&encap_context->last_encap_request_header,
                     sizeof(encap_context->last_encap_request_header),
                     &spdm_request->header, sizeof(spdm_message_header_t));
    encap_context->has_last_encap_request = true;

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_process_encap_response_key_update(
    libspdm_context_t *spdm_context, size_t encap_response_size,
    const void *encap_response, bool *need_continue)
{
    libspdm_encap_context_t *encap_context;
    spdm_key_update_request_t *spdm_request;
    const spdm_key_update_response_t *spdm_response;
    size_t spdm_response_size;
    uint32_t session_id;
    libspdm_session_info_t *session_info;
    libspdm_session_state_t session_state;

    if (!spdm_context->last_spdm_request_session_id_valid) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }
    session_id = spdm_context->last_spdm_request_session_id;
    session_info = libspdm_get_session_info_via_session_id(spdm_context, session_id);
    if (session_info == NULL) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }
    session_state = libspdm_secured_message_get_session_state(
        session_info->secured_message_context);
    if (session_state != LIBSPDM_SESSION_STATE_ESTABLISHED) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    encap_context = libspdm_get_encap_context_via_last_request(spdm_context);

    spdm_request = (void *)&encap_context->last_encap_request_header;

    spdm_response = encap_response;
    spdm_response_size = encap_response_size;

    if (spdm_response->header.spdm_version != libspdm_get_connection_version (spdm_context)) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    if (spdm_response->header.request_response_code == SPDM_ERROR) {
        if (spdm_response->header.param1 == SPDM_ERROR_CODE_DECRYPT_ERROR) {
            libspdm_free_session_id(spdm_context, session_id);
            return LIBSPDM_STATUS_SESSION_MSG_ERROR;
        }
    }

    /* this message can only be in secured session
     * thus don't need to consider transport layer padding, just check its exact size */
    if ((spdm_response_size != sizeof(spdm_key_update_response_t)) ||
        (spdm_response->header.request_response_code != SPDM_KEY_UPDATE_ACK) ||
        (spdm_response->header.param1 != spdm_request->header.param1) ||
        (spdm_response->header.param2 != spdm_request->header.param2)) {
        if (spdm_request->header.param1 != SPDM_KEY_UPDATE_OPERATIONS_VERIFY_NEW_KEY) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "libspdm_key_update[%x] failed\n", session_id));
        } else {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "SpdmVerifyKey[%x] failed\n", session_id));
        }
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    if (spdm_request->header.param1 != SPDM_KEY_UPDATE_OPERATIONS_VERIFY_NEW_KEY) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "libspdm_key_update[%x] success\n", session_id));
        *need_continue = true;
    } else {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "SpdmVerifyKey[%x] Success\n", session_id));
        *need_continue = false;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP && (...) */
