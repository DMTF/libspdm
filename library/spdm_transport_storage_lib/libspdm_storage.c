/**
 *  Copyright Notice:
 *  Copyright 2025-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "library/spdm_transport_storage_lib.h"
#include "industry_standard/spdm_storage_binding.h"
#include "hal/library/debuglib.h"
#include "hal/library/memlib.h"

/**
 * This function translates the negotiated secured_message_version to a DSP0277 version.
 *
 * @param  secured_message_version  The version specified in binding specification and
 *                                  negotiated in KEY_EXCHANGE/KEY_EXCHANGE_RSP.
 *
 * @return The DSP0277 version specified in binding specification,
 *         which is bound to secured_message_version.
 */
static spdm_version_number_t libspdm_storage_get_secured_spdm_version(
    spdm_version_number_t secured_message_version)
{
    return secured_message_version;
}

/**
 * Return max random number count in an SPDM secure message.
 *
 * This value is transport layer specific.
 *
 * @return Max random number count in an SPDM secured message.
 *        0 means no random number is required.
 **/
static uint32_t libspdm_storage_get_max_random_number_count(void)
{
    return LIBSPDM_STORAGE_MAX_RANDOM_NUMBER_COUNT;
}

/**
 * Get sequence number in an SPDM secure message.
 *
 * This value is transport layer specific.
 *
 * @param sequence_number        The current sequence number used to encode or decode message.
 * @param sequence_number_buffer  A buffer to hold the sequence number output used in the secured message.
 *                             The size in byte of the output buffer shall be 8.
 *
 * @return size in byte of the sequence_number_buffer.
 *        It shall be no greater than 8.
 *        0 means no sequence number is required.
 **/
static uint8_t libspdm_storage_get_sequence_number(uint64_t sequence_number,
                                                   uint8_t *sequence_number_buffer)
{
    libspdm_copy_mem(sequence_number_buffer, sizeof(uint64_t),
                     &sequence_number, sizeof(uint64_t));

    return SPDM_STORAGE_SEQUENCE_NUMBER_COUNT;
}

/**
 * Decode, from a decrypted SPDM Secured Storage message, the SPDM Secured Message Descriptor.
 * This function must only be called after `libspdm_decode_secured_message()` has already
 * processed the encrypted secured message.
 *
 * Limitations:
 *  - Implementation only supports parsing a single descriptor
 *  - Only supports processing of SPDM Message Descriptor
 *
 * Notes: Encapsulated Error Status shall be set in the response within the Secured descriptor
 *    message `status` field, if an erroneous or an unsupported message/field is detected.
 *    To accommodate this, keep track of the error state within the transport layer and append the error
 *    status when encoding the subsequent response. This is done in `libspdm_transport_storage_encode_message()`
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  secured_message_context A pointer to the SPDM secured message context.
 * @param  session_id              Secured Session ID
 * @param  message_size            SPDM Message Size.
 *                                 On output, size of the real SPDM Message.
 * @param  message                 Decrypted SPDM Message, pointing to the reserved bytes before the
 *                                 `num descriptors` field of the message.
 *                                 On output, points the start of the real SPDM Message.
 * @param  is_request_message      Indicates if it is a request message.
 *
 **/
static libspdm_return_t libspdm_storage_secured_message_decode(
    void *spdm_context, void *secured_message_context, uint32_t session_id,
    size_t *message_size, void **message, bool is_request_message)
{
    uint8_t *spdm_storage_descriptor_start;
    libspdm_error_struct_t spdm_error;
    uint32_t num_descriptors_offset;
    uint32_t spdm_msg_offset;
    uint32_t spdm_msg_length;
    spdm_storage_secured_message_descriptor *descriptor;
    uint8_t num_descriptors;

    /* The num descriptors byte and the single supported descriptor are read
     * below, so the decrypted message must be at least that large, after the
     * reserved bytes at its start, before any field is dereferenced. */
    if (*message_size < LIBSPDM_STORAGE_SECURED_MESSAGE_APP_DATA_RESERVED_BYTES +
        LIBSPDM_STORAGE_SECURED_MESSAGE_DESCRIPTOR_MIN_SIZE) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    *message = ((uint8_t *)*message) + LIBSPDM_STORAGE_SECURED_MESSAGE_APP_DATA_RESERVED_BYTES;
    *message_size -= LIBSPDM_STORAGE_SECURED_MESSAGE_APP_DATA_RESERVED_BYTES;

    num_descriptors = ((uint8_t *)(*message))[0];

    /* Check for invalid message with no descriptors (DSP0286 Table 8) */
    if (num_descriptors == 0) {
        spdm_error.session_id = session_id;
        spdm_error.error_code = SPDM_STORAGE_SECURED_MSG_ENCAPSULATED_STATUS_INVALID_CMD;
        libspdm_set_last_spdm_error_struct(spdm_context, &spdm_error);
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    /* Currently support handling only a single SPDM descriptor */
    if (num_descriptors > 1) {
        spdm_error.session_id = session_id;
        spdm_error.error_code = SPDM_STORAGE_SECURED_MSG_ENCAPSULATED_STATUS_INVALID_CMD;
        libspdm_set_last_spdm_error_struct(spdm_context, &spdm_error);
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    /* The descriptor begins after num descriptors and 3 reserved bytes */
    spdm_storage_descriptor_start = ((uint8_t *)(*message)) + (sizeof(uint8_t) * 4);
    descriptor = (void *)spdm_storage_descriptor_start;

    /* A MAC-only session does not have Application Data Length before num descriptors */
    num_descriptors_offset = LIBSPDM_STORAGE_SECURED_MESSAGE_NUM_DESCRIPTORS_OFFSET;
    if (libspdm_secured_message_get_session_type(secured_message_context) ==
        LIBSPDM_SESSION_TYPE_MAC_ONLY) {
        num_descriptors_offset -= (uint32_t)sizeof(spdm_secured_message_cipher_header_t);
    }

    for (int i = 0; i < num_descriptors; ++i) {
        switch(descriptor->desc_type) {
        case SPDM_STORAGE_SECURED_MSG_DESCRIPTOR_SPDM:
            if (descriptor->length > *message_size)
                return LIBSPDM_STATUS_INVALID_MSG_SIZE;

            /*
             * Offset is calculated from the start of the Secured
             * Message Data Buffer. `message` points to the start
             * of `num descriptors` within the decoded Secured Message.
             */
            if (num_descriptors_offset > descriptor->offset)
                return LIBSPDM_STATUS_INVALID_MSG_FIELD;

            spdm_msg_offset = descriptor->offset - num_descriptors_offset;
            if (spdm_msg_offset > *message_size)
                return LIBSPDM_STATUS_INVALID_MSG_SIZE;

            /* The SPDM message is the descriptor's length bytes at the offset. */
            if (descriptor->length > *message_size - spdm_msg_offset)
                return LIBSPDM_STATUS_INVALID_MSG_SIZE;
            spdm_msg_length = descriptor->length;

            if (!is_request_message &&
                descriptor->status != SPDM_STORAGE_SECURED_MSG_ENCAPSULATED_STATUS_SUCCESS)
                return LIBSPDM_STATUS_ERROR_PEER;

            break;
        default:
            spdm_error.session_id = session_id;
            spdm_error.error_code = SPDM_STORAGE_SECURED_MSG_ENCAPSULATED_STATUS_INVALID_CMD;
            libspdm_set_last_spdm_error_struct(spdm_context, &spdm_error);
            return LIBSPDM_STATUS_UNSUPPORTED_CAP;
        }

        /* Next descriptor */
        descriptor = (void *)(spdm_storage_descriptor_start +
                              (LIBSPDM_STORAGE_SECURED_MESSAGE_DESCRIPTOR_MIN_SIZE * i));
    }

    *message = ((uint8_t *)*message) + spdm_msg_offset;
    *message_size = spdm_msg_length;

    return LIBSPDM_STATUS_SUCCESS;
}

/**
 * Encode the SPDM Storage Secured Descriptor into an SPDM message. This shall be
 * followed by a call to `libspdm_encode_secured_message()` to encrypt the
 * attached command buffer. This appends exactly one descriptor with the
 * SPDM message type, encapsulating the SPDM message data buffer.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  secured_message_context A pointer to the SPDM secured message context.
 * @param  message_size            SPDM Message Size.
 * @param  message                 SPDM Message.
 * @param  secured_message_size    On output, size in bytes of the secured message to be encrypted.
 * @param  secured_message         On output, the start of an SPDM Storage secured message, pointing
 *                                 into the transport message.
 * @param  transport_message_size  Size in bytes of the transport message buffer.
 * @param  transport_message       A pointer to a destination buffer to store the transport message.
 * @param  is_request_message      Indicates if it is a request message.
 *
 **/
static libspdm_return_t libspdm_storage_secured_message_encode(
    void *spdm_context, void *secured_message_context, size_t *message_size, void **message,
    size_t *secured_message_size, uint8_t **secured_message,
    size_t *transport_message_size, void **transport_message,
    bool is_request_message)
{
    libspdm_error_struct_t spdm_error;
    size_t sec_trans_header_size = is_request_message ?
                                   sizeof(libspdm_storage_transport_virtual_header_t): 0;
    uint8_t* secured_storage_desc_start;
    uint8_t* secured_storage_desc_end;
    uint8_t num_descriptors = 1;
    spdm_storage_secured_message_descriptor *descriptor;

    /* DSP0286 Specifies 4 Reserved bytes at the start of a secured message */
    sec_trans_header_size += sizeof(uint8_t) * 4;

    libspdm_zero_mem(*transport_message, *transport_message_size);
    *secured_message = ((uint8_t *)(*transport_message)) + sec_trans_header_size;
    *secured_message_size = *transport_message_size - sec_trans_header_size;

    if (*secured_message_size <
        LIBSPDM_STORAGE_SECURED_MESSAGE_DESCRIPTOR_MIN_SIZE + *message_size) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "No space in transport message buffer to append storage descriptors"));
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    secured_storage_desc_start = *secured_message + (4 + 2 + 2 + 2 + 2);
    secured_storage_desc_end = secured_storage_desc_start +
                               LIBSPDM_STORAGE_SECURED_MESSAGE_DESCRIPTOR_MIN_SIZE;

    /*
     * Move the secured message within the transport message to allow space for
     * descriptors and zero the descriptor fields.
     */
    libspdm_copy_mem(secured_storage_desc_end,
                     *secured_message_size - LIBSPDM_STORAGE_SECURED_MESSAGE_DESCRIPTOR_MIN_SIZE,
                     *message, *message_size);
    libspdm_zero_mem(secured_storage_desc_start,
                     LIBSPDM_STORAGE_SECURED_MESSAGE_DESCRIPTOR_MIN_SIZE);

    /* Retrieve secured session encapsulated error status if any */
    libspdm_get_last_spdm_error_struct(spdm_context, &spdm_error);

    /* Encode Secured Message Storage Descriptor */
    secured_storage_desc_start[0] = num_descriptors;
    /* The descriptor begins after num descriptors and 3 reserved bytes */
    descriptor = (void *)(secured_storage_desc_start + (sizeof(uint8_t) * 4));
    descriptor->desc_type = SPDM_STORAGE_SECURED_MSG_DESCRIPTOR_SPDM;
    descriptor->status =
        is_request_message ? 0 : spdm_error.error_code;

    /* Length of the element this SPDM element  */
    descriptor->length = (uint32_t)*message_size;

    /*
     * The updated `message` means subsequent calls to `libspdm_encode_secured_message()`
     * also encode this `descriptor` as part of the data buffer as specified
     * by DSP0286: 158, with the reserved bytes in front of num descriptors.
     */
    *message = secured_storage_desc_start -
               LIBSPDM_STORAGE_SECURED_MESSAGE_APP_DATA_RESERVED_BYTES;
    *message_size += LIBSPDM_STORAGE_SECURED_MESSAGE_APP_DATA_RESERVED_BYTES +
                     LIBSPDM_STORAGE_SECURED_MESSAGE_DESCRIPTOR_MIN_SIZE;

    /*
     * A MAC-only session does not have Application Data Length, so the secured
     * message starts that much closer to the message.
     */
    if (libspdm_secured_message_get_session_type(secured_message_context) ==
        LIBSPDM_SESSION_TYPE_MAC_ONLY) {
        *secured_message += sizeof(spdm_secured_message_cipher_header_t);
        *secured_message_size -= sizeof(spdm_secured_message_cipher_header_t);
    }

    /*
     * Only a single descriptor is used, the offset into the secure message data
     * element is calculated as per Table 7 of DSP0286. That is, from the start of
     * the SPDM Storage Secured Message Header, which begins with the reserved
     * bytes in front of the secured message.
     */
    descriptor->offset = LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES +
                         (uint32_t)(secured_storage_desc_end - *secured_message);

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_storage_decode_message(uint32_t **session_id,
                                                uint8_t *connection_id,
                                                size_t transport_message_size,
                                                void *transport_message,
                                                size_t *message_size,
                                                void **message)
{
    const libspdm_storage_transport_virtual_header_t *storage_header;
    uint16_t security_protocol_specific;
    uint8_t spsp0, spsp1, spdm_operation;

    if (transport_message_size <= sizeof(libspdm_storage_transport_virtual_header_t)) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    storage_header = transport_message;
    if (storage_header->security_protocol != SPDM_STORAGE_SECURITY_PROTOCOL_DMTF) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    security_protocol_specific  = storage_header->security_protocol_specific;
    spsp0 = security_protocol_specific & 0xFF;
    spsp1 = security_protocol_specific >> 8;

    if (spsp1 != 0) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    if (connection_id) {
        *connection_id = spsp0 & 0x03;
    }
    spdm_operation = (spsp0 & 0xFC) >> 2;

    switch (spdm_operation) {
    case SPDM_STORAGE_OPERATION_CODE_DISCOVERY:
    case SPDM_STORAGE_OPERATION_CODE_PENDING_INFO:
    case SPDM_STORAGE_OPERATION_CODE_MESSAGE:
        if (session_id != NULL) {
            *session_id = NULL;
        }
        *message_size = transport_message_size - sizeof(libspdm_storage_transport_virtual_header_t);
        *message = (uint8_t *)transport_message + sizeof(libspdm_storage_transport_virtual_header_t);
        break;
    case SPDM_STORAGE_OPERATION_CODE_SECURED_MESSAGE:
        LIBSPDM_ASSERT(session_id != NULL);
        if (session_id == NULL) {
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
        if (transport_message_size <
            sizeof(libspdm_storage_transport_virtual_header_t) +
            LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES + sizeof(uint32_t)) {
            return LIBSPDM_STATUS_INVALID_MSG_SIZE;
        }
        *session_id = (uint32_t *)((uint8_t *)transport_message +
                                   sizeof(libspdm_storage_transport_virtual_header_t) +
                                   LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES);
        *message_size = transport_message_size - sizeof(libspdm_storage_transport_virtual_header_t) -
                        LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES;
        *message = (uint8_t *)transport_message + sizeof(libspdm_storage_transport_virtual_header_t) +
                   LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES;
        break;
    default:
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_transport_storage_decode_message(
    void *spdm_context, uint32_t **session_id,
    bool *is_app_message, bool is_request_message,
    size_t transport_message_size, void *transport_message,
    size_t *message_size, void **message)
{
    libspdm_return_t status;
    uint32_t *secured_message_session_id;
    uint32_t received_session_id;
    uint8_t *secured_message;
    size_t secured_message_size;
    libspdm_secured_message_callbacks_t spdm_secured_message_callbacks;
    void *secured_message_context;
    libspdm_error_struct_t spdm_error;

    spdm_error.error_code = 0;
    spdm_error.session_id = 0;
    libspdm_set_last_spdm_error_struct(spdm_context, &spdm_error);

    spdm_secured_message_callbacks.version =
        LIBSPDM_SECURED_MESSAGE_CALLBACKS_VERSION;
    spdm_secured_message_callbacks.get_sequence_number =
        libspdm_storage_get_sequence_number;
    spdm_secured_message_callbacks.get_max_random_number_count =
        libspdm_storage_get_max_random_number_count;
    spdm_secured_message_callbacks.get_secured_spdm_version =
        libspdm_storage_get_secured_spdm_version;

    if ((session_id == NULL) || (is_app_message == NULL)) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }
    *is_app_message = false;

    secured_message_session_id = NULL;

    if (!is_request_message) {
        /*
         * Storage response messages are not transport encoded, this is the SPDM
         * message, and shall be processed as such. Which also means that there
         * is no way from the response to determine if it's secure or not, instead
         * use internal state to determine.
         */
        /* Expecting a secured message */
        if (*session_id != NULL) {
            if (transport_message_size <
                LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES + sizeof(uint32_t)) {
                return LIBSPDM_STATUS_INVALID_MSG_SIZE;
            }
            **session_id = libspdm_read_uint32(
                (const uint8_t *)transport_message +
                LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES);

            secured_message_context =
                libspdm_get_secured_message_context_via_session_id(
                    spdm_context, **session_id);
            if (secured_message_context == NULL) {
                spdm_error.error_code = SPDM_ERROR_CODE_INVALID_SESSION;
                spdm_error.session_id = **session_id;
                libspdm_set_last_spdm_error_struct(spdm_context,
                                                   &spdm_error);
                return LIBSPDM_STATUS_UNSUPPORTED_CAP;
            }

            /*
             * Secured message to message
             *
             * DSP0286 specifies 4 reserved bytes at the start of a secured
             * message. Skip that for decoding.
             */
            status = libspdm_decode_secured_message(
                secured_message_context, **session_id,
                is_request_message,
                transport_message_size - LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES,
                ((uint8_t *)transport_message) +
                LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES,
                message_size, message, &spdm_secured_message_callbacks);

            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                               "libspdm_decode_secured_message - %x\n", status));
                libspdm_secured_message_get_last_spdm_error_struct(
                    secured_message_context, &spdm_error);
                libspdm_set_last_spdm_error_struct(spdm_context,
                                                   &spdm_error);
                return status;
            }

            status = libspdm_storage_secured_message_decode(
                spdm_context, secured_message_context, **session_id, message_size, message,
                is_request_message);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                               "libspdm_storage_secured_message_decode - %x\n", status));
                return status;
            }

        } else {
            *message_size = transport_message_size;
            *message = transport_message;
            *session_id = NULL;
        };
        return LIBSPDM_STATUS_SUCCESS;
    } else {
        /* Storage requests need to be transport encoded/decoded */
        status = libspdm_storage_decode_message(
            &secured_message_session_id, 0, transport_message_size,
            transport_message, &secured_message_size, (void **)&secured_message);

        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "transport_decode_message - %x\n", status));
            return status;
        }

        if (secured_message_session_id != NULL) {
            *session_id = secured_message_session_id;

            /* The session ID is located inside the received message, which may not be aligned. */
            received_session_id = libspdm_read_uint32((const uint8_t *)secured_message_session_id);

            secured_message_context =
                libspdm_get_secured_message_context_via_session_id(
                    spdm_context, received_session_id);
            if (secured_message_context == NULL) {
                spdm_error.error_code = SPDM_ERROR_CODE_INVALID_SESSION;
                spdm_error.session_id = received_session_id;
                libspdm_set_last_spdm_error_struct(spdm_context,
                                                   &spdm_error);
                return LIBSPDM_STATUS_UNSUPPORTED_CAP;
            }

            /* Secured message to message*/
            status = libspdm_decode_secured_message(
                secured_message_context, received_session_id,
                is_request_message, secured_message_size,
                (uint8_t *)secured_message,
                message_size, message, &spdm_secured_message_callbacks);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                               "libspdm_decode_secured_message - %x\n", status));
                libspdm_secured_message_get_last_spdm_error_struct(
                    secured_message_context, &spdm_error);
                libspdm_set_last_spdm_error_struct(spdm_context,
                                                   &spdm_error);
                return status;
            }

            status = libspdm_storage_secured_message_decode(
                spdm_context, secured_message_context, received_session_id, message_size, message,
                is_request_message);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                               "libspdm_storage_secured_message_decode - %x\n", status));
                return status;
            }
            return LIBSPDM_STATUS_SUCCESS;
        } else {
            /* get non-secured message*/
            status = libspdm_storage_decode_message(&secured_message_session_id,
                                                    0,
                                                    transport_message_size,
                                                    transport_message,
                                                    message_size, message);
            if (LIBSPDM_STATUS_IS_ERROR(status)) {
                LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "transport_decode_message - %x\n",
                               status));
                return status;
            }
            LIBSPDM_ASSERT(secured_message_session_id == NULL);
            *session_id = NULL;
            return LIBSPDM_STATUS_SUCCESS;
        }
    }
}

libspdm_return_t libspdm_storage_encode_message(const uint32_t *session_id,
                                                uint8_t connection_id,
                                                size_t message_size, void *message,
                                                size_t *transport_message_size,
                                                void **transport_message)
{
    uint32_t data32;
    libspdm_storage_transport_virtual_header_t *storage_header;

    if (!transport_message_size || *transport_message_size == 0
        || message_size == 0) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    LIBSPDM_ASSERT(*transport_message_size >= sizeof(libspdm_storage_transport_virtual_header_t));

    if (*transport_message_size < message_size + sizeof(libspdm_storage_transport_virtual_header_t)) {
        *transport_message_size = message_size + sizeof(libspdm_storage_transport_virtual_header_t);
        return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
    }

    if (!message || !transport_message) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    if (connection_id & ~0x03) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    *transport_message_size = message_size + sizeof(libspdm_storage_transport_virtual_header_t);
    *transport_message = (uint8_t *)message - sizeof(libspdm_storage_transport_virtual_header_t);
    storage_header = *transport_message;

    storage_header->security_protocol = SPDM_STORAGE_SECURITY_PROTOCOL_DMTF;

    if (session_id != NULL) {
        storage_header->security_protocol_specific = SPDM_STORAGE_OPERATION_CODE_SECURED_MESSAGE <<
                                                     2;
        storage_header->security_protocol_specific |= connection_id &
                                                      SPDM_STORAGE_MAX_CONNECTION_ID_MASK;
        libspdm_zero_mem(message, LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES);
        data32 = libspdm_read_uint32(((const uint8_t *)message +
                                      LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES));
        LIBSPDM_ASSERT(*session_id == data32);
        if (*session_id != data32) {
            return LIBSPDM_STATUS_INVALID_MSG_FIELD;
        }
    } else {
        storage_header->security_protocol_specific = SPDM_STORAGE_OPERATION_CODE_MESSAGE << 2;
        storage_header->security_protocol_specific |= connection_id &
                                                      SPDM_STORAGE_MAX_CONNECTION_ID_MASK;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_transport_storage_encode_message(
    void *spdm_context, const uint32_t *session_id,
    bool is_app_message,
    bool is_request_message, size_t message_size, void *message,
    size_t *transport_message_size, void **transport_message)
{
    libspdm_return_t status;
    uint8_t *secured_message;
    size_t secured_message_size;
    libspdm_secured_message_callbacks_t spdm_secured_message_callbacks;
    void *secured_message_context;

    spdm_secured_message_callbacks.version =
        LIBSPDM_SECURED_MESSAGE_CALLBACKS_VERSION;
    spdm_secured_message_callbacks.get_sequence_number =
        libspdm_storage_get_sequence_number;
    spdm_secured_message_callbacks.get_max_random_number_count =
        libspdm_storage_get_max_random_number_count;
    spdm_secured_message_callbacks.get_secured_spdm_version =
        libspdm_storage_get_secured_spdm_version;

    if (is_app_message) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    if (!transport_message_size || !transport_message
        || *transport_message_size == 0) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    if (session_id != NULL) {
        secured_message_context =
            libspdm_get_secured_message_context_via_session_id(
                spdm_context, *session_id);
        if (secured_message_context == NULL) {
            return LIBSPDM_STATUS_UNSUPPORTED_CAP;
        }

        /* Message to secured message*/
        status = libspdm_storage_secured_message_encode(
            spdm_context, secured_message_context, &message_size, &message,
            &secured_message_size, &secured_message, transport_message_size,
            transport_message, is_request_message);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "libspdm_storage_secured_message_encode - %x\n", status));
            return status;
        }

        status = libspdm_encode_secured_message(
            secured_message_context, *session_id, is_request_message,
            message_size, message, &secured_message_size,
            secured_message, &spdm_secured_message_callbacks);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "libspdm_encode_secured_message - %x\n", status));
            return status;
        }

        if (!is_request_message) {
            /*
             * Storage response messages are not transport encoded, instead it
             * is just the SPDM message response.
             */
            *transport_message_size = secured_message_size +
                                      LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES;
            /* Allow the 4 reserved bytes to be encapsulated */
            *transport_message = secured_message -
                                 LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES;
            return LIBSPDM_STATUS_SUCCESS;
        }

        /* secured message to secured storage message*/
        status = libspdm_storage_encode_message(
            session_id, 0,
            secured_message_size + LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES,
            secured_message - LIBSPDM_STORAGE_SECURED_MESSAGE_HEADER_RESERVED_BYTES,
            transport_message_size, transport_message);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "transport_encode_message - %x\n",
                           status));
            return status;
        }
    } else {
        if (!is_request_message) {
            /*
             * Storage response messages are not transport encoded, instead it
             * is just the SPDM message response.
             */
            *transport_message_size = message_size;
            *transport_message = message;
            return LIBSPDM_STATUS_SUCCESS;
        }

        /* SPDM message to normal storage message*/
        status = libspdm_storage_encode_message(NULL, 0,
                                                message_size, message,
                                                transport_message_size,
                                                transport_message);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "transport_encode_message - %x\n",
                           status));
            return status;
        }
    }

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_transport_storage_encode_management_cmd(
    uint8_t cmd_direction, uint8_t transport_operation,
    uint8_t connection_id, size_t *transport_message_size,
    size_t *allocation_length, void *transport_message)
{
    libspdm_storage_transport_virtual_header_t *storage_header;

    if (!transport_message_size || !allocation_length
        || *transport_message_size == 0) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    if (*transport_message_size < sizeof(libspdm_storage_transport_virtual_header_t)) {
        return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
    }

    if (connection_id & ~0x03) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    if (!(cmd_direction == LIBSPDM_STORAGE_CMD_DIRECTION_IF_SEND ||
          cmd_direction == LIBSPDM_STORAGE_CMD_DIRECTION_IF_RECV)) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    switch (transport_operation) {
    case SPDM_STORAGE_OPERATION_CODE_DISCOVERY:
        if (cmd_direction == LIBSPDM_STORAGE_CMD_DIRECTION_IF_RECV) {
            *allocation_length = sizeof(spdm_storage_discovery_response_t);
            if (*transport_message_size < sizeof(spdm_storage_discovery_response_t)) {
                return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
            }
        }
        break;
    case SPDM_STORAGE_OPERATION_CODE_PENDING_INFO:
        if (cmd_direction == LIBSPDM_STORAGE_CMD_DIRECTION_IF_RECV) {
            *allocation_length = sizeof(spdm_storage_pending_info_response_t);
            if (*transport_message_size < sizeof(spdm_storage_pending_info_response_t)) {
                return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
            }
        }
        break;
    default:
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    *transport_message_size = sizeof(libspdm_storage_transport_virtual_header_t);
    libspdm_zero_mem(transport_message, *transport_message_size);

    storage_header = transport_message;
    storage_header->security_protocol = SPDM_STORAGE_SECURITY_PROTOCOL_DMTF;
    storage_header->security_protocol_specific = transport_operation << 2;
    storage_header->security_protocol_specific |= connection_id &
                                                  SPDM_STORAGE_MAX_CONNECTION_ID_MASK;

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_transport_storage_encode_discovery_response(
    size_t *transport_message_size,
    void *transport_message)
{
    spdm_storage_discovery_response_t *discovery_response;

    if (!transport_message || !transport_message_size
        || *transport_message_size == 0) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    if (*transport_message_size < sizeof(spdm_storage_discovery_response_t)) {
        return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
    }

    *transport_message_size = sizeof(spdm_storage_discovery_response_t);
    libspdm_zero_mem(transport_message, *transport_message_size);
    discovery_response = transport_message;

    discovery_response->storage_response_headers.data_length = (uint16_t)*transport_message_size;
    discovery_response->storage_response_headers.storage_binding_version =
        SPDM_STORAGE_SECURITY_BINDING_VERSION;
    /* 1 supported connection (0's based) */
    discovery_response->conn_params = 0;
    discovery_response->supported_operations = (1 << SPDM_STORAGE_OPERATION_CODE_DISCOVERY)
                                               | (1 << SPDM_STORAGE_OPERATION_CODE_PENDING_INFO)
                                               | (1 << SPDM_STORAGE_OPERATION_CODE_MESSAGE)
                                               | (1 <<
                                                  SPDM_STORAGE_OPERATION_CODE_SECURED_MESSAGE);

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_transport_storage_encode_pending_info_response(
    size_t *transport_message_size,
    void *transport_message, bool response_pending,
    uint32_t pending_response_length)
{
    spdm_storage_pending_info_response_t *pending_info_response;

    if (!transport_message || !transport_message_size
        || *transport_message_size == 0) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    if (*transport_message_size < sizeof(spdm_storage_pending_info_response_t)) {
        return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
    }

    *transport_message_size = sizeof(spdm_storage_pending_info_response_t);
    libspdm_zero_mem(transport_message, *transport_message_size);
    pending_info_response = transport_message;

    pending_info_response->storage_response_headers.data_length = (uint16_t)*transport_message_size;
    pending_info_response->storage_response_headers.storage_binding_version =
        SPDM_STORAGE_SECURITY_BINDING_VERSION;

    if (response_pending) {
        pending_info_response->pending_info_flag = (1 << 0);
        pending_info_response->response_length = pending_response_length;
    }

    return LIBSPDM_STATUS_SUCCESS;
}

libspdm_return_t libspdm_transport_storage_decode_management_cmd(
    size_t transport_message_size,
    const void *transport_message,
    uint8_t *transport_command)
{
    const libspdm_storage_transport_virtual_header_t *storage_header;
    uint16_t security_protocol_specific;
    uint8_t spsp0, spsp1, spdm_operation;

    if (!transport_message || transport_message_size == 0) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    if (transport_message_size < sizeof(libspdm_storage_transport_virtual_header_t)) {
        return LIBSPDM_STATUS_INVALID_MSG_SIZE;
    }

    storage_header = transport_message;
    if (storage_header->security_protocol != SPDM_STORAGE_SECURITY_PROTOCOL_DMTF) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    security_protocol_specific = storage_header->security_protocol_specific;
    spsp0 = security_protocol_specific & 0xFF;
    spsp1 = security_protocol_specific >> 8;

    if (spsp1 != 0) {
        return LIBSPDM_STATUS_INVALID_MSG_FIELD;
    }

    spdm_operation = (spsp0 & 0xFC) >> 2;

    switch (spdm_operation) {
    case SPDM_STORAGE_OPERATION_CODE_DISCOVERY:
    case SPDM_STORAGE_OPERATION_CODE_PENDING_INFO:
    case SPDM_STORAGE_OPERATION_CODE_MESSAGE:
    case SPDM_STORAGE_OPERATION_CODE_SECURED_MESSAGE:
        *transport_command = spdm_operation;
        break;
    default:
        *transport_command = 0;
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    return LIBSPDM_STATUS_SUCCESS;
}
