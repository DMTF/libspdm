/**
 *  Copyright Notice:
 *  Copyright 2024-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#ifndef EVENTLIB_H
#define EVENTLIB_H

#include "hal/base.h"
#include "internal/libspdm_lib_config.h"
#include "industry_standard/spdm.h"

#if LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP
/**
 * Populate the SupportedEventGroupsList field in the SUPPORTED_EVENT_TYPES response.
 *
 * The SPDM specification mandates that, at a minimum, the event notifier must support the EventLost
 * event of the DMTF event group. The Requester also calls this function, and a Requester shall not
 * support the MeasurementChanged or MeasurementPreUpdate event types.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  spdm_version  Indicates the negotiated version.
 * @param  session_id    Secure session identifier.
 * @param  supported_event_groups_list      A pointer to the buffer that holds the list of event.
 *                                          groups.
 * @param  supported_event_groups_list_len  On input, the size, in bytes, of the buffer to hold the
 *                                          list of event groups.
 *                                          On output, the size, in bytes, of the list of event
 *                                          groups. This value must be greater than zero.
 * @param  event_group_count  The number of event groups in supported_event_groups_list. This value
 *                            must be greater than 0.
 *
 * @retval true   The event groups list was successfully populated.
 * @retval false  An error occurred when populating the event groups list.
 **/
extern bool libspdm_event_get_types(
    void *spdm_context,
    spdm_version_number_t spdm_version,
    uint32_t session_id,
    void *supported_event_groups_list,
    uint32_t *supported_event_groups_list_len,
    uint8_t *event_group_count);

#define LIBSPDM_EVENT_SUBSCRIBE_ALL 0
#define LIBSPDM_EVENT_SUBSCRIBE_NONE 1
#define LIBSPDM_EVENT_SUBSCRIBE_LIST 2

/**
 * Subscribe or unsubscribe to events.
 *
 * If subscribe_type is LIBSPDM_EVENT_SUBSCRIBE_ALL then the Event Recipient subscribes to all
 * events, and subsequent parameters are ignored. If subscribe_type is LIBSPDM_EVENT_SUBSCRIBE_NONE
 * then the Event Recipient unsubscribes from all events and subsequent parameters are ignored. If
 * subscribe_type is LIBSPDM_EVENT_SUBSCRIBE_LIST then the Event Recipient subscribes to the events
 * given in subscribe_list. For a given event group, if
 * SPDM_SUBSCRIBE_EVENT_TYPES_REQUEST_ATTRIBUTE_ALL is set in the Attributes field then the event
 * recipient subscribes to all events in that group.
 *
 * Events can only be sent when the session state is LIBSPDM_SESSION_STATE_ESTABLISHED.
 *
 * Subscriptions are per session. libspdm calls this function for SUBSCRIBE_EVENT_TYPES, where
 * LIBSPDM_EVENT_SUBSCRIBE_LIST replaces the current subscription, and for a KEY_EXCHANGE or
 * PSK_EXCHANGE request that sets EventAllPolicy, before the session is established. It does not
 * call this function when the session ends. subscribe_list points into the request, which libspdm
 * has only checked for length, and it is valid only during the call.
 *
 * @param  spdm_context                 A pointer to the SPDM context.
 * @param  spdm_version                 Indicates the negotiated version.
 * @param  session_id                   Secure session identifier.
 * @param  subscribe_type               One of the LIBSPDM_EVENT_SUBSCRIBE_* macros.
 * @param  subscribe_event_group_count  Number of event groups in subscribe_list.
 * @param  subscribe_list_len           Size, in bytes, of subscribe_list.
 * @param  subscribe_list               Buffer that contains the event groups to be subscribed.
 *
 * @retval true   All events were successfully subscribed to or unsubscribed from.
 * @retval false  An error occurred when processing the event group list.
 **/
extern bool libspdm_event_subscribe(
    void *spdm_context,
    spdm_version_number_t spdm_version,
    uint32_t session_id,
    uint8_t subscribe_type,
    uint8_t subscribe_event_group_count,
    uint32_t subscribe_list_len,
    const void *subscribe_list);

/**
 * Generate a list of events to send via SEND_EVENT.
 *
 * On success, event_count and events_list_size must not be 0, because libspdm asserts these. If
 * false is returned then libspdm_get_encap_request_send_event() returns
 * LIBSPDM_STATUS_INVALID_STATE_LOCAL.
 *
 * @param  spdm_context     A pointer to the SPDM context.
 * @param  spdm_version     Indicates the negotiated version.
 * @param  session_id       Secure session identifier.
 * @param  event_count      The number of events in events_list.
 * @param  events_list_size On input, the size, in bytes, of the buffer to store the list of events.
 *                          On output, the size, in bytes, of events_list.
 * @param  events_list      The list of events.
 *
 * @retval true  events_list was successfully populated with a list of events.
 * @retval false An error occurred when generating the list of events.
 **/
extern bool libspdm_generate_event_list(
    void *spdm_context,
    spdm_version_number_t spdm_version,
    uint32_t session_id,
    uint32_t *event_count,
    size_t *events_list_size,
    void *events_list);
#endif /* LIBSPDM_ENABLE_CAPABILITY_EVENT_CAP */
#endif /* EVENTLIB_H */
