# Encapsulated Flows and API Patterns

Since its introduction in SPDM 1.1 to support mutual authentication, the encapsulated flow has
expanded in subsequent versions of the specification into multiple flows with different
characteristics. At a high level these flows can be categorized as

- Mutual Authentication
    - `GET_DIGESTS` and `GET_CERTIFICATE`.
    - The deprecated basic mutual authentication flow also includes `CHALLENGE`.
- Certificate Retrieval
    - `GET_DIGESTS` and `GET_CERTIFICATE` outside of the mutual authentication flow.
- Secure Session Management
    - `KEY_UPDATE` and `END_SESSION`.
- Events
    - `GET_SUPPORTED_EVENT_TYPES`, `SUBSCRIBE_EVENT_TYPES`, and `SEND_EVENT`.
- Endpoint Information
    - `GET_ENDPOINT_INFO`.

For libspdm, each type of encapsulated flow introduces requirements to support flexible handling of
the flow by the Integrator. Such requirements include the ability for a Responder to reject a
Requester during mutual authentication, determining which events to subscribe to, and input
parameters when calling `GET_ENDPOINT_INFO`. This document describes these decision points, forms
requirements around them, and outlines an API pattern to support them.

## Encapsulated Flow Initiation

The encapsulated flow can be explicitly initiated by the Responder via mutual authentication. The
general encapsulated flow begins with the Requester sending `GET_ENCAPSULATED_REQUEST`
to the Responder outside of mutual authentication. Reasons for the Requester to initiate the
encapsulated flow include periodicity, or the Responder may possess an out-of-band (non-SPDM)
mechanism to the Requester.

## Encapsulated Flow Independence

It shall be possible, where applicable, for the Integrator to specify an individual session for the
encapsulated flow or have it outside of a session. For libspdm this translates to having an
encapsulated context for each session and the non-session context. In addition, libspdm should
support arbitrary and interleaved encapsulated messages between sessions and outside of a session.
For example, libspdm should be able to accommodate the sequence
1. `GET_ENCAPSULATED_REQUEST` / `ENCAPSULATED_REQUEST` in `Session1`.
2. `GET_ENCAPSULATED_REQUEST` / `ENCAPSULATED_REQUEST` in `Session2`.
3. `DELIVER_ENCAPSULATED_RESPONSE` / `ENCAPSULATED_RESPONSE_ACK` in `Session1`.
4. `DELIVER_ENCAPSULATED_RESPONSE` / `ENCAPSULATED_RESPONSE_ACK` in `Session2`.

Note that this independence is not possible for session-based mutual authentication when both
endpoints have set `HANDSHAKE_IN_THE_CLEAR_CAP`, as the encapsulated messages are sent outside of a
session. In this case, when the Responder signals for the encapsulated flow then the next
non-session message must be
- `GET_ENCAPSULATED_REQUEST` if `MutAuthRequested` bit 1 is set.
- `DELIVER_ENCAPSULATED_RESPONSE` if `MutAuthRequested` bit 2 is set.

In this case, the Requester can also issue `GET_VERSION`.

## Control and Decision Points

### Mutual Authentication

Integrator may
- Evaluate the `CHALLENGE.Context` or `KEY_EXCHANGE.OpaqueData` fields to determine whether to
  proceed with mutual authentication.
- Specify whether to issue `GET_DIGESTS` and/or `GET_CERTIFICATE`.
- Specify the Requester's certificate slot.
    - For session-based mutual authentication the certificate slot is specified either in
      `KEY_EXCHANGE_RSP` or `ENCAPSULATED_RESPONSE_ACK`.
- Evaluate `FINISH.OpaqueData` to determine whether or not to accept authentication of the
  Requester.

The Integrator may require mutual authentication to succeed before allowing the session to
transition from the handshake phase to the application phase. In the case where authentication of
the Requester fails, the Integrator would send an `InvalidPolicy` or `Unspecified` error to the
Requester, and both the encapsulated flow and session establishment would halt.

libspdm treats every failure of a mutual authentication flow this way, whether the Integrator's
handler rejects the Requester, the Requester returns an encapsulated `ERROR` other than a
`ResponseNotReady` that libspdm resumes, or libspdm cannot process the Requester's encapsulated
response. It discards the certificate chains that the flow retrieved, and for session-based mutual
authentication it terminates the session once the response has been encoded, as it does after
`END_SESSION_ACK`.

### Secure Session Management

For `KEY_UPDATE` Integrator may specify `UpdateKey` or `UpdateAllKeys`.

For `END_SESSION` there is nothing for the Integrator to specify, as the Negotiated State Clearing
Indicator does not apply to the Requester as it does not have `CACHE_CAP`.

### Events

After the encapsulated `SUPPORTED_EVENT_TYPES` response is received, the Integrator may examine the
`SupportedEventGroupsList` to determine which events to subscribe to, if at all. If they do wish
to subscribe to events then they can specify the events in `SubscribeList`. At any appropriate time
the Integrator may unsubscribe from all events.

### Endpoint Information

Integrator may specify `SubCode`, `SlotID`, or `SignatureRequested`.

## Message Enforcement

Encapsulated requests are limited by message type and connection or session state. These limits are
enforced by both the Requester and Responder.

### Basic Mutual Authentication

If the Responder signals for mutual authentication in its `CHALLENGE_AUTH` response then the next
request from the Requester must be `GET_ENCAPSULATED_REQUEST`. After that the encapsulated requests
from the Responder are limited to
- `GET_DIGESTS` and `GET_CERTIFICATE` if the Requester's `CERT_CAP` is set.
- `CHALLENGE`.

Once the encapsulated `CHALLENGE_AUTH` response is returned to the Responder, then it must terminate
the encapsulated flow by clearing `ENCAPSULATED_RESPONSE_ACK.Param2`. Before that the Requester has
not been authenticated, so the Responder can only end the flow with an `ERROR` response, and mutual
authentication fails. All messages must be sent outside of a session.

### Session-based Mutual Authentication

If the Responder signals for mutual authentication in its `KEY_EXCHANGE_RSP` then the next request
from the Requester depends on the value of `MutAuthRequested`. If
- Bit 0 is set then the next request must be `FINISH` and there is no encapsulated flow.
    - This is the only legal option if the Requester's `PUB_KEY_ID_CAP` is set.
- Bit 1 is set then the next request must be `GET_ENCAPSULATED_REQUEST`.
- Bit 2 is set then the next request must be `DELIVER_ENCAPSULATED_RESPONSE` with
  `EncapsulatedResponse` delivering the Requester's `DIGESTS` response.

If the Requester has set `CERT_CAP` then within the encapsulated flow the encapsulated requests are
limited to `GET_DIGESTS` and `GET_CERTIFICATE`. If either Bit 1 or Bit 2 of `MutAuthRequested` is
set then the Integrator can specify the Requester's `SlotID` to be used for signature generation
in the `FINISH` request. The Responder can terminate the flow by clearing
`ENCAPSULATED_RESPONSE_ACK.Param2` or sending an `ERROR` response.

All messages must be sent within the same session, unless both endpoints have set
`HANDSHAKE_IN_THE_CLEAR_CAP`, in which case they are sent outside of a session. If both endpoints
have set `HANDSHAKE_IN_THE_CLEAR_CAP` then, when the encapsulated handler is called by libspdm
during the handshake phase, the inferred `session_id` is passed to the Integrator.

### General Encapsulated Flow

The general encapsulated flow begins with the Requester sending
`GET_ENCAPSULATED_REQUEST`. If outside of a session then the following encapsulated requests are
legal:
- `GET_DIGESTS`
- `GET_CERTIFICATE`
- `GET_ENDPOINT_INFO`

Within a session the above encapsulated requests are all legal, with the addition of the following
encapsulated requests:
- `GET_SUPPORTED_EVENT_TYPES`
- `SUBSCRIBE_EVENT_TYPES`
- `SEND_EVENT`
- `KEY_UPDATE`
- `END_SESSION`

`RESPOND_IF_READY` is also legal, both outside of a session and within a session, to resume a flow
that ended with an encapsulated `ResponseNotReady`.

The Requester answers any other encapsulated request with an `ERROR` response, and the flow
continues until the Responder terminates it. `ErrorCode` is `SessionRequired` (`Unspecified` in SPDM
1.1) for a request that is legal only within a session, and `UnexpectedRequest` for all others.

The Responder can terminate the flow by clearing `ENCAPSULATED_RESPONSE_ACK.Param2` or sending an
`ERROR` response. If the Responder has no encapsulated request messages for the Requester then
either `UnexpectedRequest` (SPDM 1.1/1.2) or `NoPendingRequests` (SPDM 1.3+) is returned to the
Requester.

### Requester Issuance of Encapsulated `ERROR` Message

If the Requester delivers an encapsulated `ERROR` message to the Responder, then the handler is
called with the value of the `error_code` parameter equal to `ERROR.ErrorCode`. libspdm then ends
the encapsulated flow and ignores `terminate_flow`. The encapsulated flow user guide describes the
response that the Requester receives.

The value of the `error_code` parameter is `0` for non-`ERROR` messages.

#### Requester Issuance of Encapsulated `ResponseNotReady`

If the Requester delivers an encapsulated `ResponseNotReady` error message to the Responder, then
the Responder must terminate the encapsulated flow by clearing `ENCAPSULATED_RESPONSE_ACK.Param2`.
Within that channel, if it is inside a session then the next request message must be
`GET_ENCAPSULATED_REQUEST`; if it is outside a session then the next message can be either
`GET_VERSION` or `GET_ENCAPSULATED_REQUEST`. When `GET_ENCAPSULATED_REQUEST` is received then
libspdm automatically sends an encapsulated `RESPOND_IF_READY` request to resume the encapsulated
flow.

Session-based mutual authentication is not resumed, as that phase of the session allows no
encapsulated request but `GET_DIGESTS` and `GET_CERTIFICATE`. The flow fails instead: libspdm
discards the certificate chains that it retrieved and terminates the session.

The handler is told `LIBSPDM_STATUS_NOT_READY_PEER` only when libspdm will resume the flow.
Otherwise it is told `LIBSPDM_STATUS_ERROR_PEER`, or the error that libspdm encountered, as for any
other `ErrorCode`.

## Basic Design and State Management

For encapsulated requests that originate from the Integrator the basic flow is
1. If possible, Integrator signals to the Requester that it should send `GET_ENCAPSULATED_REQUEST`,
   possibly for a specific session or outside of a session.
2. libspdm waits for the Requester to send `GET_ENCAPSULATED_REQUEST` in the appropriate channel.
3. libspdm calls into the encapsulated state management handler. The handler specifies the request
   message and its parameters.
    - The handler is implemented by the Integrator.
4. libspdm sends `ENCAPSULATED_REQUEST` and processes `DELIVER_ENCAPSULATED_RESPONSE`.
5. Control returns to the handler where the Integrator either terminates the encapsulated flow or
   specifies a new request message to be sent to the Requester.
    - This continues until the encapsulated flow is terminated by the Integrator.

Example encapsulated state management handler:
```C
/* libspdm receives a GET_ENCAPSULATED_REQUEST or DELIVER_ENCAPSULATED_RESPONSE message and calls
 * into encap_flow_handler. */

libspdm_return_t encap_flow_handler(
    void *spdm_context,
    const uint32_t *session_id,
    libspdm_encap_flow_type_t encap_flow_type,
    uint8_t last_request_code,
    libspdm_return_t encap_response_status,
    uint8_t error_code,
    bool *terminate_flow,
    size_t *encap_request_size,
    void *encap_request)
{
    if (LIBSPDM_STATUS_IS_ERROR(encap_response_status)) {
        /* The Requester returned an encapsulated ERROR in response to last_request_code, or its
         * encapsulated response could not be processed. The flow terminates either way, but for
         * ResponseNotReady libspdm reissues the outstanding request with RESPOND_IF_READY, so the
         * Integrator retains the state belonging to this flow, except in the cases that the user
         * guide lists. */
        if (encap_response_status != LIBSPDM_STATUS_NOT_READY_PEER) {
            /* Release the Integrator-defined state associated with this flow. */
        }

        return LIBSPDM_STATUS_SUCCESS;
    }

    /* Integrator can use a pointer in libspdm_session_info or non-session spdm_context to access
     * Integrator-defined state related to the encapsulated flow. */

    switch (state) {
    case a:
        /* Get digests. Information can be retrieved via LIBSPDM_DATA_PEER_* and
         * libspdm_get_data. */
        return libspdm_get_encap_request_get_digests(spdm_context, session_id,
                                                     encap_request_size, encap_request);
    case b:
        /* Get certificate chain from certificate slot 5. libspdm writes it into cert_chain, whose
         * size is then read with libspdm_get_encap_payload_size. */
        return libspdm_get_encap_request_get_certificate(spdm_context, session_id, 5,
                                                         sizeof(cert_chain), cert_chain,
                                                         encap_request_size, encap_request);
    case c:
        /* Get endpoint information using certificate slot 5, with signature requested. libspdm
         * writes it into ep_info, whose size is then read with libspdm_get_encap_payload_size. */
        return libspdm_get_encap_request_get_endpoint_info(
            spdm_context, session_id,
            SPDM_GET_ENDPOINT_INFO_REQUEST_SUBCODE_DEVICE_CLASS_IDENTIFIER,
            5,
            SPDM_GET_ENDPOINT_INFO_REQUEST_ATTRIBUTE_SIGNATURE_REQUESTED,
            sizeof(ep_info), ep_info,
            encap_request_size, encap_request);
    case d:
        /* Send events. */
        return libspdm_get_encap_request_send_event(spdm_context, *session_id,
                                                    encap_request_size, encap_request);
    case e: {
        /* Designate certificate slot 5 for session-based mutual authentication. libspdm conveys
         * it in the final ENCAPSULATED_RESPONSE_ACK. */
        libspdm_data_parameter_t parameter;
        uint8_t slot_id = 5;

        libspdm_zero_mem(&parameter, sizeof(parameter));
        parameter.location = LIBSPDM_DATA_LOCATION_SESSION;
        libspdm_write_uint32(parameter.additional_data, *session_id);

        libspdm_set_data(spdm_context, LIBSPDM_DATA_SESSION_ENCAP_REQ_SLOT_ID, &parameter,
                         &slot_id, sizeof(slot_id));
        *terminate_flow = true;
        return LIBSPDM_STATUS_SUCCESS;
    }
    case f:
        /* Terminate encapsulated flow. */
        *terminate_flow = true;
        return LIBSPDM_STATUS_SUCCESS;
    }
}
```

### Multiple Message Handling

When multiple encapsulated `GET_CERTIFICATE` requests are issued to retrieve a single certificate
chain, then libspdm handles the multiple `ENCAPSULATED_RESPONSE` and `DELIVER_ENCAPSULATED_RESPONSE`
messages. Once the entire certificate chain has been retrieved then libspdm calls
`encap_flow_handler()`.

When an encapsulated `KEY_UPDATE` request with `UpdateKey` or `UpdateAllKeys` is issued, libspdm
will handle sending the subsequent `KEY_UPDATE` with `VerifyNewKey`.
