# Asynchronous Requester Operations

This document proposes an asynchronous Requester API for applications that use an event loop. An
event loop waits in one thread for events, such as a socket that became readable or a timer that
expired, and handles them one after another. The
[OpenBMC `spdmd` daemon](https://github.com/openbmc/spdm) is an example of a downstream consumer
that would make use of this scheme.

A synchronous Requester function makes the calling thread wait until the Responder has answered,
so one thread can serve only one Responder at a time. With the asynchronous API one thread can
serve many Responders at the same time.

Asynchronous here means resumable. A call does the work that it can do without waiting, and
returns. libspdm keeps the progress in the SPDM context, and the Integrator calls libspdm again to
continue. The Integrator receives each response itself and passes it to libspdm. libspdm sends
each request through the send callback, which can report that the send is not complete. libspdm
still decides the order of the requests, the retries and the chunks, and validates every response.

The asynchronous Requester API is intended to support every libspdm Requester operation that
exchanges SPDM messages. Each supported operation has its own start function and uses the common
functions to process messages, continue the operation and cancel it. The synchronous API is not
changed, and the asynchronous API is disabled by default.

## Background

A synchronous Requester function such as `libspdm_get_certificate()` returns only when all its
responses have arrived or an error occurred. For each request it does the following:

1. It builds the request.
2. It sends the request by calling the send callback of the Integrator,
   `libspdm_device_send_message_func`, which can wait until the request is sent.
3. It calls the receive callback of the Integrator, `libspdm_device_receive_message_func`, which
   returns only when the Responder has answered or the timeout has expired.
4. It validates the response. If the function needs a further request, for example for the next
   portion of the certificate chain, it starts again at step 1.

Two error responses also make it sleep. After `Busy` it calls `libspdm_sleep()` and, if a retry
is left, sends the request again. After `ResponseNotReady`, for a request that allows it, it calls
`libspdm_sleep()` and sends `RESPOND_IF_READY`.

The use case is an Integrator that serves many Responders from one thread with an event loop, for
example a BMC daemon that attests tens of devices and also has to answer other requests. With the
synchronous functions it can only attest one device after another, because the receive callback has
to wait for each response. While the thread is blocked for one Responder, the event loop does not
run, so it cannot send a request to another Responder and cannot handle any other event.

A non-blocking socket alone does not solve this. If the receive callback returns without a
response, the synchronous function fails. It cannot return in the middle and be continued later.

## Proposal

The proposal adds asynchronous Requester functions next to the synchronous ones:

- libspdm runs only when the Integrator calls it. It creates no thread, event loop or timer
  and requires no additional callback.
- The synchronous functions keep their parameters, their results and their behavior. A
  synchronous function and its asynchronous operation use the same code to build a request and
  to validate its response.
- The transport layer and the secured message layer are not changed. The send callback has one
  more return value. The receive callback is not called in an asynchronous operation.

An *operation* is what one synchronous function does, for example the connection (`GET_VERSION`,
`GET_CAPABILITIES`, `NEGOTIATE_ALGORITHMS`) or reading a certificate chain. A synchronous function
can wait at three points. An *asynchronous operation*, below simply operation, does the same work.
At each of these points libspdm returns control to the Integrator. The output `wait` says whether
the Integrator waits for `SEND`, `RESPONSE` or `TIME` (short for `LIBSPDM_ASYNC_WAIT_SEND` and so
on, see API):

| A synchronous function can wait | An asynchronous operation |
| --- | --- |
| in the send callback, until the request is sent | The send callback can report that the send is not complete. `wait.kind` is `SEND`. |
| in the receive callback, until the response has arrived | libspdm does not call the receive callback. The Integrator passes the response to libspdm. `wait.kind` is `RESPONSE`. |
| in `libspdm_sleep()`, after `Busy` or `ResponseNotReady` | libspdm does not sleep. `wait.kind` is `TIME`. |

For the send this means that libspdm still calls the send callback, but does not need it to
finish the send. A send callback that does not wait needs no change. One that waits still works, but
the thread then waits inside it. To remove that wait, the callback returns
`LIBSPDM_STATUS_SEND_PENDING` instead (see Integrator Responsibilities).

After each call, `wait` says which of these steps comes next:

1. The Integrator calls a start function, for example `libspdm_async_init_connection()`. libspdm
   builds the first request, gives it to the send callback, and returns control to the
   Integrator.
2. If `wait.kind` is `SEND`, the send callback has reported that the send is not complete. The
   Integrator waits in its event loop until the send can go on, and calls
   `libspdm_async_continue()`. libspdm gives the same message to the send callback again.
3. If `wait.kind` is `RESPONSE`, the request is sent. The Integrator waits in its event loop for
   the response and passes it to `libspdm_async_process_message()`. libspdm validates it. If the
   operation has a further request, libspdm builds and sends it, and returns control again.
4. If `wait.kind` is `TIME`, libspdm has sent nothing, because the Responder answered `Busy` or
   `ResponseNotReady` and has to be asked again later. The Integrator waits for the time that
   libspdm reports, and calls `libspdm_async_continue()`.
5. This repeats until `wait` says that the operation has ended. The return value is then the
   result of the operation.

The validation of a response, including signature verification, runs in the calling thread
during the call.

## API

The feature is enabled with the macro `LIBSPDM_ENABLE_ASYNC_REQUESTER`. It is disabled by
default. The asynchronous functions and types are declared in
`include/library/asynchronous/spdm_requester_lib.h`, which `include/library/spdm_requester_lib.h`
includes.

Each synchronous function in the table has a *start function* with the same parameters plus one
last parameter, the output `wait`.

| Synchronous function | Start function |
| --- | --- |
| `libspdm_init_connection()` | `libspdm_async_init_connection()` |
| `libspdm_get_digest()` | `libspdm_async_get_digest()` |
| `libspdm_get_certificate()` | `libspdm_async_get_certificate()` |
| `libspdm_get_certificate_ex()` | `libspdm_async_get_certificate_ex()` |
| `libspdm_get_measurement()` | `libspdm_async_get_measurement()` |
| `libspdm_get_measurement_ex()` | `libspdm_async_get_measurement_ex()` |
| `libspdm_get_measurement_ex2()` | `libspdm_async_get_measurement_ex2()` |

Each start function is guarded by the same macros as its synchronous function. The start
functions in the table copy what `session_id`, `requester_context` and `requester_nonce_in` point
to. Their other pointers, except `wait`, must remain valid (see Lifetime in Integrator
Responsibilities).

The synchronous Requester functions can still be called for the SPDM context while no
operation runs in it.

Three functions are common to all operations:

```C
/* Process a message that the Integrator received for the running operation. */
libspdm_return_t libspdm_async_process_message(void *spdm_context,
                                               size_t message_size, const void *message,
                                               libspdm_async_wait_t *wait);

/* Continue the running operation after a LIBSPDM_ASYNC_WAIT_TIME or a LIBSPDM_ASYNC_WAIT_SEND. */
libspdm_return_t libspdm_async_continue(void *spdm_context, libspdm_async_wait_t *wait);

/* End the running operation, for example when no response arrived in time. */
libspdm_return_t libspdm_async_cancel(void *spdm_context);
```

`libspdm_async_cancel()` can be called whenever an operation runs, in any wait. It then returns
`LIBSPDM_STATUS_SUCCESS`. `libspdm_reset_context()` and `libspdm_deinit_context()` also end a
running operation when the Integrator calls them.

`message` is the transport layer message as the Integrator received it. It must not overlap
memory that libspdm writes during the call, which is the SPDM context, the scratch buffer, the
sender buffer, the receiver buffer, `wait` and the outputs of the operation. libspdm uses
`message` and `wait` only during the call and does not keep these pointers. The SPDM context
and, in every function that has it, `wait` must not be `NULL`. `message` must not be `NULL` and
`message_size` must not be `0`. Otherwise the call is rejected with
`LIBSPDM_STATUS_INVALID_PARAMETER`, before any other check.

Every call with a non-`NULL` `wait` fills it:

```C
#define LIBSPDM_ASYNC_WAIT_NONE 0      /* No operation is running. time_us is 0. */
#define LIBSPDM_ASYNC_WAIT_RESPONSE 1  /* Wait for the response, at most time_us. */
#define LIBSPDM_ASYNC_WAIT_SEND 2      /* Wait for the send, at most time_us if it is not 0. */
#define LIBSPDM_ASYNC_WAIT_TIME 3      /* Wait for time_us. */

typedef struct {
    uint8_t kind;          /* LIBSPDM_ASYNC_WAIT_* */
    bool deadline_valid;   /* deadline_us is valid. */
    uint64_t time_us;      /* In microseconds. */
    uint64_t deadline_us;  /* In microseconds. Only after ResponseNotReady. */
} libspdm_async_wait_t;
```

| `wait.kind` | Return value | The Integrator then |
| --- | --- | --- |
| `RESPONSE` | success | Waits at most `time_us` for the response and passes it to `libspdm_async_process_message()`. |
| `TIME` | success | Waits `time_us`, then calls `libspdm_async_continue()`. After `ResponseNotReady` there is also a latest time, `deadline_us` (see Busy and ResponseNotReady). |
| `SEND` | success | Waits until the send can go on, at most `time_us` if it is not `0` (see Integrator Responsibilities), then calls `libspdm_async_continue()`. |
| `NONE` | success, a warning or an error | No operation is running. If this call ended one, the return value is its result, as the synchronous function returns it. |
| not `NONE` | an error | libspdm rejected the call. The operation continues unchanged. |

libspdm rejects a call that does not fit the reported `wait`, for example a message during a
`TIME` wait or a `SEND` wait, with `LIBSPDM_STATUS_INVALID_STATE_LOCAL`. A rejected call
reports the same `wait` again. Its `time_us` is the first value, not the time that is left. The
Integrator keeps its timer and does not restart it. If no operation is running,
`libspdm_async_process_message()`, `libspdm_async_continue()` and `libspdm_async_cancel()`
return `LIBSPDM_STATUS_INVALID_STATE_LOCAL`.

Apart from a `NULL` pointer for `wait` or the SPDM context, a start function can fail in two ways.
If an operation is already running in the SPDM context, the call is rejected with
`LIBSPDM_STATUS_INVALID_STATE_LOCAL` and `wait` describes that operation. If the first request
cannot be built or sent, for example because the connection is not established, `wait.kind` is
`NONE` and no operation runs. This is also the result when an earlier operation ended in a way that
requires a new connection (see Ending an Operation).

A `message` that is larger than the buffer that a synchronous function gives to the receive
callback ends the operation with `LIBSPDM_STATUS_BUFFER_TOO_SMALL`.

In an asynchronous operation the send callback can return `LIBSPDM_STATUS_SEND_PENDING` (see
Integrator Responsibilities).

The Integrator uses the API as follows. This is pseudo-code of an Integrator, not code of libspdm.
`suspend_until()`, `deadline_passed()`, `timed_out` and the loop belong to the Integrator. The
example is `libspdm_async_init_connection()`, and the loop is the same for every operation.

```C
status = libspdm_async_init_connection(spdm_context, false, &wait);
if (LIBSPDM_STATUS_IS_ERROR(status)) {
    /* No operation of this call runs, because it was rejected or its first request could not be
     * built or sent. If another operation runs in this SPDM context, wait describes that
     * operation, so this code must not continue with it. */
    return status;
}

while (wait.kind != LIBSPDM_ASYNC_WAIT_NONE) {
    /* The Integrator waits only here. This code stops here, and the thread goes back
     * to the event loop and serves the other Responders. The code goes on when what wait.kind
     * asks for has happened. For a response or a send, timed_out is true if that took too
     * long. If wait.deadline_valid is true, timed_out is also true if wait.deadline_us has
     * passed and RESPOND_IF_READY is not sent (see Busy and ResponseNotReady). */
    timed_out = suspend_until(&wait, &message_size, &message);

    if (timed_out) {
        /* The Integrator reports the timeout itself. The request can still be outstanding, or
         * the Responder can still keep the response, so libspdm requires a new connection after
         * this cancel (see Ending an Operation). */
        libspdm_async_cancel(spdm_context);
        if (wait.kind == LIBSPDM_ASYNC_WAIT_RESPONSE) {
            return LIBSPDM_STATUS_RECEIVE_FAIL;
        }
        if (wait.deadline_valid && deadline_passed(&wait)) {
            /* RESPOND_IF_READY was not sent before wait.deadline_us. This example does not try
             * after the deadline. */
            return LIBSPDM_STATUS_NOT_READY_PEER;
        }
        /* The send took too long. */
        return LIBSPDM_STATUS_SEND_FAIL;
    }

    if (wait.kind == LIBSPDM_ASYNC_WAIT_RESPONSE) {
        status = libspdm_async_process_message(spdm_context, message_size, message, &wait);
    } else {
        /* LIBSPDM_ASYNC_WAIT_TIME or LIBSPDM_ASYNC_WAIT_SEND. */
        status = libspdm_async_continue(spdm_context, &wait);
    }

    if (LIBSPDM_STATUS_IS_ERROR(status) && (wait.kind != LIBSPDM_ASYNC_WAIT_NONE)) {
        /* libspdm rejected the call, and the operation still runs. This example ends it. */
        libspdm_async_cancel(spdm_context);
        return status;
    }
}

/* The operation has ended. status is its result, as libspdm_init_connection() returns it. */
return status;
```

How `suspend_until()` works is the Integrator's choice. It can be a coroutine that is suspended
there and resumed by the event loop, or a function that returns there and is called again for the
next event.

## Integrator Responsibilities

### Receiving

- **SPDM context:** The Integrator passes a received message to the SPDM context of the
  Responder that sent it. How it tells the Responders apart is outside libspdm.

- **Response timeout:** For `RESPONSE`, `time_us` is the timeout that a synchronous function
  passes to the receive callback. If no response arrives in that time, the Integrator calls
  `libspdm_async_cancel()`.

- **Early response:** If the response arrives before the send is reported as complete, the
  Integrator keeps it and passes it to libspdm when `wait.kind` is `RESPONSE`.

- **Other messages:** libspdm processes every message that it is given during a `RESPONSE` wait
  as the response to the current request, as a synchronous function does with what the receive
  callback returns. A message that is not a valid response ends the operation with the status
  of the synchronous function. The Integrator discards a message that arrives at any other
  time, except an early response.

### Sending

- **Return value:** In an asynchronous operation the callback returns
  `LIBSPDM_STATUS_SEND_PENDING` when the send is not complete. That is the case when the
  message, or a part of it, could not be sent yet, or when the result of the send is not known
  yet. Success means that the send is complete.

- **Continuing:** The Integrator calls `libspdm_async_continue()` when the send can go on, which
  means that more of the message can be sent or that the result of the send is known. The result can
  be a failure. libspdm then calls the callback again with the same message and size.

- **Repeated call:** In this repeated call the callback does not send again what was already
  sent. The callback itself remembers how far the send is. It returns success,
  `LIBSPDM_STATUS_SEND_PENDING` again, or an error. An error ends the operation, as a send that
  fails at once does.

- **Message:** A callback that needs the message between two calls keeps a copy.

- **Kind of call:** libspdm does not tell the callback whether an asynchronous operation calls it.
  The callback gets the same `timeout` as from a synchronous function. An Integrator that also
  calls synchronous functions for the SPDM context itself records which kind of call is running.
  This matters because `LIBSPDM_STATUS_SEND_PENDING` is an error status. If a callback returns it
  to a synchronous function or to a Responder, the send fails as for any other send error.

- **Send timeout:** For `SEND`, `time_us` is `RTT` (`LIBSPDM_DATA_CAPABILITY_RTT_US`), the limit
  for the whole send. libspdm has no clock, so the Integrator starts one timer at the first
  `SEND` and keeps it when `SEND` is reported again. `RTT` is `0` unless the Integrator has set
  it. If `time_us` is `0`, the Integrator uses a limit of its own. The response timeout starts
  when the send is complete.

- **Sender buffer:** While a send is pending libspdm keeps the sender buffer that it has
  acquired (see Buffers). Until libspdm releases it, the Integrator must not use that memory
  for another SPDM context. If the send callback can return `LIBSPDM_STATUS_SEND_PENDING`, the
  simplest way is a sender buffer for each SPDM context.

### During an Operation

- **Lifetime:** Until the operation has ended, the SPDM context and the memory behind the pointers
  of the start function must remain valid, and the Integrator must not change them. The exceptions
  are `wait` and the pointers that libspdm copies at the start (see API). After the operation has
  ended with an error, or after a cancel, the outputs are not valid. The exception, as in the
  synchronous function, is the needed size in `cert_chain_size` when the certificate chain does not
  fit.

- **No synchronous call:** The Integrator must not call a synchronous Requester function for an
  SPDM context while an operation runs in it.

- **No nested calls:** From inside its send callback or its buffer functions, the Integrator must
  not call an asynchronous function for the same SPDM context, and must not end the operation
  with `libspdm_reset_context()` or `libspdm_deinit_context()`.

### One Operation for Each Responder

- **One at a time:** One operation runs in an SPDM context. This follows the rule of DSP0274 that
  a Requester has one outstanding request for a Responder within a connection. The secure sessions
  of a Responder are part of the same connection, so the rule also holds across sessions. libspdm
  applies it to the whole operation, not to each request, so no other request is sent between two
  requests of an operation, for example between two portions of a certificate chain. This is
  stricter than DSP0274 requires.

- **No second context:** A second SPDM context for the same connection is not a way to have two
  requests outstanding. The rule of DSP0274 is for the connection, not for the SPDM context, and
  the two contexts would not share the connection state, the transcripts or the sessions.

- **Queue:** An Integrator that has several users for one Responder, for example attestation
  and a vendor defined exchange inside a session, keeps a queue for that Responder and starts
  the next operation when `wait.kind` is `NONE`. The queue is in the Integrator because the
  Integrator knows its users and their priorities. Operations for different Responders run at
  the same time.

- **Heartbeat:** The Integrator cannot send `HEARTBEAT` for an SPDM context while an operation
  runs in that context. A secure session can therefore expire if an operation leaves a long
  enough gap in the traffic of the session, and the Integrator has to handle that.

### After a Cancel

`libspdm_async_cancel()` ends the operation in the Requester. It sends nothing to the
Responder. What libspdm does with the SPDM context is in Ending an Operation in Design. The
first two points below also apply when the Integrator ends an operation with
`libspdm_reset_context()` or `libspdm_deinit_context()`.

- **Timer and send:** The Integrator stops its timer. If a send was pending, the Integrator ends
  that send, clears what its callback remembers about it, and ignores its later events, because
  libspdm cannot stop what the callback has started.

- **Late response:** A response of the canceled operation can still arrive. The Integrator must not
  pass it to libspdm, also not during a later operation, because libspdm would process it as the
  response of that operation (see Other messages). Passing each message to the right SPDM context is
  not enough for this. The Integrator recognizes such a response by means outside libspdm, for
  example the message tag of MCTP.

- **New connection:** If the exchange of the canceled operation was not complete, libspdm
  requires a new connection. Every start function other than `libspdm_async_init_connection()`
  fails until then (see Ending an Operation).

- **Sessions:** libspdm then also frees the secure sessions of the SPDM context. The Integrator
  drops what it keeps for them and sets them up again after the new connection.

## Design

Between two calls libspdm keeps the progress of the operation in the SPDM context. One SPDM
context holds the progress of one operation.

### Flow of an Operation

Each call reads the progress, does one piece of work, and returns.
`libspdm_async_process_message()` does this:

1. It decodes the message, as a synchronous function does after the receive callback.
2. It handles `LargeResponse` or a chunk of a large SPDM message, if the message is one
   (see Large SPDM Messages).
3. It validates the complete response against the request that it has kept. `Busy` and
   `ResponseNotReady` are handled as the next section describes. Any other `ERROR` response
   ends the operation with the status that the synchronous function returns for it.
4. It sends the next request, if the operation has one.

`libspdm_async_init_connection()` is shown below, call by call. Calls 2 and 3 show a pending send.

```
Integrator                              libspdm
----------                              -------

Call 1. The operation starts. GET_VERSION is sent at once.

libspdm_async_init_connection()   ----> builds GET_VERSION
                                        send callback: the message is sent
SUCCESS, wait = RESPONSE          <----

      The Integrator waits in its event loop and serves the other Responders.
      VERSION arrives.

Call 2. VERSION is processed. The send of GET_CAPABILITIES is pending.

libspdm_async_process_message()   ----> validates VERSION
  (VERSION)                             builds GET_CAPABILITIES
                                        send callback: LIBSPDM_STATUS_SEND_PENDING
SUCCESS, wait = SEND              <----

      The Integrator waits until the send can go on, within the send timeout.

Call 3. The pending send of GET_CAPABILITIES is completed.

libspdm_async_continue()          ----> send callback, the same message: the message is sent
SUCCESS, wait = RESPONSE          <----

      The Integrator waits. CAPABILITIES arrives.

Call 4. CAPABILITIES is processed. NEGOTIATE_ALGORITHMS is sent at once.

libspdm_async_process_message()   ----> validates CAPABILITIES
  (CAPABILITIES)                        builds NEGOTIATE_ALGORITHMS
                                        send callback: the message is sent
SUCCESS, wait = RESPONSE          <----

      The Integrator waits. ALGORITHMS arrives.

Call 5. ALGORITHMS is processed. The operation ends.

libspdm_async_process_message()   ----> validates ALGORITHMS
  (ALGORITHMS)                          no request follows
SUCCESS, wait = NONE              <----
```

### Busy and ResponseNotReady

Where the synchronous function sleeps and then sends a request, libspdm sends nothing and
returns control to the Integrator. `wait.kind` is `TIME`:

- **After `Busy` outside a chunk transfer, if a retry is left:** `time_us` is the retry delay
  (`LIBSPDM_DATA_REQUEST_RETRY_DELAY_TIME`). When the Integrator calls
  `libspdm_async_continue()`, libspdm builds and sends the request again, as the synchronous
  function does.

- **After `ResponseNotReady`, where the synchronous function sends `RESPOND_IF_READY`:**
  `time_us` is `RDT`, `2^RDTExponent` microseconds. When the Integrator calls
  `libspdm_async_continue()`, libspdm sends `RESPOND_IF_READY`.

In every other case the operation ends with the status of the synchronous function.

DSP0274 gives two times for `RESPOND_IF_READY`. The Requester should wait `RDT` before it sends
it. After `WTMax`, `(RDT * RDTM) - RTT`, the Responder is allowed to drop the response. `wait`
reports both:

- **Two times:** After `ResponseNotReady`, `deadline_valid` is `true` and `deadline_us` is
  `WTMax`. `RESPOND_IF_READY` should be sent after `time_us`, and completely before
  `deadline_us`. If its send is pending, `wait` reports the same `deadline_us` again with the
  `SEND` wait.

- **Start of the times:** Both count from the moment the Integrator received the
  `ResponseNotReady`, not from the return of the call that processed it. libspdm has no clock,
  so the Integrator keeps the two times.

- **Late call:** libspdm does not refuse a `libspdm_async_continue()` that comes after
  `deadline_us`, because the Responder is allowed to drop the response then, but does not have
  to. An Integrator that does not want to try calls `libspdm_async_cancel()` instead.

- **No time between them:** If `WTMax` is not larger than `RDT`, for example with a large `RTT`,
  `deadline_us` is not larger than `time_us`. It is `0` if `WTMax` is not positive. libspdm
  reports the values as they are, and the Integrator decides whether to try.

In the handling of `Busy` and `ResponseNotReady`, the asynchronous operation differs from the
synchronous function in these points:

- **Last `Busy`:** When no retry is left, the operation ends at once. The synchronous function
  sleeps for the retry delay once more before it returns. No request follows that wait.

- **`Busy` in a certificate chain:** The operation sends again only the portion that got
  `Busy`, so the number of retries (`LIBSPDM_DATA_REQUEST_RETRY_TIMES`) counts for each request,
  not for the whole chain. The portions that are already received are not requested again. The
  synchronous function starts the chain again from offset `0`.

- **`Busy` in a chunk transfer:** `Busy` in answer to `CHUNK_SEND` or `CHUNK_GET` ends the
  operation as if no retry were left, and a new connection is required (see Ending an
  Operation). The synchronous function sends the original request again. DSP0274 does not
  allow a request that is not part of the transfer, other than `GET_VERSION`, while the
  Responder keeps the transfer.

### Pending Send

Calls 2 and 3 of the flow above show a pending send. It does not count against the `Busy`
retries. Every message of an operation can be pending, also `RESPOND_IF_READY`, `CHUNK_SEND` and
`CHUNK_GET`.

### Ending an Operation

An operation ends in one of three ways: its last response is accepted, a call returns an error
with `wait.kind` `NONE`, or the Integrator calls `libspdm_async_cancel()`,
`libspdm_reset_context()` or `libspdm_deinit_context()`.

`NONE` means that no operation runs in libspdm. It does not say that the Responder has answered
every request. DSP0274 allows one outstanding request for a Responder, and a request is
outstanding until its response is received completely. A synchronous function returns only
when the response has arrived or its wait has ended. An asynchronous operation can be ended by
the Integrator at any point, so libspdm tracks whether the Responder has answered.

The *exchange* of an operation is *complete* when the Responder has answered the last request
that libspdm gave to the send callback, and keeps nothing for it:

- libspdm received the response to that request, or an `ERROR` other than `ResponseNotReady` and
  `LargeResponse`. The response counts if it has the response code expected for the request, also
  when libspdm does not accept its content. After `ResponseNotReady` an `ERROR` does not count,
  in answer to `RESPOND_IF_READY` or to the request when it is sent again after `Busy`, because
  it does not show that the Responder has dropped the response.
- No `CHUNK_SEND` or `CHUNK_GET` transfer is active.

If an operation ends while its exchange is not complete, libspdm requires a new connection:

- It sets the connection state to `LIBSPDM_CONNECTION_STATE_NOT_STARTED`, as it does after
  `RequestResynch`. A start function and a synchronous function that check the connection state
  then fail until `libspdm_async_init_connection()` or `libspdm_init_connection()` has run.
  `libspdm_send_data()`, `libspdm_receive_data()` and `libspdm_send_receive_data()` do not check
  it, so the Integrator does not call them until then.
- It frees every secure session of the SPDM context.

The reason is that only `GET_VERSION` is allowed at any time. It makes the Responder drop an
outstanding request, a response that it keeps for `RESPOND_IF_READY`, a chunk transfer and all
sessions, so both sides start from the same state. After a response timeout or a send failure
DSP0274 would also allow the next request. libspdm has no clock and does not know what the
transport has sent, so it uses the one rule in these cases too.

The table gives the result for one request and its response. If two rows apply, the one that
requires a new connection decides. An operation whose requests depend on each other, such as
session setup, can require a new connection in more cases.

| The operation ended because | New connection required |
| --- | --- |
| The last response was accepted. | no |
| The response has the response code expected for the request, and libspdm does not accept it, for example because of a wrong field or a wrong signature. | no |
| The Responder answered with an `ERROR` other than `ResponseNotReady` and `LargeResponse`, for example `Busy` when no retry is left. A cancel in the `TIME` wait after `Busy` is the same case. | no, except after `RequestResynch`, as in the synchronous function |
| The Integrator canceled the operation in a `RESPONSE` or `SEND` wait, which includes a response timeout, or the send callback returned an error. | yes |
| `ResponseNotReady` was received and the response to the request has not arrived since, for example a cancel in the `TIME` wait or an `ERROR` in answer to `RESPOND_IF_READY`. The Responder can still keep the response. | yes |
| A `CHUNK_SEND` or `CHUNK_GET` transfer was active, also after `Busy` to one of them. The Responder can still keep the transfer. `EarlyErrorDetected` in `CHUNK_SEND_ACK` is the exception, because it ends the transfer on both sides. | yes |
| The message cannot be decoded, or it is not the response to the request and not an `ERROR`. | yes |

After a cancel or an error, libspdm also does the following:

- It ends a chunk transfer in the Requester. If the `CHUNK_SEND` transfer of a large request has
  not ended, this also removes the request from the message log.
- It releases the sender buffer of a pending send.
- It stops using the pointers of the start function.

### Transcripts

An operation appends to the transcripts and resets them as its synchronous function does, also
when the Responder answers `Busy`, `ResponseNotReady` or `LargeResponse`. For the measurement
transcript (L1/L2) DSP0274 says that `ResponseNotReady` and `LargeResponse` do not reset it and
that any other `ERROR` does. `RESPOND_IF_READY` and the chunk messages are not part of it. A
later operation continues it only after `MEASUREMENTS` without a signature was accepted.

If libspdm does not accept a `MEASUREMENTS` without a signature, it resets its transcript while
the Responder can still hold the exchange in L1. The exchange is complete, so no new connection
is required, and the signature of the next `MEASUREMENTS` does not verify unless a request other
than `GET_MEASUREMENTS` has reset L1 before. The synchronous function behaves the same.

If an operation ends while its exchange is not complete, the state of the transcript in the
Responder is not known. The new connection that libspdm then requires (see Ending an Operation)
resets the transcripts on both sides before they are used again.

### Secure Session

- **Session ID:** libspdm uses the session ID that the start function was given to encode
  every request and decode every response of the operation.

- **Sequence numbers:** A request is encoded once. If its send is pending, libspdm gives the
  same encoded message to the send callback again, so a request uses one sequence number.

- **End of an operation:** If an operation ends while its exchange is not complete, libspdm frees
  every secure session of the SPDM context, whether the operation ran inside a session or not (see
  Ending an Operation). A later synchronous or asynchronous call with the session ID of a freed
  session fails.

### Large SPDM Messages

A large request or response is transferred in chunks inside the operation. The Integrator
passes each `CHUNK_SEND_ACK` and `CHUNK_RESPONSE` to `libspdm_async_process_message()` as it
does any other response, and libspdm sends the next `CHUNK_SEND` or `CHUNK_GET`. The Integrator
does not assemble chunks.

### Buffers

- **Receiver buffer:** libspdm acquires the receiver buffer only inside a call and releases it
  before the call returns.

- **Sender buffer:** libspdm acquires and releases it inside a call too. A pending send is the
  exception. libspdm then keeps the sender buffer that it has acquired. libspdm releases that buffer
  when the send is complete or when the operation ends.

- **Never both:** libspdm never holds the sender buffer and the receiver buffer at the same
  time, so they can be the same buffer (`doc/design.md`).

- **Size of the scratch buffer:** If `LIBSPDM_ENABLE_ASYNC_REQUESTER` is set, the scratch buffer
  can be larger. `libspdm_get_sizeof_required_scratch_buffer()` returns the required size.

- **Sharing between SPDM contexts:**
    - On one thread the receiver buffer and the memory for `message` can be shared by all SPDM
      contexts, because libspdm uses them only inside a call. Memory that holds an early response
      is in use until the Integrator has passed that response to libspdm.
    - The exception is memory that is also the sender buffer of an SPDM context. It cannot be shared
      if a send of that SPDM context can be pending (see Sender buffer in Integrator
      Responsibilities).
    - The scratch buffer belongs to one SPDM context and cannot be shared, because libspdm
      keeps data of the operation in it between two calls.

## Requirements

- `Async_No_Receive`: libspdm shall perform an asynchronous operation without calling
  `libspdm_device_receive_message_func`.
    - Rationale: The Integrator receives every response in its event loop.

- `Async_No_Sleep`: libspdm shall perform an asynchronous operation without calling
  `libspdm_sleep()`.
    - Rationale: A sleep inside libspdm stops the event loop of the Integrator.

- `Async_Send`: When `libspdm_device_send_message_func` reports that the send of a request is not
  complete, libspdm shall return control to the Integrator, and give the same encoded message
  to the function again when the Integrator continues the operation.
    - Rationale: The request is built and encoded once. Inside a secure session a second encoding
      would use a second sequence number.

- `Async_Message`: libspdm shall not write to the message that is passed to
  `libspdm_async_process_message()`, and shall not read beyond its size.
    - Rationale: The message is in memory of the Integrator, which can be read-only, as the
      receiver buffer can be (`doc/design.md`: "libspdm never writes data to the receive buffer
      so the buffer may be read-only").

- `Async_Wait`: When a function that has a `wait` output returns, libspdm shall report in it what
  the Integrator waits for next, and the time that a synchronous function uses at that point, which
  is the timeout that it passes to the callback or the time that it sleeps.
    - Source: The description of `libspdm_device_send_message_func` gives its timeout as `RTT`,
      and that of `libspdm_device_receive_message_func` as `RTT` plus either `CT` or `ST1`.
    - Rationale: The Integrator does not need to know the SPDM timing rules.

- `Async_Deadline`: While `RESPOND_IF_READY` is due after `ResponseNotReady`, libspdm shall also
  report `WTMax` in `wait`.
    - Source: In DSP0274 `WTMax` is `(RDT * RDTM) - RTT`, and after it "the Responder is allowed to
      drop the response".
    - Rationale: libspdm has no clock. The Integrator, which has one, can then send
      `RESPOND_IF_READY` in time or give up.

- `Async_Protocol`: libspdm shall determine the order of the requests of an operation, the retry
  after `Busy`, `RESPOND_IF_READY` after `ResponseNotReady`, the portions of a certificate chain,
  and the chunks of a large SPDM message.
    - Rationale: An Integrator does not repeat the SPDM logic of the synchronous functions.

- `Async_Same_Result`: libspdm shall validate every response with the checks of the synchronous
  function, and give the same results, transcripts and connection state when the responses are
  the same. The exceptions are the differences listed in Busy and ResponseNotReady, and the
  connection state and the sessions after an operation that ended while its exchange was not
  complete.
    - Rationale: An Integrator can change from a synchronous function to its asynchronous
      operation and gets the same results.

- `Async_Shared_Functions`: libspdm shall use the same functions to build a request and to
  validate its response in a synchronous function and in an asynchronous operation.
    - Rationale: A correction to these functions applies to both.

- `Async_Session`: When a start function is called with the session ID of an established secure
  session, libspdm shall send the requests and process the responses as secured messages of that
  session.
    - Rationale: The same requests are used inside a session, and the synchronous functions
      take a session ID for them.

- `Async_Buffers`: libspdm shall not hold the sender buffer and the receiver buffer at the same
  time, and shall hold neither of them between two calls, except the sender buffer while a send
  is pending.
    - Source: `doc/design.md`: "libspdm always releases the send buffer before acquiring the
      receive buffer and releases the receive buffer before acquiring the send buffer."
    - Rationale: The sender buffer and the receiver buffer of an SPDM context can be the same
      buffer.

- `Async_One_Operation`: If a start function is called with a `wait` that is not `NULL` while an
  operation runs in the same SPDM context, then libspdm shall reject the call with
  `LIBSPDM_STATUS_INVALID_STATE_LOCAL` without changing the running operation.
    - Rationale: An operation returns control to the Integrator before it has ended, so a
      second call is possible.

- `Async_Cancel`: When the Integrator calls `libspdm_async_cancel()`, libspdm shall end the
  operation and stop using the pointers that the Integrator gave for its results.
    - Rationale: The Integrator can then release them, for example after a timeout.

- `Async_Exchange`: If an operation ends while its exchange with the Responder is not complete,
  then libspdm shall set the connection state to `LIBSPDM_CONNECTION_STATE_NOT_STARTED` and free
  the secure sessions of the SPDM context.
    - Source: In DSP0274 a Requester has one outstanding request for a Responder within a
      connection, a chunk transfer is not interrupted by another request, and `GET_VERSION` can
      be sent at any time and resets the state of the Responder.
    - Rationale: The Responder can still keep the request, a response or a chunk transfer. The
      next request that it is sure to accept is `GET_VERSION`.

- `Async_Synchronous_Unchanged`: libspdm shall keep the functions, parameters and behavior of the
  synchronous API unchanged. While `LIBSPDM_ENABLE_ASYNC_REQUESTER` is not set, libspdm shall
  not add a public function or change the size of the SPDM context.
    - Rationale: Existing Integrators are not affected while the macro is not set. The only
      additions to the public headers are then the macro itself and the status value
      `LIBSPDM_STATUS_SEND_PENDING` with its description. If the macro is set, the scratch
      buffer can be larger (see Buffers).
