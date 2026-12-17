# Asynchronous Requester Operations

This document proposes an asynchronous Requester API for applications that use an event loop. An
event loop is one thread that waits for events, such as a socket that became readable or a timer
that expired, and handles them one after another. The
[OpenBMC `spdmd` daemon](https://github.com/openbmc/spdm) is an example of a downstream consumer
that would make use of this scheme.

A synchronous Requester function makes the calling thread wait until the Responder has answered,
so one thread can serve only one Responder at a time. With the proposed API one thread can serve
many Responders at the same time.

Asynchronous here means resumable. A call does the work that it can do without waiting, and
returns. libspdm keeps the progress in the SPDM context, and the Integrator calls libspdm again to
continue. The Integrator receives each response itself and passes it to libspdm. libspdm sends
each request through the existing send callback, which can report that the send is not complete.
libspdm still decides the order of the requests, the retries and the chunks, and validates every
response.

The new API covers the connection (`GET_VERSION`, `GET_CAPABILITIES`, `NEGOTIATE_ALGORITHMS`),
`GET_DIGESTS`, `GET_CERTIFICATE` and `GET_MEASUREMENTS`. The synchronous API is not changed, and
the new API is disabled by default.

## Background

The libspdm Requester API is currently synchronous. A function such as
`libspdm_get_certificate()` returns only when all its responses have arrived or an error occurred.
For each request it does the following:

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

A receive callback normally waits in a blocking read, and a send callback can wait too, until
the request is sent. So the calling thread is blocked for the whole function: for every request
of `libspdm_init_connection()`, and for every portion of the chain in
`libspdm_get_certificate()`.

The use case is an Integrator that serves many Responders from one thread with an event loop, for
example a BMC daemon that attests tens of devices and also has to answer other requests. With the
synchronous functions it can only attest one device after another, because the receive callback
has to wait for each response. While the thread is blocked for one Responder, the event loop
does not run: it cannot send a request to another Responder and cannot handle any other event.
One slow Responder delays all the others.

A non-blocking socket alone does not solve this. If the receive callback returns without a
response, the synchronous function fails. It cannot return in the middle and be continued later.

## Proposal

The proposal adds asynchronous Requester functions next to the synchronous ones. The synchronous
ones stay, and libspdm stays the same kind of library:

- libspdm stays a library that runs only when the Integrator calls it. No thread, event loop,
  timer or new callback is added.
- The synchronous functions keep their parameters, their results and their behavior. A
  synchronous function and its asynchronous operation use the same code to build a request and
  to validate its response.
- The transport layer and the secured message layer are not changed. The send callback gets one
  new return value. The receive callback is not called in an asynchronous operation.

An *operation* is what one synchronous function does today, for example the connection
(`GET_VERSION`, `GET_CAPABILITIES`, `NEGOTIATE_ALGORITHMS`) or reading a certificate chain. A
synchronous function can wait at three points. An *asynchronous operation* does the same work. At
each of these points libspdm returns to the Integrator. The output `wait` says what the Integrator
waits for: `SEND`, `RESPONSE` or `TIME` (short for `LIBSPDM_ASYNC_WAIT_SEND` and so on, see API):

| A synchronous function can wait | An asynchronous operation |
| --- | --- |
| in the send callback, until the request is sent | The send callback can report that the send is not complete. `wait.kind` is `SEND`. |
| in the receive callback, until the response has arrived | libspdm does not call the receive callback. The Integrator passes the response to libspdm. `wait.kind` is `RESPONSE`. |
| in `libspdm_sleep()`, after `Busy` or `ResponseNotReady` | libspdm does not sleep. `wait.kind` is `TIME`. |

For the send this means: libspdm still calls the send callback, but does not need it to finish
the send. A send callback that does not wait needs no change. One that waits still works, but
the thread then waits inside it. To remove that wait, the callback returns
`LIBSPDM_STATUS_SEND_PENDING` instead (see Integrator Responsibilities).

In sequence. After each call, `wait` says which of these steps comes next:

1. The Integrator calls a start function, for example `libspdm_async_init_connection()`. libspdm
   builds the first request, gives it to the send callback, and returns.
2. If `wait.kind` is `SEND`, the send callback has reported that the send is not complete. The
   Integrator waits in its event loop until the send can go on, and calls
   `libspdm_async_continue()`. libspdm gives the same message to the send callback again.
3. If `wait.kind` is `RESPONSE`, the request is sent. The Integrator waits in its event loop for
   the response and passes it to `libspdm_async_process_message()`. libspdm validates it. If the
   operation has a further request, libspdm builds and sends it, and returns again.
4. If `wait.kind` is `TIME`, libspdm has sent nothing: the Responder answered `Busy` or
   `ResponseNotReady` and has to be asked again later. The Integrator waits for the time that
   libspdm reports, and calls `libspdm_async_continue()`.
5. This repeats until `wait` says that the operation has ended. The return value is then the
   result of the operation.

The Integrator chooses which operation to start. libspdm controls what happens inside the
operation: the order of the requests, the retries, large SPDM messages, and the validation of
every response. That validation, including signature verification, still runs in the calling
thread. Only the waiting is removed.

## API

The feature is enabled with the macro `LIBSPDM_ENABLE_ASYNC_REQUESTER` in `spdm_lib_config.h`. It
is disabled by default. The new functions and the new type are declared at the end of
`spdm_requester_lib.h`.

Each synchronous function in the table gets a *start function* with the same parameters plus one
last parameter, the output `wait`.

| Synchronous function | Start function |
| --- | --- |
| `libspdm_init_connection()` | `libspdm_async_init_connection()` |
| `libspdm_get_digest()` | `libspdm_async_get_digest()` |
| `libspdm_get_certificate()` | `libspdm_async_get_certificate()` |
| `libspdm_get_certificate_ex()` | `libspdm_async_get_certificate_ex()` |
| `libspdm_get_measurement_ex2()` | `libspdm_async_get_measurement_ex2()` |

These are the functions that an attestation with signed measurements uses. No start function is
added for `libspdm_get_measurement()` and `libspdm_get_measurement_ex()`. They differ from
`libspdm_get_measurement_ex2()` only in their parameters, so the Integrator uses
`libspdm_async_get_measurement_ex2()` instead. Each start function is guarded by the same macros
as its synchronous function. A start function copies what `session_id`, `requester_context` and
`requester_nonce_in` point to. Its other pointers, except `wait`, must remain valid (see Lifetime
in Integrator Responsibilities).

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

`message` is the transport layer message as the Integrator received it. It must not be inside the
scratch buffer. It must not be inside the sender buffer or the receiver buffer either: libspdm
acquires those during the call. libspdm uses `message` and `wait` only during the call and does
not keep these pointers. The SPDM context and, in every function that has it, `wait` must not be
`NULL`. `message` must not be `NULL` and `message_size` must not be `0`. Otherwise the call is
rejected with `LIBSPDM_STATUS_INVALID_PARAMETER`.

Every call that has a `wait` parameter fills it:

```C
#define LIBSPDM_ASYNC_WAIT_NONE 0      /* No operation is running. time_us is 0. */
#define LIBSPDM_ASYNC_WAIT_RESPONSE 1  /* Wait for the response, at most time_us. */
#define LIBSPDM_ASYNC_WAIT_SEND 2      /* Wait for the send, at most time_us if it is not 0. */
#define LIBSPDM_ASYNC_WAIT_TIME 3      /* Wait for time_us. */

typedef struct {
    uint8_t kind;      /* LIBSPDM_ASYNC_WAIT_* */
    uint64_t time_us;  /* In microseconds. */
} libspdm_async_wait_t;
```

| `wait.kind` | Return value | The Integrator then |
| --- | --- | --- |
| `RESPONSE` | success | Waits at most `time_us` for the response and passes it to `libspdm_async_process_message()`. |
| `TIME` | success | Waits `time_us`, then calls `libspdm_async_continue()`. |
| `SEND` | success | Waits until the send can go on, at most `time_us` if it is not `0` (see Integrator Responsibilities), then calls `libspdm_async_continue()`. |
| `NONE` | success, a warning or an error | No operation is running. If this call ended one, the return value is its result, as the synchronous function returns it. |
| not `NONE` | an error | libspdm rejected the call. The operation continues unchanged. |

libspdm rejects a call that does not fit the reported `wait`, for example a message during a
`TIME` wait or a `SEND` wait, with `LIBSPDM_STATUS_INVALID_STATE_LOCAL`. A rejected call
reports the same `wait` again. Its `time_us` is the first value, not the time that is left. The
Integrator keeps its timer and does not restart it. If no operation is running,
`libspdm_async_process_message()`, `libspdm_async_continue()` and `libspdm_async_cancel()`
return `LIBSPDM_STATUS_INVALID_STATE_LOCAL`.

Apart from a `NULL` pointer for `wait` or the SPDM context, a start function can fail in two
ways. An operation is already running in the SPDM context: the call is rejected with
`LIBSPDM_STATUS_INVALID_STATE_LOCAL` and `wait` describes that operation. Or the first request
cannot be built or sent, for example because the connection is not established: `wait.kind` is
`NONE` and no operation runs.

A `message` that is larger than the buffer that a synchronous function gives to the receive
callback ends the operation with `LIBSPDM_STATUS_BUFFER_TOO_SMALL`.

The send callback gets one new return value, `LIBSPDM_STATUS_SEND_PENDING` (see Integrator
Responsibilities).

The Integrator uses the API as follows. This is pseudo-code of an Integrator, not code of
libspdm: `suspend_until()`, `timed_out` and the loop belong to the Integrator. The example is the
connection. The loop is the same for every operation.

```C
status = libspdm_async_init_connection(spdm_context, false, &wait);
if (LIBSPDM_STATUS_IS_ERROR(status)) {
    /* No operation of this call runs: it was rejected, or its first request could not be built
     * or sent. If another operation runs in this SPDM context, wait describes that operation, so
     * this code must not continue with it. */
    return status;
}

while (wait.kind != LIBSPDM_ASYNC_WAIT_NONE) {
    /* The only place where the Integrator waits. This code stops here, and the thread goes back
     * to the event loop and serves the other Responders. The code goes on when what wait.kind
     * asks for has happened. For a response or a send, timed_out is true if that took too
     * long. */
    timed_out = suspend_until(&wait, &message_size, &message);

    if (timed_out) {
        /* The Integrator reports the timeout itself: a send or a response that took too long. */
        libspdm_async_cancel(spdm_context);
        if (wait.kind == LIBSPDM_ASYNC_WAIT_SEND) {
            return LIBSPDM_STATUS_SEND_FAIL;
        }
        return LIBSPDM_STATUS_RECEIVE_FAIL;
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

How `suspend_until()` works is the Integrator's choice: a coroutine that is suspended there and
resumed by the event loop, or a function that returns there and is called again for the next
event.

## Integrator Responsibilities

### Receiving

- **One context for each Responder:** The Integrator has one SPDM context for each Responder,
  and passes a received message to the context of the Responder that sent it. How it receives
  and tells the Responders apart is outside libspdm. For example, it has one socket for each
  Responder, or one socket for all of them and uses the source address of the message.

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

To remove the wait in the send, the send callback returns instead of waiting.

- **Return value:** The callback returns success when the send is complete. The meaning is not
  changed: "The message was successfully sent to the receiving endpoint" (`spdm_common_lib.h`).
  In an asynchronous operation it returns `LIBSPDM_STATUS_SEND_PENDING` when the send is not
  complete: the message, or a part of it, could not be sent yet, or the result of the send is
  not known yet.

- **Continuing:** The Integrator calls `libspdm_async_continue()` when the send can go on: more
  of the message can be sent, or the result of the send is known. The result can be a failure.
  libspdm then calls the callback again with the same message and size.

- **Repeated call:** In this repeated call the callback does not send again what was already
  sent. The callback itself remembers how far the send is. It returns success,
  `LIBSPDM_STATUS_SEND_PENDING` again, or an error. An error ends the operation, as a send that
  fails at once does.

- **Message:** The callback uses the message only during the call. A callback that needs it
  between two calls keeps a copy.

- **Kind of call:** libspdm does not tell the callback whether an asynchronous operation calls
  it. The callback gets the same `timeout` as today. An Integrator that also calls synchronous
  functions for the SPDM context, for example for session setup, itself records which kind of
  call is running. This matters because `LIBSPDM_STATUS_SEND_PENDING` is an error status: if a
  callback returns it to a synchronous function or to a Responder, the send fails as for any
  other send error.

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

- **Lifetime:** Until the operation has ended, the SPDM context and the memory behind the
  pointers of the start function must remain valid, and the Integrator must not change them.
  Two kinds of pointer are the exception: `wait`, and the pointers that libspdm copies at the
  start (see API). After the operation has ended with an error, or after a cancel, the outputs
  are not valid. One output is the exception, as in the synchronous function: the needed size
  in `cert_chain_size` when the certificate chain does not fit.

- **No synchronous call:** The Integrator must not call a synchronous Requester function for an
  SPDM context while an operation runs in it.

- **No nested calls:** From inside its send callback or its buffer functions, the Integrator
  must not call a Requester function, `libspdm_reset_context()` or `libspdm_deinit_context()` for
  the same SPDM context. `libspdm_get_data()` is allowed: it only reads the SPDM context.

### After a Cancel

`libspdm_async_cancel()` ends the operation. Apart from the points in Cancel in Design, libspdm
does not undo what the operation has already changed in the SPDM context, for example the
connection state. The first two points below also apply when the Integrator ends an operation
with `libspdm_reset_context()` or `libspdm_deinit_context()`.

- **Timer and send:** The Integrator stops its timer. If a send was pending, the Integrator ends
  that send, clears what its callback remembers about it, and ignores its later events: libspdm
  cannot stop what the callback has started.

- **Late response:** A response of the cancelled operation can still arrive. The Integrator must
  not pass it to libspdm, also not during a later operation: libspdm would process it as the
  response of that operation (see Other messages). Passing each message to the right SPDM
  context is not enough for this. How the Integrator recognises such a response is outside
  libspdm, for example by the message tag of MCTP.

- **Next operation:** As after a synchronous function that failed with a timeout, the Integrator
  does not know what the Responder has processed. It can start again with
  `libspdm_async_init_connection()`.

- **Session:** After a cancel inside a session the sequence numbers of the two sides may differ,
  so the Integrator must not use that session any more.

## Design

Between two calls libspdm keeps the progress of the operation in the SPDM context: the request
whose response is awaited, what comes next, the `Busy` retries that are left, the session id,
the pointers of the start function, and the address and size of the encoded message of a pending
send. One SPDM context holds the progress of one operation.

The current request is kept in `last_spdm_request`, as for a synchronous function.

### Flow of an Operation

Each call reads the progress, does one piece of work, and returns.
`libspdm_async_process_message()` does this:

1. It decodes the message, as a synchronous function does after the receive callback.
2. It handles `ERROR(LargeResponse)` or a chunk of a large SPDM message, if the message is one
   (see Large SPDM Messages).
3. It validates the complete response with the request in `last_spdm_request`. `Busy` and
   `ResponseNotReady` are handled as the next section describes. Any other `ERROR` response
   ends the operation with the status that the synchronous function returns for it.
4. It sends the next request, if the operation has one.

The connection is three requests, or only `GET_VERSION` if `get_version_only` is `true`.
`GET_DIGESTS` and `GET_MEASUREMENTS` are one request each. For a certificate chain libspdm sends
`GET_CERTIFICATE` for the next portion after each `CERTIFICATE` response, and verifies the
complete chain after the last one, as the synchronous function does.

The connection is shown below, call by call. Calls 2 and 3 show a pending send.

```
Integrator                              libspdm
----------                              -------

Call 1. Start. GET_VERSION is sent at once.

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
returns. `wait.kind` is `TIME`:

- **After `Busy`, if a retry is left:** `time_us` is the retry delay
  (`LIBSPDM_DATA_REQUEST_RETRY_DELAY_TIME`). When the Integrator calls
  `libspdm_async_continue()`, libspdm builds and sends the request again, as the synchronous
  function does.

- **After `ResponseNotReady`, where the synchronous function sends `RESPOND_IF_READY`:**
  `time_us` is `2^RDTExponent` microseconds. When the Integrator calls
  `libspdm_async_continue()`, libspdm sends `RESPOND_IF_READY`.

In every other case the operation ends with the status of the synchronous function.

In the handling of `Busy` and `ResponseNotReady`, the asynchronous operation differs from the
synchronous function in these points:

- **Last `Busy`:** When no retry is left, the operation ends at once. The synchronous function
  sleeps for the retry delay once more before it returns. No request follows that wait.

- **`Busy` in a certificate chain:** The operation sends again only the portion that got
  `Busy`, so the number of retries (`LIBSPDM_DATA_REQUEST_RETRY_TIMES`) counts for each request,
  not for the whole chain. The portions that are already received are not requested again. The
  synchronous function starts the chain again from offset `0`.

- **`RESPOND_IF_READY` that cannot be sent:** If `RESPOND_IF_READY` cannot be sent, or a buffer
  for it or for its response cannot be acquired, the operation ends with that error and keeps
  the measurement transcript. The synchronous function does not return the send error, and it
  can reset the measurement transcript.

### Pending Send

Calls 2 and 3 of the flow above show a pending send. In addition:

- A pending send does not count against the `Busy` retries.
- Every message of an operation can be pending, also `RESPOND_IF_READY`, `CHUNK_SEND` and
  `CHUNK_GET`.

### Cancel

Besides ending the operation, `libspdm_async_cancel()` does the following:

- It ends a chunk transfer. If the `CHUNK_SEND` transfer of a large request has not ended, this
  also removes the request from the message log.
- It releases the sender buffer of a pending send.
- It resets the measurement transcript of an interrupted `GET_MEASUREMENTS`. It keeps that
  transcript in three cases: the send of `GET_MEASUREMENTS` is pending, the send of
  `RESPOND_IF_READY` for it is pending, or the `CHUNK_SEND` transfer of `GET_MEASUREMENTS`
  has not ended. The synchronous function also keeps it when it cannot send `GET_MEASUREMENTS`.

### Secure Session

- **Session id:** The start functions for the digests, the certificate chain and the
  measurements take `session_id`: `NULL`, or the session id of an established secure session.
  The connection is always outside a session. libspdm uses the session id to encode every
  request and decode every response of the operation.

- **Protection:** The protection of the session is applied in the transport layer and the
  secured message layer, as today.

- **Error responses:** `Busy`, `ResponseNotReady` and `LargeResponse` are handled inside a
  session as outside it.

- **Not asynchronous:** Session setup (`KEY_EXCHANGE`, `FINISH`, `PSK_EXCHANGE`, `PSK_FINISH`),
  `KEY_UPDATE`, `HEARTBEAT`, `END_SESSION` and the encapsulated flow have no asynchronous form
  in this proposal, and none is designed here. The Integrator uses the synchronous functions
  for them.

### Large SPDM Messages

- **Large response:** If the response is `ERROR(LargeResponse)`, libspdm sends the first
  `CHUNK_GET`. Each `CHUNK_RESPONSE` that is passed to `libspdm_async_process_message()` is
  added to the large message, and libspdm sends the next `CHUNK_GET`.

- **Large request:** libspdm sends the first `CHUNK_SEND`. After each `CHUNK_SEND_ACK` libspdm
  sends the next `CHUNK_SEND`, unless that `CHUNK_SEND_ACK` reports an early error or was the
  last one. The last `CHUNK_SEND_ACK` carries the response.

After the last chunk, the assembled response is validated as if it had arrived in one message.
The Integrator does not assemble chunks.

### Buffers

- **Receiver buffer:** libspdm acquires the receiver buffer only inside a call and releases it
  before the call returns.

- **Sender buffer:** libspdm acquires and releases it inside a call too. A pending send is the
  exception: libspdm then keeps the sender buffer that it has acquired. libspdm releases that
  buffer when the send is complete or when the operation ends. `libspdm_async_cancel()`,
  `libspdm_reset_context()` and `libspdm_deinit_context()` also release it.

- **Never both:** libspdm never holds the sender buffer and the receiver buffer at the same
  time, as today, so they can still be the same buffer (`doc/design.md`).

- **`message`:** libspdm only reads `message`, and only up to `message_size` (see
  `Async_Message`). The Integrator can use the memory again when the call returns.

- **Size of the scratch buffer:** With `LIBSPDM_ENABLE_ASYNC_REQUESTER` on and
  `LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP` off, the scratch buffer is larger by the size of the
  largest transport layer message. `libspdm_get_sizeof_required_scratch_buffer()` returns the
  size, and the sizes that `doc/user_guide.md` gives for the scratch buffer grow by this
  amount.

- **Sharing between SPDM contexts:**
    - On one thread the receiver buffer and the memory for `message` can be shared by all SPDM
      contexts, because libspdm uses them only inside a call.
    - Exception: memory that is also the sender buffer of an SPDM context. It cannot be shared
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
  complete, libspdm shall return to the Integrator, and give the same encoded message to the
  function again when the Integrator continues the operation.
    - Rationale: The request is built and encoded once. Inside a secure session a second encoding
      would use a second sequence number.

- `Async_Message`: libspdm shall not write to the message that is passed to
  `libspdm_async_process_message()`, and shall not read beyond its size.
    - Rationale: The message is in memory of the Integrator, which can be read-only, as the
      receiver buffer can be (`doc/design.md`: "libspdm never writes data to the receive buffer
      so the buffer may be read-only").

- `Async_Wait`: When a function that has a `wait` output returns, libspdm shall report in it what
  the Integrator waits for next, and the time that a synchronous function uses at that point:
  the timeout that it passes to the callback, or the time that it sleeps.
    - Source: `spdm_common_lib.h`: the timeout of `libspdm_device_send_message_func` is `RTT`,
      and the timeout of `libspdm_device_receive_message_func` is `RTT` plus either `CT` or `ST1`.
    - Rationale: The Integrator does not need to know the SPDM timing rules.

- `Async_Protocol`: libspdm shall determine the order of the requests of an operation, the retry
  after `Busy`, `RESPOND_IF_READY` after `ResponseNotReady`, the portions of a certificate chain,
  and the chunks of a large SPDM message.
    - Rationale: An Integrator does not repeat the SPDM logic of the synchronous functions.

- `Async_Same_Result`: libspdm shall validate every response with the checks of the synchronous
  function, and give the same results, transcripts and connection state when the responses are
  the same, except for the differences listed in Busy and ResponseNotReady.
    - Rationale: An Integrator can change from a synchronous function to its asynchronous
      operation without a change in what it gets.

- `Async_Shared_Functions`: libspdm shall use the same functions to build a request and to
  validate its response in a synchronous function and in an asynchronous operation.
    - Rationale: A correction to these functions applies to both.

- `Async_Session`: When a start function is called with the session id of an established secure
  session, libspdm shall send the requests and process the responses as secured messages of that
  session.
    - Rationale: The same requests are used inside a session, and the synchronous functions
      take a session id for them.

- `Async_Buffers`: libspdm shall not hold the sender buffer and the receiver buffer at the same
  time, and shall hold neither of them between two calls, except the sender buffer while a send
  is pending.
    - Source: `doc/design.md`: "libspdm always releases the send buffer before acquiring the
      receive buffer and releases the receive buffer before acquiring the send buffer."
    - Rationale: The sender buffer and the receiver buffer of an SPDM context can still be the
      same buffer.

- `Async_One_Operation`: If a start function is called while an operation runs in the same SPDM
  context, then libspdm shall reject the call with `LIBSPDM_STATUS_INVALID_STATE_LOCAL` without
  changing the running operation.
    - Rationale: An operation returns to the Integrator before it has ended, so a second call is
      possible.

- `Async_Cancel`: When the Integrator calls `libspdm_async_cancel()`, libspdm shall end the
  operation and stop using the pointers that the Integrator gave for its results.
    - Rationale: The Integrator can then release them, for example after a timeout.

- `Async_Synchronous_Unchanged`: libspdm shall keep the functions, parameters and behavior of the
  synchronous API unchanged. While `LIBSPDM_ENABLE_ASYNC_REQUESTER` is `0`, libspdm shall not
  add a public function or a field to the SPDM context.
    - Rationale: Existing Integrators are not affected while the macro is off. The only
      additions to the public headers are then the macro itself and the status value
      `LIBSPDM_STATUS_SEND_PENDING` with its description. With the macro on, the scratch buffer
      can be larger (see Buffers). In both cases the code of the synchronous functions is
      divided into parts that the operations share.
