/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

/* Shows AddressSanitizer (ASan) the regions that libspdm lays out inside the scratch buffer.
 *
 * ASan knows the scratch buffer as one block, so by itself it does not report an access that runs
 * from one region into the next. The transport header and tail areas at the ends of a region belong
 * to the transport layer, and libspdm uses them only through the callbacks that are registered with
 * it. The test harness supplies those callbacks, so it can keep the areas poisoned and open them
 * only while a callback runs.
 *
 * Include this file only from the common.c of a test harness. Without ASan it does nothing. */

#ifndef SCRATCH_GUARD_H
#define SCRATCH_GUARD_H

#if defined(__SANITIZE_ADDRESS__)
#define SCRATCH_GUARD_ASAN
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SCRATCH_GUARD_ASAN
#endif
#endif

#if defined(SCRATCH_GUARD_ASAN)

#include <sanitizer/asan_interface.h>
#include "internal/libspdm_common_lib.h"

/* The cache request region directly follows the last request region, and neither has a header or a
 * tail area. The harness allocates this much more than required, and scratch_guard_install moves
 * the cache request up by it. */
#define SCRATCH_GUARD_EXTRA_SIZE 64

typedef enum {
    SCRATCH_GUARD_SECURE_MESSAGE,
    SCRATCH_GUARD_LARGE_MESSAGE,
    SCRATCH_GUARD_SENDER_RECEIVER,
    SCRATCH_GUARD_LARGE_SENDER_RECEIVER,
    SCRATCH_GUARD_LAST_REQUEST,
    SCRATCH_GUARD_CACHE_REQUEST,
    SCRATCH_GUARD_ASYNC_MESSAGE,
    /* Not in the scratch buffer: the sender or receiver buffer that the harness supplies. */
    SCRATCH_GUARD_DEVICE,
    SCRATCH_GUARD_REGION_COUNT
} scratch_guard_region_id_t;

typedef struct {
    uint8_t *start;
    size_t size;
    /* libspdm can use the bytes from open_start to open_end between callbacks. */
    size_t open_start;
    size_t open_end;
} scratch_guard_region_t;

static struct {
    libspdm_context_t *context;
    uint8_t *scratch_buffer;
    size_t scratch_buffer_size;
    size_t header_size;
    size_t tail_size;
    /* The number of callbacks that are running, as a callback can call libspdm. */
    size_t callback_depth;
    scratch_guard_region_t region[SCRATCH_GUARD_REGION_COUNT];
    /* The callbacks that the wrappers below call. */
    libspdm_device_send_message_func send_message;
    libspdm_device_receive_message_func receive_message;
    libspdm_device_acquire_sender_buffer_func acquire_sender_buffer;
    libspdm_device_release_sender_buffer_func release_sender_buffer;
    libspdm_device_acquire_receiver_buffer_func acquire_receiver_buffer;
    libspdm_device_release_receiver_buffer_func release_receiver_buffer;
    libspdm_transport_encode_message_func transport_encode_message;
    libspdm_transport_decode_message_func transport_decode_message;
} m_scratch_guard;

static void scratch_guard_close_all(void)
{
    scratch_guard_region_t *device = &m_scratch_guard.region[SCRATCH_GUARD_DEVICE];

    ASAN_POISON_MEMORY_REGION(m_scratch_guard.scratch_buffer, m_scratch_guard.scratch_buffer_size);
    ASAN_POISON_MEMORY_REGION(device->start, device->size);
}

static void scratch_guard_open_all(void)
{
    scratch_guard_region_t *device = &m_scratch_guard.region[SCRATCH_GUARD_DEVICE];

    ASAN_UNPOISON_MEMORY_REGION(m_scratch_guard.scratch_buffer,
                                m_scratch_guard.scratch_buffer_size);
    ASAN_UNPOISON_MEMORY_REGION(device->start, device->size);
}

/* Puts a region into its state between callbacks. */
static void scratch_guard_reset_region(const scratch_guard_region_t *region)
{
    ASAN_POISON_MEMORY_REGION(region->start, region->size);
    if (region->open_end > region->open_start) {
        ASAN_UNPOISON_MEMORY_REGION(region->start + region->open_start,
                                    region->open_end - region->open_start);
    }
}

static void scratch_guard_reset_all(void)
{
    size_t index;

    scratch_guard_close_all();
    for (index = 0; index < SCRATCH_GUARD_REGION_COUNT; index++) {
        scratch_guard_reset_region(&m_scratch_guard.region[index]);
    }
}

/* Everything is open while a callback runs, as many of the tests' callbacks use the scratch buffer.
 * The transport callbacks then close what they have no use for. */
static void scratch_guard_enter_callback(void)
{
    m_scratch_guard.callback_depth++;
    scratch_guard_open_all();
}

static void scratch_guard_leave_callback(void)
{
    m_scratch_guard.callback_depth--;
    if (m_scratch_guard.callback_depth == 0) {
        scratch_guard_reset_all();
    } else {
        scratch_guard_open_all();
    }
}

static scratch_guard_region_t *scratch_guard_find_region(const void *address)
{
    scratch_guard_region_t *region;
    size_t index;

    for (index = 0; index < SCRATCH_GUARD_REGION_COUNT; index++) {
        region = &m_scratch_guard.region[index];
        if ((region->size != 0) && ((const uint8_t *)address >= region->start) &&
            ((const uint8_t *)address < region->start + region->size)) {
            return region;
        }
    }
    return NULL;
}

/* Opens the bytes from address to address + size, up to the end of the region that has address. */
static void scratch_guard_open(const void *address, size_t size)
{
    const scratch_guard_region_t *region = scratch_guard_find_region(address);
    size_t offset;

    if (region != NULL) {
        offset = (size_t)((const uint8_t *)address - region->start);
        ASAN_UNPOISON_MEMORY_REGION(address, LIBSPDM_MIN(size, region->size - offset));
    }
}

/* Sets which bytes libspdm can use between callbacks in the buffers that it acquires: the harness's
 * buffer and, if chunking is built in, the region that libspdm acquires along with it. */
static void scratch_guard_set_acquired(size_t open_start, size_t closed_end_size)
{
    static const scratch_guard_region_id_t region_id[] = {
        SCRATCH_GUARD_LARGE_SENDER_RECEIVER, SCRATCH_GUARD_DEVICE
    };
    scratch_guard_region_t *region;
    size_t index;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(region_id); index++) {
        region = &m_scratch_guard.region[region_id[index]];
        if (region->size != 0) {
            region->open_start = open_start;
            region->open_end = region->size - closed_end_size;
        }
    }
}

static void scratch_guard_set_released(void)
{
    m_scratch_guard.region[SCRATCH_GUARD_LARGE_SENDER_RECEIVER].open_end = 0;
    m_scratch_guard.region[SCRATCH_GUARD_DEVICE].open_end = 0;
}

/* Opens a transport message that was received, all of it, as libspdm reads the session ID in it. If
 * the message is in a buffer that libspdm acquired, then the rest of that buffer is closed. */
static void scratch_guard_open_received(const void *message, size_t message_size)
{
    const scratch_guard_region_t *region = scratch_guard_find_region(message);

    if (m_scratch_guard.callback_depth != 0) {
        return;
    }
    if ((region == &m_scratch_guard.region[SCRATCH_GUARD_LARGE_SENDER_RECEIVER]) ||
        (region == &m_scratch_guard.region[SCRATCH_GUARD_DEVICE])) {
        ASAN_POISON_MEMORY_REGION(region->start, region->size);
    }
    scratch_guard_open(message, message_size);
}

static libspdm_return_t scratch_guard_acquire_sender_buffer(void *spdm_context, void **msg_buf_ptr)
{
    libspdm_return_t status;

    scratch_guard_enter_callback();
    status = m_scratch_guard.acquire_sender_buffer(spdm_context, msg_buf_ptr);
    if (LIBSPDM_STATUS_IS_SUCCESS(status)) {
        m_scratch_guard.region[SCRATCH_GUARD_DEVICE].start = *msg_buf_ptr;
        m_scratch_guard.region[SCRATCH_GUARD_DEVICE].size =
            m_scratch_guard.context->sender_buffer_size;
        scratch_guard_set_acquired(m_scratch_guard.header_size, m_scratch_guard.tail_size);
    }
    scratch_guard_leave_callback();
    return status;
}

static libspdm_return_t scratch_guard_acquire_receiver_buffer(void *spdm_context,
                                                              void **msg_buf_ptr)
{
    libspdm_return_t status;

    scratch_guard_enter_callback();
    status = m_scratch_guard.acquire_receiver_buffer(spdm_context, msg_buf_ptr);
    if (LIBSPDM_STATUS_IS_SUCCESS(status)) {
        m_scratch_guard.region[SCRATCH_GUARD_DEVICE].start = *msg_buf_ptr;
        m_scratch_guard.region[SCRATCH_GUARD_DEVICE].size =
            m_scratch_guard.context->receiver_buffer_size;
        /* The transport message, with its header and tail, can be received anywhere in it. */
        scratch_guard_set_acquired(0, 0);
    }
    scratch_guard_leave_callback();
    return status;
}

static void scratch_guard_release_sender_buffer(void *spdm_context, const void *msg_buf_ptr)
{
    scratch_guard_enter_callback();
    m_scratch_guard.release_sender_buffer(spdm_context, msg_buf_ptr);
    scratch_guard_set_released();
    scratch_guard_leave_callback();
}

static void scratch_guard_release_receiver_buffer(void *spdm_context, const void *msg_buf_ptr)
{
    scratch_guard_enter_callback();
    m_scratch_guard.release_receiver_buffer(spdm_context, msg_buf_ptr);
    scratch_guard_set_released();
    scratch_guard_leave_callback();
}

static libspdm_return_t scratch_guard_send_message(void *spdm_context, size_t message_size,
                                                   const void *message, uint64_t timeout)
{
    libspdm_return_t status;

    scratch_guard_enter_callback();
    status = m_scratch_guard.send_message(spdm_context, message_size, message, timeout);
    scratch_guard_leave_callback();
    return status;
}

static libspdm_return_t scratch_guard_receive_message(void *spdm_context, size_t *message_size,
                                                      void **message, uint64_t timeout)
{
    libspdm_return_t status;

    scratch_guard_enter_callback();
    status = m_scratch_guard.receive_message(spdm_context, message_size, message, timeout);
    scratch_guard_leave_callback();
    if (LIBSPDM_STATUS_IS_SUCCESS(status)) {
        scratch_guard_open_received(*message, *message_size);
    }
    return status;
}

/* The transport layer can write to the transport message buffer, and next to the message: its
 * header before the message, and its padding after it. */
static libspdm_return_t scratch_guard_transport_encode_message(
    void *spdm_context, const uint32_t *session_id, bool is_app_message, bool is_request_message,
    size_t message_size, void *message, size_t *transport_message_size, void **transport_message)
{
    libspdm_return_t status;

    scratch_guard_enter_callback();
    scratch_guard_close_all();
    scratch_guard_open(*transport_message, *transport_message_size);
    scratch_guard_open((uint8_t *)message - m_scratch_guard.header_size,
                       m_scratch_guard.header_size);
    scratch_guard_open(message, message_size + m_scratch_guard.tail_size);
    status = m_scratch_guard.transport_encode_message(
        spdm_context, session_id, is_app_message, is_request_message, message_size, message,
        transport_message_size, transport_message);
    scratch_guard_leave_callback();
    if (LIBSPDM_STATUS_IS_SUCCESS(status)) {
        scratch_guard_open(*transport_message, *transport_message_size);
    }
    return status;
}

/* The transport layer can use the received bytes and the message buffer. */
static libspdm_return_t scratch_guard_transport_decode_message(
    void *spdm_context, uint32_t **session_id, bool *is_app_message, bool is_request_message,
    size_t transport_message_size, void *transport_message, size_t *message_size, void **message)
{
    libspdm_return_t status;

    scratch_guard_enter_callback();
    scratch_guard_close_all();
    scratch_guard_open(transport_message, transport_message_size);
    scratch_guard_open(*message, *message_size);
    status = m_scratch_guard.transport_decode_message(
        spdm_context, session_id, is_app_message, is_request_message, transport_message_size,
        transport_message, message_size, message);
    scratch_guard_leave_callback();
    scratch_guard_open_received(transport_message, transport_message_size);
    if (LIBSPDM_STATUS_IS_SUCCESS(status)) {
        scratch_guard_open(*message, *message_size);
    }
    return status;
}

/* The linker takes this function instead of the one in memlib, as it does not search a library for
 * a function that it already has.
 *
 * libspdm zeroes some regions as a whole, which is the one time that it writes to the header and
 * tail areas itself. This function allows it. */
void libspdm_zero_mem(void *buffer, size_t length)
{
    volatile uint8_t *pointer = buffer;
    const scratch_guard_region_t *region;
    bool is_whole_region;

    LIBSPDM_ASSERT(buffer != NULL);

    region = scratch_guard_find_region(buffer);
    is_whole_region = (m_scratch_guard.callback_depth == 0) && (region != NULL) &&
                      (region->open_end > region->open_start) && (region->start == buffer) &&
                      (region->size == length);
    if (is_whole_region) {
        ASAN_UNPOISON_MEMORY_REGION(buffer, length);
    }
    while (length-- != 0) {
        *(pointer++) = 0;
    }
    if (is_whole_region) {
        scratch_guard_reset_region(region);
    }
}

static void scratch_guard_add_region(scratch_guard_region_id_t region_id, void *start, size_t size,
                                     size_t header_size, size_t tail_size)
{
    scratch_guard_region_t *region = &m_scratch_guard.region[region_id];

    region->start = start;
    region->size = size;
    region->open_start = header_size;
    region->open_end = size - tail_size;
}

#define SCRATCH_GUARD_HOOK(name) \
    do { \
        m_scratch_guard.name = context->name; \
        context->name = scratch_guard_ ## name; \
    } while (false)

/* If a test has registered another callback since scratch_guard_install, then that one stays. */
#define SCRATCH_GUARD_UNHOOK(name) \
    do { \
        if (context->name == scratch_guard_ ## name) { \
            context->name = m_scratch_guard.name; \
        } \
    } while (false)

/* Call this function after libspdm_set_scratch_buffer. */
static void scratch_guard_install(void *spdm_context)
{
    libspdm_context_t *context = spdm_context;
    uint8_t *scratch_buffer = context->scratch_buffer;
    size_t header_size = context->local_context.capability.transport_header_size;
    size_t tail_size = context->local_context.capability.transport_tail_size;

    libspdm_zero_mem(&m_scratch_guard, sizeof(m_scratch_guard));
    m_scratch_guard.context = context;
    m_scratch_guard.scratch_buffer = scratch_buffer;
    m_scratch_guard.scratch_buffer_size = context->scratch_buffer_size;
    m_scratch_guard.header_size = header_size;
    m_scratch_guard.tail_size = tail_size;

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    scratch_guard_add_region(SCRATCH_GUARD_SECURE_MESSAGE,
                             scratch_buffer + libspdm_get_scratch_buffer_secure_message_offset(),
                             libspdm_get_scratch_buffer_secure_message_capacity(context),
                             header_size, tail_size);
    scratch_guard_add_region(SCRATCH_GUARD_LARGE_MESSAGE,
                             scratch_buffer +
                             libspdm_get_scratch_buffer_large_message_offset(context),
                             libspdm_get_scratch_buffer_large_message_capacity(context), 0, 0);
    scratch_guard_add_region(SCRATCH_GUARD_LARGE_SENDER_RECEIVER,
                             scratch_buffer +
                             libspdm_get_scratch_buffer_large_sender_receiver_offset(context),
                             libspdm_get_scratch_buffer_large_sender_receiver_capacity(context),
                             header_size, tail_size);
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
    scratch_guard_add_region(SCRATCH_GUARD_SENDER_RECEIVER,
                             scratch_buffer +
                             libspdm_get_scratch_buffer_sender_receiver_offset(context),
                             libspdm_get_scratch_buffer_sender_receiver_capacity(context),
                             header_size, tail_size);
    scratch_guard_add_region(SCRATCH_GUARD_LAST_REQUEST, context->last_spdm_request,
                             libspdm_get_scratch_buffer_last_spdm_request_capacity(context), 0, 0);
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    context->cache_spdm_request =
        (uint8_t *)context->cache_spdm_request + SCRATCH_GUARD_EXTRA_SIZE;
    scratch_guard_add_region(SCRATCH_GUARD_CACHE_REQUEST, context->cache_spdm_request,
                             libspdm_get_scratch_buffer_cache_spdm_request_capacity(context), 0, 0);
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
#if LIBSPDM_ENABLE_ASYNC_REQUESTER && !LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    /* libspdm copies the transport message that the Integrator received to this region, which is
     * between the last request and the cache request. */
    scratch_guard_add_region(SCRATCH_GUARD_ASYNC_MESSAGE,
                             scratch_buffer +
                             libspdm_get_scratch_buffer_async_message_offset(context),
                             libspdm_get_scratch_buffer_async_message_capacity(context), 0, 0);
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER && !LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

    SCRATCH_GUARD_HOOK(send_message);
    SCRATCH_GUARD_HOOK(receive_message);
    SCRATCH_GUARD_HOOK(acquire_sender_buffer);
    SCRATCH_GUARD_HOOK(release_sender_buffer);
    SCRATCH_GUARD_HOOK(acquire_receiver_buffer);
    SCRATCH_GUARD_HOOK(release_receiver_buffer);
    SCRATCH_GUARD_HOOK(transport_encode_message);
    SCRATCH_GUARD_HOOK(transport_decode_message);

    scratch_guard_reset_all();
}

/* Call this function before the scratch buffer is freed. */
static void scratch_guard_remove(void)
{
    libspdm_context_t *context = m_scratch_guard.context;

    if (context == NULL) {
        return;
    }

    scratch_guard_open_all();

    SCRATCH_GUARD_UNHOOK(send_message);
    SCRATCH_GUARD_UNHOOK(receive_message);
    SCRATCH_GUARD_UNHOOK(acquire_sender_buffer);
    SCRATCH_GUARD_UNHOOK(release_sender_buffer);
    SCRATCH_GUARD_UNHOOK(acquire_receiver_buffer);
    SCRATCH_GUARD_UNHOOK(release_receiver_buffer);
    SCRATCH_GUARD_UNHOOK(transport_encode_message);
    SCRATCH_GUARD_UNHOOK(transport_decode_message);

    libspdm_zero_mem(&m_scratch_guard, sizeof(m_scratch_guard));
}

#else /* defined(SCRATCH_GUARD_ASAN) */

#define SCRATCH_GUARD_EXTRA_SIZE 0
#define scratch_guard_install(spdm_context)
#define scratch_guard_remove()

#endif /* defined(SCRATCH_GUARD_ASAN) */

#endif /* SCRATCH_GUARD_H */
