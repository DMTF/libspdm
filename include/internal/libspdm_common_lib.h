/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#ifndef SPDM_COMMON_LIB_INTERNAL_H
#define SPDM_COMMON_LIB_INTERNAL_H

#include "library/spdm_common_lib.h"
#include "library/spdm_secured_message_lib.h"
#include "library/spdm_return_status.h"
#include "library/spdm_crypt_lib.h"
#include "hal/library/debuglib.h"
#include "hal/library/memlib.h"
#include "hal/library/requester/reqasymsignlib.h"
#include "hal/library/requester/psklib.h"
#include "hal/library/responder/asymsignlib.h"
#include "hal/library/responder/csrlib.h"
#include "hal/library/responder/measlib.h"
#include "hal/library/responder/keyexlib.h"
#include "hal/library/responder/key_pair_info.h"
#include "hal/library/responder/psklib.h"
#include "hal/library/responder/setcertlib.h"
#include "hal/library/endpointinfolib.h"
#include "hal/library/eventlib.h"
#include "hal/library/cryptlib.h"

/* Redeclare libspdm_debug_print so that the compiler checks the core library's format
 * strings against their arguments. The public declaration is left alone so that an
 * Integrator's own debug implementation is not constrained. */
#if LIBSPDM_DEBUG_PRINT_ENABLE && (defined(__GNUC__) || defined(__clang__))
#if defined(__MINGW32__) && !defined(__clang__)
/* MinGW's GCC checks the printf archetype against msvcrt, which lacks C99 format specifiers. */
extern void libspdm_debug_print(size_t error_level, const char *format, ...)
__attribute__((format(gnu_printf, 2, 3)));
#else
extern void libspdm_debug_print(size_t error_level, const char *format, ...)
__attribute__((format(printf, 2, 3)));
#endif /* defined(__MINGW32__) && !defined(__clang__) */
#endif /* LIBSPDM_DEBUG_PRINT_ENABLE && (defined(__GNUC__) || defined(__clang__)) */

#define INVALID_SESSION_ID LIBSPDM_INVALID_SESSION_ID
/* The SPDM specification does not limit the values of CTExponent and RDTExponent.
 * libspdm artificially limits their values to 31, which corresponds to approximately 35 minutes
 * for CT and RDT. If an endpoint takes longer than 35 minutes to generate an SPDM message then
 * libspdm assumes the Integrator would not want to interact with such an endpoint. A maximum value
 * of 31 also means that, when calculating CT and RDT, a left-shift will not result in C undefined
 * behavior.
 */
#define LIBSPDM_MAX_CT_EXPONENT 31
#define LIBSPDM_MAX_RDT_EXPONENT 31

#define LIBSPDM_MAX_SPDM_SESSION_SEQUENCE_NUMBER 0xFFFFFFFFFFFFFFFFull

typedef struct {
    uint8_t spdm_version_count;
    spdm_version_number_t spdm_version[SPDM_MAX_VERSION_COUNT];
} libspdm_device_version_t;

typedef struct {
    uint8_t secured_message_version_count;
    spdm_version_number_t secured_message_version[SECURED_SPDM_MAX_VERSION_COUNT];
} libspdm_secured_message_version_t;

typedef struct {
    uint8_t ct_exponent;
    uint64_t rtt;
    uint32_t st1;
    uint32_t flags;
    uint16_t ext_flags;
    uint32_t data_transfer_size;
    uint32_t sender_data_transfer_size;
    uint32_t max_spdm_msg_size;
    uint32_t transport_header_size;
    uint32_t transport_tail_size;
} libspdm_device_capability_t;

typedef struct {
    uint8_t measurement_spec;
    uint8_t other_params_support;
    uint8_t mel_spec;
    uint32_t measurement_hash_algo;
    uint32_t base_asym_algo;
    uint32_t base_hash_algo;
    uint16_t dhe_named_group;
    uint16_t aead_cipher_suite;
    uint16_t req_base_asym_alg;
    uint16_t key_schedule;
    uint32_t pqc_asym_algo;
    uint32_t req_pqc_asym_alg;
    uint32_t kem_alg;
    bool pqc_first;
} libspdm_device_algorithm_t;

typedef struct {
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    uint8_t buffer[LIBSPDM_MAX_CERT_CHAIN_SIZE];
    size_t buffer_size;
#else
    uint8_t buffer_hash[LIBSPDM_MAX_HASH_SIZE];
    uint32_t buffer_hash_size;
    /* leaf cert public key of the peer */
    void *leaf_cert_public_key;
#endif
} libspdm_peer_used_cert_chain_t;

typedef struct {
    /* Local device info */
    libspdm_device_version_t version;
    libspdm_device_capability_t capability;
    libspdm_device_algorithm_t algorithm;
    libspdm_secured_message_version_t secured_message_version;

    /* Local certificates */
    const void *local_cert_chain_provision[SPDM_MAX_SLOT_COUNT];
    size_t local_cert_chain_provision_size[SPDM_MAX_SLOT_COUNT];
    uint8_t local_supported_slot_mask;
    uint8_t cert_slot_reset_mask;
    spdm_key_pair_id_t local_key_pair_id[SPDM_MAX_SLOT_COUNT];
    spdm_certificate_info_t local_cert_info[SPDM_MAX_SLOT_COUNT];
    spdm_key_usage_bit_mask_t local_key_usage_bit_mask[SPDM_MAX_SLOT_COUNT];
    /* Local raw public key (slot_id - 0xFF) */
    const void *local_public_key_provision;
    size_t local_public_key_provision_size;

#if LIBSPDM_CERT_PARSE_SUPPORT
    /* Peer Root Certificate */
    const void *peer_root_cert_provision[LIBSPDM_MAX_ROOT_CERT_SUPPORT];
    size_t peer_root_cert_provision_size[LIBSPDM_MAX_ROOT_CERT_SUPPORT];
#endif /* LIBSPDM_CERT_PARSE_SUPPORT */
    /* Peer raw public key (slot_id - 0xFF) */
    const void *peer_public_key_provision;
    size_t peer_public_key_provision_size;

    /* Peer Cert verify*/
    libspdm_verify_spdm_cert_chain_func verify_peer_spdm_cert_chain;

    /* Responder policy*/
    bool basic_mut_auth_requested;
    uint8_t heartbeat_period;

    /*The device role*/
    bool is_requester;
} libspdm_local_context_t;

typedef struct {
    /* Connection State */
    libspdm_connection_state_t connection_state;

    /* Peer device info (negotiated) */
    spdm_version_number_t version;
    libspdm_device_capability_t capability;
    libspdm_device_algorithm_t algorithm;

    /* Peer digests buffer */
    uint8_t peer_provisioned_slot_mask;
    uint8_t peer_supported_slot_mask;

    spdm_key_pair_id_t peer_key_pair_id[SPDM_MAX_SLOT_COUNT];
    spdm_certificate_info_t peer_cert_info[SPDM_MAX_SLOT_COUNT];
    spdm_key_usage_bit_mask_t peer_key_usage_bit_mask[SPDM_MAX_SLOT_COUNT];

    /* Peer CertificateChain */
    libspdm_peer_used_cert_chain_t peer_used_cert_chain[SPDM_MAX_SLOT_COUNT];

    /* Specifies whether the cached negotiated state should be invalidated. (responder only)
     * This is a "sticky" bit wherein if it is set to 1 then it cannot be set to 0. */
    uint8_t end_session_attributes;

    /* multi-key negotiated result */
    bool multi_key_conn_req;
    bool multi_key_conn_rsp;

    /* Sticky: set once a non-GET_DIGESTS request is processed after NEGOTIATED. A DIGESTS is added
     * to message_d only when this is false (DIGESTS immediately follows the VCA). */
    bool digest_transcript_window_closed;
} libspdm_connection_info_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    /*uint8_t   buffer[max_buffer_size];*/
} libspdm_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_VCA_BUFFER_SIZE];
} libspdm_vca_managed_buffer_t;

/*
 * +--------------------------+------------------------------------------+---------+
 * | DIGESTS 1.4              | 4 + (H [+ 4]) * SlotNum = [36, 548]      | [1, 18] |
 * +--------------------------+------------------------------------------+---------+
 * It is for multi-key.
 */
#define LIBSPDM_MAX_MESSAGE_D_BUFFER_SIZE (4 + \
                                           (LIBSPDM_MAX_HASH_SIZE + 4) * SPDM_MAX_SLOT_COUNT)

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_D_BUFFER_SIZE];
} libspdm_message_d_managed_buffer_t;

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT

/*
 * +--------------------------+------------------------------------------+---------+
 * | GET_DIGESTS 1.4          | 4                                        | 1       |
 * | DIGESTS 1.4              | 4 + (H [+ 4]) * SlotNum = [36, 548]      | [1, 18] |
 * +--------------------------+------------------------------------------+---------+
 * | GET_CERTIFICATE 1.4      | 16                                       | 1       |
 * | CERTIFICATE 1.4          | 16 + PortionLen                          | [1, ]   |
 * +--------------------------+------------------------------------------+---------+
 */
#define LIBSPDM_MAX_MESSAGE_B_BUFFER_SIZE (40 + \
                                           (LIBSPDM_MAX_HASH_SIZE + 4) * SPDM_MAX_SLOT_COUNT + \
                                           LIBSPDM_MAX_CERT_CHAIN_SIZE)

/*
 * +--------------------------+------------------------------------------+---------+
 * | CHALLENGE 1.4            | 44                                       | 1       |
 * | CHALLENGE_AUTH 1.4       | 46 + H * 2 + S [+ O] = [166, 678]        | [6, 23] |
 * +--------------------------+------------------------------------------+---------+
 */
#define LIBSPDM_MAX_MESSAGE_C_BUFFER_SIZE (90 + \
                                           LIBSPDM_MAX_HASH_SIZE * 2 + \
                                           LIBSPDM_RSP_SIGNATURE_DATA_MAX_SIZE + \
                                           SPDM_MAX_OPAQUE_DATA_SIZE)

/*
 * +--------------------------+------------------------------------------+---------+
 * | GET_MEASUREMENTS 1.4     | 13 + Nonce (0 or 32)                     | 1       |
 * | MEASUREMENTS 1.4         | 50 + MeasRecLen (+ S) [+ O] = [106, 554] | [4, 19] |
 * +--------------------------+------------------------------------------+---------+
 */
#define LIBSPDM_MAX_MESSAGE_M_BUFFER_SIZE (63 + SPDM_NONCE_SIZE + \
                                           LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE + \
                                           LIBSPDM_RSP_SIGNATURE_DATA_MAX_SIZE + \
                                           SPDM_MAX_OPAQUE_DATA_SIZE)

/*
 * +--------------------------+------------------------------------------+---------+
 * | KEY_EXCHANGE 1.4         | 42 + D [+ O] = [106, 554]                | [4, 19] |
 * | KEY_EXCHANGE_RSP 1.4     | 42 + D + H + S (+ H) [+ O] = [234, 1194] | [8, 40] |
 * +--------------------------+------------------------------------------+---------+
 * | PSK_EXCHANGE 1.4         | 12 [+ PSKHint] + R [+ O] = 44            | 2       |
 * | PSK_EXCHANGE_RSP 1.4     | 12 + R + H (+ H) [+ O] = [108, 172]      | [4, 6]  |
 * +--------------------------+------------------------------------------+---------+
 */
#define LIBSPDM_MAX_MESSAGE_K_BUFFER_SIZE (84 + LIBSPDM_REQ_EXCHANGE_DATA_MAX_SIZE + \
                                           LIBSPDM_RSP_EXCHANGE_DATA_MAX_SIZE + \
                                           LIBSPDM_MAX_HASH_SIZE * 2 + \
                                           LIBSPDM_RSP_SIGNATURE_DATA_MAX_SIZE + \
                                           SPDM_MAX_OPAQUE_DATA_SIZE * 2)

/*
 * +--------------------------+------------------------------------------+---------+
 * | FINISH 1.4               | 6 (+ S) + H [+ O] = [100, 580]           | [4, 20] |
 * | FINISH_RSP 1.4           | 6 (+ H) [+ O] = [36, 69]                 | [1, 3]  |
 * +--------------------------+------------------------------------------+---------+
 * | PSK_FINISH 1.4           | 6 + H [+ O] = [36, 68]                   | [1, 3]  |
 * | PSK_FINISH_RSP 1.4       | 6 [+ O]                                  | 1       |
 * +--------------------------+------------------------------------------+---------+
 */
#define LIBSPDM_MAX_MESSAGE_F_BUFFER_SIZE (12 + LIBSPDM_MAX_HASH_SIZE * 2 + \
                                           LIBSPDM_REQ_SIGNATURE_DATA_MAX_SIZE + \
                                           SPDM_MAX_OPAQUE_DATA_SIZE * 2)

/*
 * +--------------------------+------------------------------------------+---------+
 * | GET_EP_INFO 1.4          | 8 + Nonce (0 or 32) = [8, 40]            | 1       |
 * | EP_INFO 1.4              | 12 + Nonce + EPInfoLen (+ S) = [12, 1024]| [1, 25] |
 * +--------------------------+------------------------------------------+---------+
 */
#define LIBSPDM_MAX_MESSAGE_E_BUFFER_SIZE (20 + SPDM_NONCE_SIZE * 2 + \
                                           LIBSPDM_MAX_ENDPOINT_INFO_LENGTH + \
                                           LIBSPDM_RSP_SIGNATURE_DATA_MAX_SIZE)

#define LIBSPDM_MAX_MESSAGE_L1L2_BUFFER_SIZE \
    (LIBSPDM_MAX_MESSAGE_VCA_BUFFER_SIZE + LIBSPDM_MAX_MESSAGE_M_BUFFER_SIZE)

#define LIBSPDM_MAX_MESSAGE_M1M2_BUFFER_SIZE \
    (LIBSPDM_MAX_MESSAGE_VCA_BUFFER_SIZE + \
     LIBSPDM_MAX_MESSAGE_B_BUFFER_SIZE + LIBSPDM_MAX_MESSAGE_C_BUFFER_SIZE)

#define LIBSPDM_MAX_MESSAGE_TH_BUFFER_SIZE \
    (LIBSPDM_MAX_MESSAGE_VCA_BUFFER_SIZE + \
     LIBSPDM_MAX_MESSAGE_D_BUFFER_SIZE + \
     LIBSPDM_MAX_HASH_SIZE + LIBSPDM_MAX_MESSAGE_K_BUFFER_SIZE + \
     LIBSPDM_MAX_MESSAGE_D_BUFFER_SIZE + \
     LIBSPDM_MAX_HASH_SIZE + LIBSPDM_MAX_MESSAGE_F_BUFFER_SIZE)

#define LIBSPDM_MAX_MESSAGE_IL1IL2_BUFFER_SIZE \
    (LIBSPDM_MAX_MESSAGE_VCA_BUFFER_SIZE + LIBSPDM_MAX_MESSAGE_E_BUFFER_SIZE)

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_B_BUFFER_SIZE];
} libspdm_message_b_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_C_BUFFER_SIZE];
} libspdm_message_c_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_M_BUFFER_SIZE];
} libspdm_message_m_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_K_BUFFER_SIZE];
} libspdm_message_k_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_F_BUFFER_SIZE];
} libspdm_message_f_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_E_BUFFER_SIZE];
} libspdm_message_e_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_L1L2_BUFFER_SIZE];
} libspdm_l1l2_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_M1M2_BUFFER_SIZE];
} libspdm_m1m2_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_IL1IL2_BUFFER_SIZE];
} libspdm_il1il2_managed_buffer_t;

typedef struct {
    size_t max_buffer_size;
    size_t buffer_size;
    uint8_t buffer[LIBSPDM_MAX_MESSAGE_TH_BUFFER_SIZE];
} libspdm_th_managed_buffer_t;

#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

/* signature = Sign(SK, hash(M1))
 * Verify(PK, hash(M2), signature)*/

/* M1/M2 = Concatenate (A, B, C)
 * A = Concatenate (GET_VERSION, VERSION, GET_CAPABILITIES, CAPABILITIES, NEGOTIATE_ALGORITHMS, ALGORITHMS)
 * B = Concatenate (GET_DIGESTS, DIGESTS, GET_CERTIFICATE, CERTIFICATE)
 * C = Concatenate (CHALLENGE, CHALLENGE_AUTH\signature)*/

/* Mut M1/M2 = Concatenate (MutB, MutC)
 * MutB = Concatenate (GET_DIGESTS, DIGESTS, GET_CERTIFICATE, CERTIFICATE)
 * MutC = Concatenate (CHALLENGE, CHALLENGE_AUTH\signature)*/

/* signature = Sign(SK, hash(L1))
 * Verify(PK, hash(L2), signature)*/

/* L1/L2 = Concatenate (M)
 * M = Concatenate (GET_MEASUREMENTS, MEASUREMENTS\signature)*/

/* IL1/IL2 = Concatenate (A, E)
 * E = Concatenate (GET_ENDPOINT_INFO, ENDPOINT_INFO\signature)*/

/* Encap IL1/IL2 = Concatenate (A, Encap E)
 * Encap E = Concatenate (GET_ENDPOINT_INFO, ENDPOINT_INFO\signature)*/

typedef struct {
    /* the message_a must be plain text because libspdm does not know the algorithm yet.*/
    libspdm_vca_managed_buffer_t message_a;
    /* Set when message_a is appended to and cleared when M1/M2 is set to null. For SPDM 1.0 and
     * 1.1, VCA is part of M1/M2 only while this is set. */
    bool message_a_in_m1m2;
    libspdm_message_d_managed_buffer_t message_d;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_message_b_managed_buffer_t message_b;
    libspdm_message_c_managed_buffer_t message_c;
    libspdm_message_b_managed_buffer_t message_mut_b;
    libspdm_message_c_managed_buffer_t message_mut_c;
    libspdm_message_m_managed_buffer_t message_m;
    libspdm_message_e_managed_buffer_t message_e;
    libspdm_message_e_managed_buffer_t message_encap_e;
#else
    void *digest_context_m1m2;
    void *digest_context_mut_m1m2;
    void *digest_context_l1l2;
    void *digest_context_il1il2;
    void *digest_context_encap_il1il2;
#endif
} libspdm_transcript_t;

/* TH for KEY_EXCHANGE response signature: Concatenate (A, D, Ct, K)
 * D = DIGESTS, if MULTI_KEY_CONN_RSP
 * Ct = certificate chain
 * K  = Concatenate (KEY_EXCHANGE request, KEY_EXCHANGE response\signature+verify_data)*/

/* TH for KEY_EXCHANGE response HMAC: Concatenate (A, D, Ct, K)
 * D = DIGESTS, if MULTI_KEY_CONN_RSP
 * Ct = certificate chain
 * K  = Concatenate (KEY_EXCHANGE request, KEY_EXCHANGE response\verify_data)*/

/* TH for FINISH request signature: Concatenate (A, D, Ct, K, EncapD, CM, F)
 * D = DIGESTS, if MULTI_KEY_CONN_RSP
 * Ct = certificate chain
 * K  = Concatenate (KEY_EXCHANGE request, KEY_EXCHANGE response)
 * EncapD = Encap DIGESTS, if MULTI_KEY_CONN_REQ
 * CM = mutual certificate chain
 * F  = Concatenate (FINISH request\signature+verify_data)*/

/* TH for FINISH response HMAC: Concatenate (A, D, Ct, K, EncapD, CM, F)
 * D = DIGESTS, if MULTI_KEY_CONN_RSP
 * Ct = certificate chain
 * K = Concatenate (KEY_EXCHANGE request, KEY_EXCHANGE response)
 * EncapD = Encap DIGESTS, if MULTI_KEY_CONN_REQ
 * CM = mutual certificate chain, if MutAuth
 * F = Concatenate (FINISH request\verify_data)*/

/* th1: Concatenate (A, D, Ct, K)
 * D = DIGESTS, if MULTI_KEY_CONN_RSP
 * Ct = certificate chain
 * K  = Concatenate (KEY_EXCHANGE request, KEY_EXCHANGE response)*/

/* th2: Concatenate (A, D, Ct, K, EncapD, CM, F)
 * D = DIGESTS, if MULTI_KEY_CONN_RSP
 * Ct = certificate chain
 * K  = Concatenate (KEY_EXCHANGE request, KEY_EXCHANGE response)
 * EncapD = Encap DIGESTS, if MULTI_KEY_CONN_REQ
 * CM = mutual certificate chain, if MutAuth
 * F  = Concatenate (FINISH request, FINISH response)*/

/* TH for PSK_EXCHANGE response HMAC: Concatenate (A, K)
 * K  = Concatenate (PSK_EXCHANGE request, PSK_EXCHANGE response\verify_data)*/

/* TH for PSK_FINISH response HMAC: Concatenate (A, K, F)
 * K  = Concatenate (PSK_EXCHANGE request, PSK_EXCHANGE response)
 * F  = Concatenate (PSK_FINISH request\verify_data)*/

/* TH1_PSK1: Concatenate (A, K)
 * K  = Concatenate (PSK_EXCHANGE request, PSK_EXCHANGE response\verify_data)*/

/* TH1_PSK2: Concatenate (A, K, F)
 * K  = Concatenate (PSK_EXCHANGE request, PSK_EXCHANGE response)
 * F  = Concatenate (PSK_FINISH request\verify_data)*/

/* TH2_PSK: Concatenate (A, K, F)
 * K  = Concatenate (PSK_EXCHANGE request, PSK_EXCHANGE response)
 * F  = Concatenate (PSK_FINISH request, PSK_FINISH response)*/

typedef struct {
    libspdm_message_d_managed_buffer_t message_encap_d;
    /* Sticky: set once a non-GET_DIGESTS encapsulated request is processed first. An encapsulated
     * DIGESTS is added to message_encap_d only when this is false (it is the first encap response). */
    bool encap_digest_window_closed;
#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
    libspdm_message_k_managed_buffer_t message_k;
    libspdm_message_f_managed_buffer_t message_f;
    libspdm_message_m_managed_buffer_t message_m;
    libspdm_message_e_managed_buffer_t message_e;
    libspdm_message_e_managed_buffer_t message_encap_e;
#else
    bool message_f_initialized;
    void *digest_context_th;
    void *digest_context_l1l2;
    void *digest_context_il1il2;
    void *digest_context_encap_il1il2;
    /* this is a backup for message F reset.*/
    void *digest_context_th_backup;
#endif
} libspdm_session_transcript_t;

typedef struct {
    uint8_t request_id;
    uint8_t req_slot_id;
    uint8_t mut_auth_req_slot_id;
    spdm_message_header_t last_encap_request_header;
    /* Whether this flow has issued an encapsulated request, whose header is then in
     * last_encap_request_header. The GET_DIGESTS that KEY_EXCHANGE_RSP implies counts as
     * issued once the Requester answers it. */
    bool has_last_encap_request;
    uint8_t req_context[SPDM_REQ_CONTEXT_SIZE];
    uint8_t req_attributes;
    uint32_t cert_chain_total_len;
    /* The Integrator's buffer for the payload that the outstanding encapsulated request
    * retrieves, such as a certificate chain or endpoint information. Only one encapsulated
    * request is outstanding at a time, so a single buffer serves every payload type. */
    void *payload_buffer;
    size_t payload_buffer_size;
    size_t payload_buffer_max_size;
#if LIBSPDM_EVENT_RECIPIENT_SUPPORT
    uint8_t *event_group_count;
#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */
    bool use_large_cert_chain;
    /* The certificate model of the certificate chain that GET_CERTIFICATE is retrieving. */
    uint8_t cert_model;
    /* The slots whose certificate chains this flow has recorded, which are discarded if mutual
     * authentication fails. */
    uint8_t recorded_cert_chain_slot_mask;
    libspdm_encap_flow_type_t flow_type;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    bool response_not_ready;
    libspdm_encap_flow_type_t response_not_ready_flow_type;
    spdm_error_data_response_not_ready_t response_not_ready_data;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */
} libspdm_encap_context_t;

typedef struct {
    uint32_t session_id;
    bool use_psk;
    uint8_t mut_auth_requested;
    uint8_t end_session_attributes;
    uint8_t session_policy;
    uint8_t heartbeat_period;
    libspdm_session_transcript_t session_transcript;
    /* Register for the last KEY_UPDATE token and operation (responder only)*/
    spdm_key_update_request_t last_key_update_request;
    void *secured_message_context;
    /* Only present in session info as it is currently only used within a secure session. */
    uint8_t local_used_cert_chain_slot_id;
    uint8_t peer_used_cert_chain_slot_id;
#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
    libspdm_encap_context_t encap_context;
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */
} libspdm_session_info_t;

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
typedef struct {
    bool chunk_in_use;
    uint8_t chunk_handle;
    /* The session that started the transfer. Only that session can continue it. */
    bool session_id_valid;
    uint32_t session_id;
    uint32_t chunk_seq_no;
    size_t chunk_bytes_transferred;

    void* large_message;
    size_t large_message_size;
    size_t large_message_capacity;
    uint8_t large_message_code;
} libspdm_chunk_info_t;

typedef struct {
    libspdm_chunk_info_t send;
    libspdm_chunk_info_t get;
} libspdm_chunk_context_t;

/* What libspdm_handle_error_large_response keeps from one CHUNK_GET to the next: its parameters
 * response_capacity and response_from_chunk, and its local variables that are used for more
 * than one CHUNK_GET. */
typedef struct {
    size_t response_capacity;
    bool response_from_chunk;

    uint8_t chunk_handle;
    uint32_t chunk_seq_no;
    uint8_t *large_response;
    size_t large_response_size;
    size_t large_response_size_so_far;
    bool is_last_chunk;
} libspdm_large_response_progress_t;
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
/* What libspdm_try_get_large_certificate keeps from one portion of the certificate chain to the
 * next: its parameters, and its local variables that are used for more than one portion. */
typedef struct {
    uint8_t slot_id;
    uint32_t length;
    size_t *cert_chain_size;
    void *cert_chain;
    const void **trust_anchor;
    size_t *trust_anchor_size;
    bool slot_storage_size_requested;
    uint32_t *slot_storage_size;

    uint32_t total_responder_cert_chain_buffer_length;
    size_t cert_chain_capacity;
    size_t cert_chain_size_internal;
    uint32_t remainder_length;
    bool chunk_enabled;
    uint32_t req_msg_length;
    uint32_t req_msg_offset;
    bool use_large_cert_chain;
    uint32_t req_msg_header_size;
    uint32_t rsp_msg_header_size;
    uint32_t max_cert_chain_size;
} libspdm_get_certificate_progress_t;
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ENABLE_ASYNC_REQUESTER
/* What the next call does for an asynchronous operation. */
#define LIBSPDM_ASYNC_PENDING_RESPONSE 0
#define LIBSPDM_ASYNC_PENDING_RESEND 1
#define LIBSPDM_ASYNC_PENDING_RESPOND_IF_READY 2

/* The state of the asynchronous Requester operation of an SPDM context. It holds what the
 * synchronous function of the operation keeps in its parameters and in the order of its code
 * while it waits. The request that was sent last is last_spdm_request. */
typedef struct {
    /* An operation is running. */
    bool running;

    /* The request of the operation whose response is awaited, as its request code, for example
     * SPDM_GET_CAPABILITIES in the connection. */
    uint8_t step;

    /* LIBSPDM_ASYNC_PENDING_*: the next call processes a response, sends the request again
     * after Busy, or sends RESPOND_IF_READY. */
    uint8_t pending;

    /* Busy retries left for the current request. */
    size_t busy_retry_left;

    /* The exchange with the Responder is not complete: a request was given to
     * libspdm_device_send_message_func and its response is not processed, RESPOND_IF_READY for
     * it is due, or a CHUNK_SEND or CHUNK_GET transfer has not ended. If the operation ends
     * now, the Responder can still hold state for it. */
    bool exchange_open;

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    /* RESPOND_IF_READY was sent for the current request, and the response code it expects. */
    bool respond_if_ready_sent;
    uint8_t expected_response_code;
    /* ResponseNotReady was received, and RESPOND_IF_READY for it is not sent completely. */
    bool respond_if_ready_due;
    /* ResponseNotReady was received for the current request, and the response to the request has
     * not arrived since. The Responder can still keep the response. It stays set when the request
     * is sent again after Busy to RESPOND_IF_READY. */
    bool response_deferred;
#endif /* LIBSPDM_RESPOND_IF_READY_SUPPORT */

    /* libspdm_device_send_message_func returned LIBSPDM_STATUS_SEND_PENDING for send_message.
     * The message is encoded. libspdm_async_continue gives it to the function again, unchanged.
     * pending is what follows the send. */
    bool send_pending;
    size_t send_message_size;
    void *send_message;
#if LIBSPDM_ENABLE_MSG_LOG
    /* The size of the message log before the request of the pending send was appended to it. */
    bool send_msg_log_size_valid;
    size_t send_msg_log_size;
#endif /* LIBSPDM_ENABLE_MSG_LOG */

    /* The secure session of the operation: its requests are sent and its responses are received
     * as secured messages. The session is established before the operation starts. */
    bool session_id_valid;
    uint32_t session_id;

    /* libspdm_async_init_connection: GET_VERSION only. */
    bool get_version_only;

#if LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT
    /* libspdm_async_get_digest: the Integrator's buffers for the results. */
    uint8_t *slot_mask;
    void *total_digest_buffer;

    /* libspdm_async_get_certificate: the parameters and the progress of the certificate chain. */
    libspdm_get_certificate_progress_t get_certificate;
#endif /* LIBSPDM_SEND_GET_CERTIFICATE_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    /* libspdm_async_get_measurement_ex2: its parameters. requester_context and requester_nonce_in
     * are copied, because GET_MEASUREMENTS is built again after Busy. requester_context is zero
     * if the parameter is NULL, which gives the same request. */
    uint8_t request_attribute;
    uint8_t measurement_operation;
    uint8_t slot_id_param;
    uint8_t requester_context[SPDM_REQ_CONTEXT_SIZE];
    uint8_t *content_changed;
    uint8_t *number_of_blocks;
    uint32_t *measurement_record_length;
    void *measurement_record;
    bool requester_nonce_in_valid;
    uint8_t requester_nonce_in[SPDM_NONCE_SIZE];
    void *requester_nonce;
    void *responder_nonce;
    void *opaque_data;
    size_t *opaque_data_size;

    /* The session of the operation as libspdm_get_measurement_build_request returned it, or
     * NULL. Its measurement transcript is the one that GET_MEASUREMENTS uses. */
    libspdm_session_info_t *session_info;
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
#if LIBSPDM_ENABLE_MSG_LOG
    /* The size of the message log before the large SPDM request was appended to it, which is
     * being sent with CHUNK_SEND. */
    size_t large_request_msg_log_size;
#endif /* LIBSPDM_ENABLE_MSG_LOG */

    /* The progress of the large SPDM response that is being received with CHUNK_GET. The
     * progress of a large SPDM request is in chunk_context.send, as in a synchronous function. */
    libspdm_large_response_progress_t large_response;
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */
} libspdm_async_context_t;
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */

#if LIBSPDM_ENABLE_MSG_LOG
typedef struct {
    void *buffer;
    size_t max_buffer_size;
    uint32_t mode;
    size_t buffer_size;
    uint32_t status;
} libspdm_msg_log_t;
#endif /* LIBSPDM_ENABLE_MSG_LOG */

#if LIBSPDM_FIPS_MODE
typedef struct {
    /**
     * Tested algo flag: 0 represents that the algo is not tested.
     * See LIBSPDM_FIPS_SELF_TEST_xxx;
     **/
    uint32_t tested_algo;
    /**
     * Flag for the result of run algo self_test, 0 represents the result is failed.
     * See LIBSPDM_FIPS_SELF_TEST_xxx;
     **/
    uint32_t self_test_result;
    /**
     * Buffer provided by integrator to hold large intermediate results.
     **/
    void *selftest_buffer;
    size_t selftest_buffer_size;
} libspdm_fips_selftest_context_t;
#endif /* LIBSPDM_FIPS_MODE */

#define LIBSPDM_CONTEXT_STRUCT_VERSION 0x3

typedef struct {
    uint32_t version;

    /* IO information */
    libspdm_device_send_message_func send_message;
    libspdm_device_receive_message_func receive_message;

    /*
     * reserved for request and response in the main dispatch function in SPDM responder.
     * this buffer is the transport message received from spdm_context->receive_message()
     * or sent to spdm_context->send_message().
     * This message may be SPDM transport message or secured SPDM transport message.
     **/
    libspdm_device_acquire_sender_buffer_func acquire_sender_buffer;
    libspdm_device_release_sender_buffer_func release_sender_buffer;
    libspdm_device_acquire_receiver_buffer_func acquire_receiver_buffer;
    libspdm_device_release_receiver_buffer_func release_receiver_buffer;

    /* Transport Layer information */
    libspdm_transport_encode_message_func transport_encode_message;
    libspdm_transport_decode_message_func transport_decode_message;

    /* Cached plain text command
     * If the command is cipher text, decrypt then cache it. */
    void *last_spdm_request;
    size_t last_spdm_request_size;

    /* Buffers used for data processing and transport. */
    void *scratch_buffer;
    size_t scratch_buffer_size;
    void *sender_buffer;
    size_t sender_buffer_size;
    void *receiver_buffer;
    size_t receiver_buffer_size;

    /* Cache session_id in this spdm_message, only valid for secured message. */
    uint32_t last_spdm_request_session_id;
    bool last_spdm_request_session_id_valid;

    /* Cache the error in libspdm_process_request. It is handled in libspdm_build_response. */
    libspdm_error_struct_t last_spdm_error;

    /* Register GetResponse function (responder only) */
    void *get_response_func;

    /* Register GetEncapResponse function (requester only) */
    void *get_encap_response_func;
#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
    libspdm_encap_context_t encap_context;
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

    /* Register spdm_session_state_callback function (responder only)
    * Register can know the state after StartSession / EndSession. */
    void *spdm_session_state_callback;

    /* Register spdm_connection_state_callback function (responder only)
     * Register can know the connection state such as negotiated. */
    void *spdm_connection_state_callback;

    /* Register libspdm_key_update_callback function (responder only)
     * Register can know when session keys are updated during KEY_UPDATE operations. */
    void *spdm_key_update_callback;

    /* Callback function so that Integrator can specify encapsulated requests (responder only) */
    void *encap_flow_handler_callback;

    libspdm_local_context_t local_context;

    libspdm_connection_info_t connection_info;
    libspdm_transcript_t transcript;

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    libspdm_session_info_t session_info[LIBSPDM_MAX_SESSION_COUNT];
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    /* Cache latest session ID for HANDSHAKE_IN_THE_CLEAR */
    uint32_t latest_session_id;

    /* A session to terminate once the response to the current request has been encoded, or
     * INVALID_SESSION_ID. */
    uint32_t session_id_to_terminate;

    /* Register for Responder state, be initial to Normal (responder only) */
    libspdm_response_state_t response_state;

    /* Cached data for SPDM_ERROR_CODE_RESPONSE_NOT_READY/SPDM_RESPOND_IF_READY */
    spdm_error_data_response_not_ready_t error_data;
#if LIBSPDM_RESPOND_IF_READY_SUPPORT
    void *cache_spdm_request;
    size_t cache_spdm_request_size;
    /* Session context of the original request that triggered the ResponseNotReady flow. The validity
     * of the RESPOND_IF_READY request is defined by that original request, so the RESPOND_IF_READY
     * must arrive in the same session context (same in-session/out-of-session, and if in a session
     * the same session_id). */
    bool cache_spdm_request_session_id_valid;
    uint32_t cache_spdm_request_session_id;
#endif
    uint8_t current_token;

    /* Register for the retry times when receive "BUSY" Error response (requester only) */
    uint8_t retry_times;
    /* Register for the delay time in microseconds between retry requests
     * when receive "BUSY" Error response (requester only) */
    uint64_t retry_delay_time;
    bool crypto_request;

    /* App context data for use by application */
    void *app_context_data_ptr;

    /* See LIBSPDM_DATA_HANDLE_ERROR_RETURN_POLICY_*. */
    uint8_t handle_error_return_policy;

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
    /* Max session count for DHE session and PSK session
     * Set via LIBSPDM_DATA_MAX_DHE_SESSION_COUNT and LIBSPDM_DATA_MAX_PSK_SESSION_COUNT */
    uint32_t max_dhe_session_count;
    uint32_t max_psk_session_count;

    /* Current session count for DHE session and PSK session */
    uint32_t current_dhe_session_count;
    uint32_t current_psk_session_count;
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

    /* see LIBSPDM_DATA_MAX_SPDM_SESSION_SEQUENCE_NUMBER */
    uint64_t max_spdm_session_sequence_number;

    uint8_t sequence_number_endian;

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
    /* Chunk specific context */
    libspdm_chunk_context_t chunk_context;
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

#if LIBSPDM_ENABLE_MSG_LOG
    libspdm_msg_log_t msg_log;
#endif /* LIBSPDM_ENABLE_MSG_LOG */

#if LIBSPDM_FIPS_MODE
    libspdm_fips_selftest_context_t fips_selftest_context;
#endif /* LIBSPDM_FIPS_MODE */

    /* Endianness (BE/LE/Both) to use for signature verification on SPDM 1.0 and 1.1
     * This field is ignored for other SPDM versions */
    uint8_t spdm_10_11_verify_signature_endian;
    /* The value set by the Integrator. Verification narrows BIG_OR_LITTLE to the endianness of the
     * peer, so libspdm_reset_context restores spdm_10_11_verify_signature_endian from this. */
    uint8_t spdm_10_11_verify_signature_endian_setting;

#if LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES
    libspdm_vendor_response_callback_func vendor_response_callback;
#endif /* LIBSPDM_ENABLE_VENDOR_DEFINED_MESSAGES */

#if LIBSPDM_EVENT_RECIPIENT_SUPPORT
    libspdm_process_event_func process_event;
#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
    libspdm_meas_log_reset_callback_func spdm_meas_log_reset_callback;
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

#if LIBSPDM_ENABLE_ASYNC_REQUESTER
    libspdm_async_context_t async_context;
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER */
} libspdm_context_t;

#define LIBSPDM_CONTEXT_SIZE_WITHOUT_SECURED_CONTEXT (sizeof(libspdm_context_t))
#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
#define LIBSPDM_CONTEXT_SIZE_ALL (LIBSPDM_CONTEXT_SIZE_WITHOUT_SECURED_CONTEXT + \
                                  LIBSPDM_SECURED_MESSAGE_CONTEXT_SIZE * LIBSPDM_MAX_SESSION_COUNT)
#else
#define LIBSPDM_CONTEXT_SIZE_ALL LIBSPDM_CONTEXT_SIZE_WITHOUT_SECURED_CONTEXT
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

#if LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP
/**
 * Return the encapsulated context for the given session.
 *
 * Each secure session has its own encapsulated context, and there is one additional context for
 * encapsulated flows that occur outside of a session.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  session_id    If NULL then the context outside of a session is returned. Otherwise the
 *                       context for the given session is returned.
 *
 * @return The encapsulated context, or NULL if session_id does not identify a valid session.
 **/
libspdm_encap_context_t *libspdm_get_encap_context(libspdm_context_t *spdm_context,
                                                   const uint32_t *session_id);

/**
 * Return the session that the encapsulated flow on the current channel belongs to.
 *
 * This is normally the session that the message currently being processed arrived on. When both
 * endpoints have set HANDSHAKE_IN_THE_CLEAR_CAP the session-based mutual authentication flow is
 * conducted outside of a session, but it still belongs to the session that KEY_EXCHANGE_RSP
 * established, so that session is returned instead.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 *
 * @return The session ID, or NULL if the flow is not associated with a session.
 **/
const uint32_t *libspdm_get_encap_session_id_via_last_request(libspdm_context_t *spdm_context);

/**
 * Return the encapsulated context for the channel that the message currently being processed
 * arrived on.
 *
 * If the message arrived within a session then that session's encapsulated context is returned,
 * otherwise the context outside of a session is returned. See
 * libspdm_get_encap_session_id_via_last_request for the handshake-in-the-clear exception.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 *
 * @return The encapsulated context.
 **/
libspdm_encap_context_t *libspdm_get_encap_context_via_last_request(
    libspdm_context_t *spdm_context);
#endif /* LIBSPDM_ENABLE_CAPABILITY_ENCAP_CAP */

#if LIBSPDM_DEBUG_PRINT_ENABLE
/**
 * Return the request code name based on given request code.
 *
 * @param  request_code                  The SPDM request code.
 *
 * @return request code name according to the request code.
 **/
const char *libspdm_get_code_str(uint8_t request_code);

#ifdef LIBSPDM_INTERNAL_DUMP_HEX_STR_OVERRIDE
extern void LIBSPDM_INTERNAL_DUMP_HEX_STR_OVERRIDE(const uint8_t *data, size_t size);
#define LIBSPDM_INTERNAL_DUMP_HEX_STR(data, size) LIBSPDM_INTERNAL_DUMP_HEX_STR_OVERRIDE(data, size)
#else
/**
 * This function dump raw data.
 *
 * @param  data  raw data
 * @param  size  raw data size
 **/
void libspdm_internal_dump_hex_str(const uint8_t *data, size_t size);
#define LIBSPDM_INTERNAL_DUMP_HEX_STR(data, size) libspdm_internal_dump_hex_str(data, size)
#endif /* LIBSPDM_INTERNAL_DUMP_HEX_STR_OVERRIDE */

#ifdef LIBSPDM_INTERNAL_DUMP_DATA_OVERRIDE
extern void LIBSPDM_INTERNAL_DUMP_DATA_OVERRIDE(const uint8_t *data, size_t size);
#define LIBSPDM_INTERNAL_DUMP_DATA(data, size) LIBSPDM_INTERNAL_DUMP_DATA_OVERRIDE(data, size)
#else
/**
 * This function dump raw data.
 *
 * @param  data  raw data
 * @param  size  raw data size
 **/
void libspdm_internal_dump_data(const uint8_t *data, size_t size);
#define LIBSPDM_INTERNAL_DUMP_DATA(data, size) libspdm_internal_dump_data(data, size)
#endif /* LIBSPDM_INTERNAL_DUMP_DATA_OVERRIDE */

#ifdef LIBSPDM_INTERNAL_DUMP_HEX_OVERRIDE
extern void LIBSPDM_INTERNAL_DUMP_HEX_OVERRIDE(const uint8_t *data, size_t size);
#define LIBSPDM_INTERNAL_DUMP_HEX(data, size) LIBSPDM_INTERNAL_DUMP_HEX_OVERRIDE(data, size)
#else
/**
 * This function dump raw data with column format.
 *
 * @param  data  raw data
 * @param  size  raw data size
 **/
void libspdm_internal_dump_hex(const uint8_t *data, size_t size);
#define LIBSPDM_INTERNAL_DUMP_HEX(data, size) libspdm_internal_dump_hex(data, size)
#endif /* LIBSPDM_INTERNAL_DUMP_HEX_OVERRIDE */

#else /* LIBSPDM_DEBUG_PRINT_ENABLE */
#define LIBSPDM_INTERNAL_DUMP_HEX(data, size)
#define LIBSPDM_INTERNAL_DUMP_HEX_STR(data, size)
#define LIBSPDM_INTERNAL_DUMP_DATA(data, size)
#endif /* LIBSPDM_DEBUG_PRINT_ENABLE */

/* Dump a secret or a key. */
#if LIBSPDM_DEBUG_PRINT_SECRET_ENABLE
#define LIBSPDM_INTERNAL_DUMP_SECRET_DATA(data, size) LIBSPDM_INTERNAL_DUMP_DATA(data, size)
#define LIBSPDM_INTERNAL_DUMP_SECRET_HEX_STR(data, size) LIBSPDM_INTERNAL_DUMP_HEX_STR(data, size)
#else
#define LIBSPDM_INTERNAL_DUMP_SECRET_DATA(data, size) \
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "(not printed)"))
#define LIBSPDM_INTERNAL_DUMP_SECRET_HEX_STR(data, size) \
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "(not printed)"))
#endif /* LIBSPDM_DEBUG_PRINT_SECRET_ENABLE */

/* Required scratch buffer size for libspdm internal usage.
 * It may be used to hold the encrypted/decrypted message and/or last sent/received message.
 * It may be used to hold the large request/response and intermediate send/receive buffer
 * in case of chunking.
 *
 * If chunking is not supported, it should be at least below.
 * +--------------------------+-----------------+-----------------+
 * |    SENDER_RECEIVER       |MAX_SPDM_MSG_SIZE|MAX_SPDM_MSG_SIZE|
 * +--------------------------+-----------------+-----------------+
 * |<-      Secure msg      ->|<-last request ->|<-cache request->|
 *
 *
 * If chunking is supported, it should be at least below.
 * +---------------+--------------+--------------------------+------------------------------+-----------------+-----------------+
 * |SECURE_MESSAGE |LARGE_MESSAGE |    SENDER_RECEIVER       | LARGE SENDER_RECEIVER        |MAX_SPDM_MSG_SIZE|MAX_SPDM_MSG_SIZE|
 * +---------------+--------------+--------------------------+------------------------------+-----------------+-----------------+
 * |<-Secure msg ->|<-Large msg ->|<-Snd/Rcv buf for chunk ->|<-Snd/Rcv buf for large msg ->|<-last request ->|<-cache request->|
 *
 * The cache request section is present only if LIBSPDM_RESPOND_IF_READY_SUPPORT is set.
 * If chunking is not supported and LIBSPDM_ENABLE_ASYNC_REQUESTER is set, a section of the size
 * of SENDER_RECEIVER is between the last request and the cache request. It holds the message
 * that libspdm_async_process_message processes.
 *
 * The value is configurable based on max_spdm_msg_size.
 * The value MAY be changed in different libspdm version.
 * It is exposed here, just in case the libspdm consumer wants to configure the setting at build time.
 */
#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/* first section */
uint32_t libspdm_get_scratch_buffer_secure_message_offset(void);
uint32_t libspdm_get_scratch_buffer_secure_message_capacity(libspdm_context_t *spdm_context);

/* second section */
uint32_t libspdm_get_scratch_buffer_large_message_offset(libspdm_context_t *spdm_context);
uint32_t libspdm_get_scratch_buffer_large_message_capacity(libspdm_context_t *spdm_context);
#endif

/* third section */
uint32_t libspdm_get_scratch_buffer_sender_receiver_offset(libspdm_context_t *spdm_context);
uint32_t libspdm_get_scratch_buffer_sender_receiver_capacity(libspdm_context_t *spdm_context);

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/* fourth section */
uint32_t libspdm_get_scratch_buffer_large_sender_receiver_offset(libspdm_context_t *spdm_context);
uint32_t libspdm_get_scratch_buffer_large_sender_receiver_capacity(libspdm_context_t *spdm_context);
#endif

/* fifth section */
uint32_t libspdm_get_scratch_buffer_last_spdm_request_offset(libspdm_context_t *spdm_context);
uint32_t libspdm_get_scratch_buffer_last_spdm_request_capacity(libspdm_context_t *spdm_context);

#if LIBSPDM_RESPOND_IF_READY_SUPPORT
/* sixth section */
uint32_t libspdm_get_scratch_buffer_cache_spdm_request_offset(libspdm_context_t *spdm_context);
uint32_t libspdm_get_scratch_buffer_cache_spdm_request_capacity(libspdm_context_t *spdm_context);
#endif

#if LIBSPDM_ENABLE_ASYNC_REQUESTER && !LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/* The message that libspdm_async_process_message processes. */
uint32_t libspdm_get_scratch_buffer_async_message_offset(libspdm_context_t *spdm_context);
uint32_t libspdm_get_scratch_buffer_async_message_capacity(libspdm_context_t *spdm_context);
#endif /* LIBSPDM_ENABLE_ASYNC_REQUESTER && !LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

/* combination */
uint32_t libspdm_get_scratch_buffer_capacity(libspdm_context_t *spdm_context);

/**
 * Append a new data buffer to the managed buffer.
 *
 * @param  managed_buffer                The managed buffer to be appended.
 * @param  buffer                       The address of the data buffer to be appended to the managed buffer.
 * @param  buffer_size                   The size in bytes of the data buffer to be appended to the managed buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The new data buffer is appended to the managed buffer.
 * @retval LIBSPDM_STATUS_BUFFER_FULL   The managed buffer is too small to be appended.
 **/
libspdm_return_t libspdm_append_managed_buffer(void *managed_buffer,
                                               const void *buffer, size_t buffer_size);

/**
 * Reset the managed buffer.
 * The buffer_size is reset to 0.
 * The max_buffer_size is unchanged.
 * The buffer is not freed.
 *
 * @param  managed_buffer                The managed buffer.
 **/
void libspdm_reset_managed_buffer(void *managed_buffer);

/**
 * Return the size of managed buffer.
 *
 * @param  managed_buffer                The managed buffer.
 *
 * @return the size of managed buffer.
 **/
size_t libspdm_get_managed_buffer_size(void *managed_buffer);

/**
 * Return the address of managed buffer.
 *
 * @param  managed_buffer                The managed buffer.
 *
 * @return the address of managed buffer.
 **/
void *libspdm_get_managed_buffer(void *managed_buffer);

/**
 * Init the managed buffer.
 *
 * @param  managed_buffer                The managed buffer.
 * @param  max_buffer_size                The maximum size in bytes of the managed buffer.
 **/
void libspdm_init_managed_buffer(void *managed_buffer, size_t max_buffer_size);

/**
 * Reset message buffer in SPDM context according to request code.
 *
 * @param  context                        A pointer to the SPDM context.
 * @param  session_info                  A pointer to the SPDM session context.
 * @param  request_code                   The SPDM request code.
 */
void libspdm_reset_message_buffer_via_request_code(void *context, void *session_info,
                                                   uint8_t request_code);

/**
 * Reset message buffer according to an encapsulated request code. Encapsulated-flow counterpart to
 * libspdm_reset_message_buffer_via_request_code.
 *
 * @param  context                        A pointer to the SPDM context.
 * @param  session_info                   A pointer to the SPDM session context.
 * @param  request_code                   The encapsulated SPDM request code.
 */
void libspdm_reset_message_buffer_via_encap_request_code(void *context, void *session_info,
                                                         uint8_t request_code);

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
/**
 * This function initializes the session info.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_id                    The SPDM session ID.
 **/
void libspdm_session_info_init(libspdm_context_t *spdm_context,
                               libspdm_session_info_t *session_info,
                               uint32_t session_id, spdm_version_number_t secured_message_version,
                               bool use_psk);
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

#if LIBSPDM_ENABLE_CAPABILITY_PSK_CAP
/**
 * Set the psk_hint to a session info.
 *
 * @param  session_info   A pointer to a session info.
 * @param  psk_hint       Indicate the PSK hint.
 * @param  psk_hint_size  The size in bytes of the PSK hint.
 */
void libspdm_session_info_set_psk_hint(libspdm_session_info_t *session_info,
                                       const void *psk_hint,
                                       size_t psk_hint_size);
#endif /* LIBSPDM_ENABLE_CAPABILITY_PSK_CAP */

/**
 * This function returns if a given version is supported based upon the GET_VERSION/VERSION.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  version                      The SPDM version.
 *
 * @retval true  the version is supported.
 * @retval false the version is not supported.
 **/
bool libspdm_is_version_supported(const libspdm_context_t *spdm_context, uint8_t version);

/**
 * This function returns connection version negotiated by GET_VERSION/VERSION.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 *
 * @return the connection version.
 **/
uint8_t libspdm_get_connection_version(const libspdm_context_t *spdm_context);

/**
 * This function returns if a capabilities flag is supported in current SPDM connection.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  is_requester                  Is the function called from a requester.
 * @param  requester_capabilities_flag    The requester capabilities flag to be checked
 * @param  responder_capabilities_flag    The responder capabilities flag to be checked
 *
 * @retval true  the capabilities flag is supported.
 * @retval false the capabilities flag is not supported.
 **/
bool libspdm_is_capabilities_flag_supported(const libspdm_context_t *spdm_context,
                                            bool is_requester,
                                            uint32_t requester_capabilities_flag,
                                            uint32_t responder_capabilities_flag);

/**
 * This function returns if a capabilities extended flag is supported in current SPDM connection.
 *
 * @param  spdm_context                     A pointer to the SPDM context.
 * @param  is_requester                     Is the function called from a requester.
 * @param  requester_capabilities_ext_flag  The requester capabilities extended flag to be checked
 * @param  responder_capabilities_ext_flag  The responder capabilities extended flag to be checked
 *
 * @retval true  the capabilities extended flag is supported.
 * @retval false the capabilities extended flag is not supported.
 **/
bool libspdm_is_capabilities_ext_flag_supported(const libspdm_context_t *spdm_context,
                                                bool is_requester,
                                                uint16_t requester_capabilities_ext_flag,
                                                uint16_t responder_capabilities_ext_flag);

/**
 * Checks the negotiated SPDM version and endpoint capabilities to determine if encapsulated
 * messages are supported or not.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 *
 * @retval true   Both endpoints support encapsulated messages.
 * @retval false  At least one endpoint does not support encapsulated messages.
 **/
bool libspdm_is_encap_supported(const libspdm_context_t *spdm_context);

/**
 * This function generates the certificate chain hash.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  slot_id                    The slot index of the certificate chain.
 * @param  hash                         The buffer to store the certificate chain hash.
 *
 * @retval true  certificate chain hash is generated.
 * @retval false certificate chain hash is not generated.
 **/
bool libspdm_generate_cert_chain_hash(libspdm_context_t *spdm_context,
                                      size_t slot_id, uint8_t *hash);

/**
 * This function generates the public key hash.
 *
 * @param  spdm_context               A pointer to the SPDM context.
 * @param  hash                       The buffer to store the public key hash.
 *
 * @retval true  public key hash is generated.
 * @retval false public key hash is not generated.
 **/
bool libspdm_generate_public_key_hash(libspdm_context_t *spdm_context,
                                      uint8_t *hash);

/**
 * This function verifies the integrity of peer certificate chain buffer including
 * spdm_cert_chain_t header.
 *
 * When the Requester verifies a chain of a Responder that uses multiple asymmetric keys, the
 * certificate model is the one the Responder gives for the slot, since it can vary per slot.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  slot_id                       The slot ID of the certificate chain.
 * @param  cert_chain_buffer              Certificate chain buffer including spdm_cert_chain_t header.
 * @param  cert_chain_buffer_size          size in bytes of the certificate chain buffer.
 *
 * @retval true  Peer certificate chain buffer integrity verification passed.
 * @retval false Peer certificate chain buffer integrity verification failed.
 **/
bool libspdm_verify_peer_cert_chain_buffer_integrity(libspdm_context_t *spdm_context,
                                                     uint8_t slot_id,
                                                     const void *cert_chain_buffer,
                                                     size_t cert_chain_buffer_size);

/**
 * This function verifies peer certificate chain authority.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  cert_chain_buffer              Certificate chain buffer including spdm_cert_chain_t header.
 * @param  cert_chain_buffer_size          size in bytes of the certificate chain buffer.
 * @param  trust_anchor                  A buffer to hold the trust_anchor which is used to validate the peer certificate, if not NULL.
 * @param  trust_anchor_size             A buffer to hold the trust_anchor_size, if not NULL.
 *
 * @retval true  Peer certificate chain buffer authority verification passed.
 * @retval false Peer certificate chain buffer authority verification failed, including when no
 *               root certificate is provisioned.
 **/
bool libspdm_verify_peer_cert_chain_buffer_authority(libspdm_context_t *spdm_context,
                                                     const void *cert_chain_buffer,
                                                     size_t cert_chain_buffer_size,
                                                     const void **trust_anchor,
                                                     size_t *trust_anchor_size);
/**
 * This function generates the challenge signature based upon m1m2 for authentication.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  is_requester                  Indicate of the signature generation for a requester or a responder.
 * @param  signature                    The buffer to store the challenge signature.
 *
 * @retval true  challenge signature is generated.
 * @retval false challenge signature is not generated.
 **/
bool libspdm_generate_challenge_auth_signature(libspdm_context_t *spdm_context,
                                               bool is_requester,
                                               uint8_t slot_id,
                                               uint8_t *signature);

/**
 * This function verifies the certificate chain hash.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  certificate_chain_hash         The certificate chain hash data buffer.
 * @param  certificate_chain_hash_size     size in bytes of the certificate chain hash data buffer.
 *
 * @retval true  hash verification pass.
 * @retval false hash verification fail.
 **/
bool libspdm_verify_certificate_chain_hash(libspdm_context_t *spdm_context,
                                           uint8_t slot_id,
                                           const void *certificate_chain_hash,
                                           size_t certificate_chain_hash_size);

/**
 * This function verifies the public key hash.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  public_key_hash         The public key hash data buffer.
 * @param  public_key_hash_size    size in bytes of the public key hash data buffer.
 *
 * @retval true  hash verification pass.
 * @retval false hash verification fail.
 **/
bool libspdm_verify_public_key_hash(libspdm_context_t *spdm_context,
                                    const void *public_key_hash,
                                    size_t public_key_hash_size);

/**
 * This function verifies the challenge signature based upon m1m2.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  is_requester                  Indicate of the signature verification for a requester or a responder.
 * @param  sign_data                     The signature data buffer.
 * @param  sign_data_size                 size in bytes of the signature data buffer.
 *
 * @retval true  signature verification pass.
 * @retval false signature verification fail.
 **/
bool libspdm_verify_challenge_auth_signature(libspdm_context_t *spdm_context,
                                             bool is_requester,
                                             uint8_t slot_id,
                                             const void *sign_data,
                                             size_t sign_data_size);

/**
 * This function calculate the measurement summary hash size.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  is_requester                  Is the function called from a requester.
 * @param  measurement_summary_hash_type   The type of the measurement summary hash.
 *
 * @return 0 measurement summary hash type is invalid, NO_MEAS hash type or no MEAS capabilities.
 * @return measurement summary hash size according to type.
 **/
uint32_t libspdm_get_measurement_summary_hash_size(libspdm_context_t *spdm_context,
                                                   bool is_requester,
                                                   uint8_t measurement_summary_hash_type);

/**
 * This function generates the endpoint info signature based upon il1il2 for authentication.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                  A pointer to the SPDM session context.
 * @param  is_requester                  Indicate of the signature generation for a requester or a responder.
 * @param  signature                     The buffer to store the endpoint info signature.
 *
 * @retval true  endpoint info signature is generated.
 * @retval false endpoint info signature is not generated.
 **/
bool libspdm_generate_endpoint_info_signature(libspdm_context_t *spdm_context,
                                              libspdm_session_info_t *session_info,
                                              bool is_requester,
                                              uint8_t slot_id,
                                              uint8_t *signature);

/**
 * This function verifies the endpoint info signature based upon il1il2.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                  A pointer to the SPDM session context.
 * @param  is_requester                  Indicate of the signature verification for a requester or a responder.
 * @param  sign_data                     The signature data buffer.
 * @param  sign_data_size                size in bytes of the signature data buffer.
 *
 * @retval true  signature verification pass.
 * @retval false signature verification fail.
 **/
bool libspdm_verify_endpoint_info_signature(libspdm_context_t *spdm_context,
                                            libspdm_session_info_t *session_info,
                                            bool is_requester,
                                            uint8_t slot_id,
                                            const void *sign_data,
                                            size_t sign_data_size);

#if !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT)
/**
 * Free the cached public key of the peer's leaf certificate in a slot, if there is one.
 *
 * The key is freed with the negotiated algorithm that it was parsed with, so this must be called
 * before the negotiated algorithms change.
 *
 * @param  context  A pointer to the SPDM context.
 * @param  slot_id  The slot of the peer certificate chain.
 **/
void libspdm_free_peer_leaf_cert_public_key(libspdm_context_t *context, uint8_t slot_id);
#endif /* !(LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT) */

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
/*
 * This function calculates l1l2.
 * If session_info is NULL, this function will use M cache of SPDM context,
 * else will use M cache of SPDM session context.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                  A pointer to the SPDM session context.
 * @param  l1l2                          The buffer to store the l1l2.
 *
 * @retval true  l1l2 is calculated.
 */
bool libspdm_calculate_l1l2(libspdm_context_t *spdm_context,
                            void *session_info,
                            libspdm_l1l2_managed_buffer_t *l1l2);
#else
/*
 * This function calculates l1l2 hash.
 * If session_info is NULL, this function will use M cache of SPDM context,
 * else will use M cache of SPDM session context.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                  A pointer to the SPDM session context.
 * @param  l1l2_hash_size               size in bytes of the l1l2 hash
 * @param  l1l2_hash                   The buffer to store the l1l2 hash
 *
 * @retval true  l1l2 is calculated.
 */
bool libspdm_calculate_l1l2_hash(libspdm_context_t *spdm_context,
                                 void *session_info,
                                 size_t *l1l2_hash_size, void *l1l2_hash);
#endif /* LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT */

/**
 * Get element from multi element opaque data by element id and element index
 *
 * @param[in]  spdm_context               A pointer to the SPDM context.
 * @param[in]  data_in_size               Size of multi element opaque data.
 * @param[in]  data_in                    A pointer to the multi element opaque data.
 * @param[in]  element_id                 Element id.
 * @param[in]  element_index              Element index, start from 0.
 *                                        It is used to get the nth element with the same element id.
 * @param[out] total_matched_element_cnt  Pointer to store total matched element count with the same element id.
 * @param[out] get_element_ptr            Pointer to store found element.
 * @param[out] get_element_len            Pointer to length of found element.
 *
 * @retval true   Get element successfully
 * @retval false  Get element failed
 **/
bool libspdm_get_element_from_opaque_data_with_element_id (libspdm_context_t *spdm_context,
                                                           size_t data_in_size, const void *data_in,
                                                           uint8_t element_id, uint8_t element_index,
                                                           uint8_t *total_matched_element_cnt,
                                                           const void **get_element_ptr, size_t *get_element_len);

/**
 * Get secured message opaque data element from multi element opaque data by sm data id
 *
 * This function should be called in
 * libspdm_process_opaque_data_supported_version_data/libspdm_process_opaque_data_version_selection_data.
 *
 * @param[in]  spdm_context               A pointer to the SPDM context.
 * @param[in]  data_in_size               Size of multi element opaque data.
 * @param[in]  data_in                    A pointer to the multi element opaque data.
 * @param[in]  sm_data_id                 ID for the Secured Message data type.
 * @param[out] get_element_ptr            Pointer to store found element.
 * @param[out] get_element_len            Pointer to length of found element.
 *
 * @retval true   Get element successfully
 * @retval false  Get element failed
 **/
bool libspdm_get_sm_data_element_from_opaque_data (libspdm_context_t *spdm_context,
                                                   size_t data_in_size, const void *data_in,
                                                   uint8_t sm_data_id,
                                                   const void **get_element_ptr, size_t *get_element_len);

/**
 * Process opaque data version selection.
 *
 * This function should be called in KEY_EXCHANGE/PSK_EXCHANGE response parsing in requester.
 *
 * @param  data_in_size  Size in bytes of the data_in.
 * @param  data_in       A pointer to the buffer to store the opaque data version selection.
 **/
libspdm_return_t libspdm_process_opaque_data_version_selection_data(
    libspdm_context_t *spdm_context, size_t data_in_size, void *data_in,
    spdm_version_number_t *secured_message_version);

/**
 *  Process general opaque data check
 *
 * @param  data_in_size                  size in bytes of the data_in.
 * @param  data_in                       A pointer to the opaque data to check.
 *
 * @retval true                           check opaque data successfully
 * @retval false                          check opaque data failed
 **/
bool libspdm_process_general_opaque_data_check(libspdm_context_t *spdm_context,
                                               size_t data_in_size,
                                               const void *data_in);

/**
 * Return the size in bytes of opaque data supported version.
 *
 * This function should be called in libspdm_process_opaque_data_supported_version_data.
 *
 * @param  version_count  Secure version count.
 *
 * @return The size in bytes of opaque data supported version.
 **/
size_t libspdm_get_untrusted_opaque_data_supported_version_data_size(
    libspdm_context_t *spdm_context, uint8_t version_count);

/**
 * Return the size in bytes of opaque data supported version.
 *
 * This function should be called in KEY_EXCHANGE/PSK_EXCHANGE request generation.
 *
 * @return the size in bytes of opaque data supported version.
 **/
size_t libspdm_get_opaque_data_supported_version_data_size(libspdm_context_t *spdm_context);

/**
 * Return the size in bytes of opaque data version selection.
 *
 * This function should be called in KEY_EXCHANGE/PSK_EXCHANGE response generation.
 *
 * @return the size in bytes of opaque data version selection.
 **/
size_t libspdm_get_opaque_data_version_selection_data_size(const libspdm_context_t *spdm_context);

/**
 * Return the highest secured message version this endpoint offers in its local supported list, in
 * version-number form (e.g. SECURED_SPDM_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT), or 0 if the
 * list is empty.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 *
 * @return the highest locally-offered secured message version (version-number form).
 **/
spdm_version_number_t libspdm_local_max_secured_message_version(
    const libspdm_context_t *spdm_context);

/**
 * Return the size in bytes of the DSP0277 1.3 AEAD limit opaque element when appended on its own,
 * i.e. the size of a single secured-message opaque element carrying the AEADlimitOE data, with
 * padding. This is the incremental size that the AEADlimitOE element adds to an opaque data blob
 * that already has a general opaque data table header and at least one other element.
 *
 * The AEADlimitOE element is only defined for secured message version 1.3 and later; for an older
 * secured_message_version this returns 0.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  secured_message_version The secured message version this opaque data targets (the
 *                                 negotiated version for a response, or the highest locally-offered
 *                                 version for a request).
 *
 * @return the size in bytes of the AEAD limit opaque element (0 if the version is older than 1.3).
 **/
size_t libspdm_get_opaque_data_aead_limit_element_size(const libspdm_context_t *spdm_context,
                                                       spdm_version_number_t
                                                       secured_message_version);

/**
 * Build the DSP0277 1.3 AEAD limit opaque element (AEADlimitOE) into an opaque data blob that was
 * built by libspdm_build_opaque_data_supported_version_data (requester) or
 * libspdm_build_opaque_data_version_selection_data (responder). The general opaque data table
 * header's total_elements is incremented and the new element is written after the existing
 * element(s).
 *
 * The AEADlimitOE element is only defined for secured message version 1.3 and later; for an older
 * secured_message_version this is a no-op (nothing is added and *data_out_size is set to the size
 * of the existing blob).
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  secured_message_version The secured message version this opaque data targets.
 * @param  data_out_size           On input, the size in bytes of the data_out buffer. On output,
 *                                 the total size in bytes of the opaque data blob.
 * @param  data_out                The opaque data blob to extend in place.
 **/
void libspdm_build_opaque_data_aead_limit_element(libspdm_context_t *spdm_context,
                                                  spdm_version_number_t secured_message_version,
                                                  size_t *data_out_size, void *data_out);

/**
 * Parse the DSP0277 1.3 AEAD limit opaque element (AEADlimitOE) from received opaque data.
 *
 * The AEADlimitOE element is only defined for secured message version 1.3 and later. When the
 * negotiated secured message version is older, the element is ignored (treated as absent) even if
 * a peer included it, and the default exponent (64) is returned.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  secured_message_version The negotiated secured message version (version-number form).
 * @param  data_in_size            size in bytes of data_in.
 * @param  data_in                 The received opaque data.
 * @param  aead_limit_exponent     On output, the peer's AeadLimitExponent. If the element is absent
 *                                 or ignored, this is set to the default (64).
 *
 * @retval LIBSPDM_STATUS_SUCCESS          parsed successfully (or absent/ignored -> default).
 * @retval LIBSPDM_STATUS_INVALID_MSG_FIELD the element is malformed or the exponent is > 64.
 **/
libspdm_return_t libspdm_process_opaque_data_aead_limit(libspdm_context_t *spdm_context,
                                                        spdm_version_number_t
                                                        secured_message_version,
                                                        size_t data_in_size, const void *data_in,
                                                        uint8_t *aead_limit_exponent);

/**
 * Apply the negotiated AEAD limit to a session's secured-message context, setting the maximum
 * allowed session sequence number to min(integrator-configured cap, (2 ^ effective_exponent) - 1),
 * where effective_exponent = min(local exponent, peer exponent) and exponent 64 maps to the
 * all-ones max. Only takes effect when the session's secured message version is >= 1.3.
 *
 * @param  spdm_context          A pointer to the SPDM context.
 * @param  session_info          The session to configure.
 * @param  peer_aead_limit_exponent  The peer's AeadLimitExponent (64 if not advertised).
 **/
void libspdm_apply_aead_limit_to_session(libspdm_context_t *spdm_context,
                                         void *session_info,
                                         uint8_t peer_aead_limit_exponent);

/**
 * Return the SPDMversion field of the version number struct.
 *
 * @param  ver                Spdm version number struct.
 *
 * @return the SPDMversion of the version number struct.
 **/
uint8_t libspdm_get_version_from_version_number(spdm_version_number_t ver);

/**
 * Sort SPDMversion in descending order.
 *
 * @param  ver_set                    A pointer to the version set.
 * @param  ver_num                    Version number.
 */
void libspdm_version_number_sort(spdm_version_number_t *ver_set, size_t ver_num);

/**
 * Negotiate SPDMversion for connection.
 * req_ver_set is the local version set of requester, res_ver_set is the version set of responder.
 *
 * @param  common_version             A pointer to store the common version.
 * @param  req_ver_set                A pointer to the requester version set.
 * @param  req_ver_num                Version number of requester.
 * @param  res_ver_set                A pointer to the responder version set.
 * @param  res_ver_num                Version number of responder.
 *
 * @retval true                       Negotiation successfully, connect version be saved to common_version.
 * @retval false                      Negotiation failed.
 */
bool libspdm_negotiate_connection_version(spdm_version_number_t *common_version,
                                          spdm_version_number_t *req_ver_set,
                                          size_t req_ver_num,
                                          const spdm_version_number_t *res_ver_set,
                                          size_t res_ver_num);

/**
 * Acquire a device sender buffer for transport layer message.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  max_msg_size                  size in bytes of the maximum size of sender buffer.
 * @param  msg_buf_ptr                   A pointer to a sender buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The sender buffer is acquired.
 **/
libspdm_return_t libspdm_acquire_sender_buffer (
    libspdm_context_t *spdm_context, size_t *max_msg_size, void **msg_buf_ptr);

/**
 * Release a device sender buffer for transport layer message.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 **/
void libspdm_release_sender_buffer (libspdm_context_t *spdm_context);

/**
 * Get the sender buffer.
 *
 * @param  spdm_context             A pointer to the SPDM context.
 * @param  sender_buffer            Buffer address of the sender buffer.
 * @param  sender_buffer_size       Size of the sender buffer.
 *
 **/
void libspdm_get_sender_buffer (
    libspdm_context_t *spdm_context,
    void **sender_buffer,
    size_t *sender_buffer_size);

/**
 * Acquire a device receiver buffer for transport layer message.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  max_msg_size                  size in bytes of the maximum size of receiver buffer.
 * @param  msg_buf_ptr                   A pointer to a receiver buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS       The receiver buffer is acquired.
 **/
libspdm_return_t libspdm_acquire_receiver_buffer (
    libspdm_context_t *spdm_context, size_t *max_msg_size, void **msg_buf_ptr);

/**
 * Release a device receiver buffer for transport layer message.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 **/
void libspdm_release_receiver_buffer (libspdm_context_t *spdm_context);

/**
 * Get the receiver buffer.
 *
 * @param  spdm_context             A pointer to the SPDM context.
 * @param  receiver_buffer            Buffer address of the receiver buffer.
 * @param  receiver_buffer_size       Size of the receiver buffer.
 *
 **/
void libspdm_get_receiver_buffer (
    libspdm_context_t *spdm_context,
    void **receiver_buffer,
    size_t *receiver_buffer_size);

/**
 * Get the certificate slot mask
 *
 * @param[in]   spdm_context         A pointer to the SPDM context.
 *
 * @return slot_mask                 get slot mask
 **/
uint8_t libspdm_get_cert_slot_mask (libspdm_context_t *spdm_context);

/**
 * Get the certificate slot count
 *
 * @param[in]   spdm_context         A pointer to the SPDM context.
 *
 * @return slot_count                get slot count
 **/
uint8_t libspdm_get_cert_slot_count(libspdm_context_t *spdm_context);

#if LIBSPDM_ENABLE_MSG_LOG
void libspdm_append_msg_log(libspdm_context_t *spdm_context, void *message, size_t message_size);
#endif

/**
 * Reset message A cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
void libspdm_reset_message_a(libspdm_context_t *spdm_context);

/**
 * Reset message D cache in SPDM context.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 **/
void libspdm_reset_message_d(libspdm_context_t *spdm_context);

/**
 * Reset message B cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
void libspdm_reset_message_b(libspdm_context_t *spdm_context);

/**
 * Reset message C cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
void libspdm_reset_message_c(libspdm_context_t *spdm_context);

/**
 * Reset message MutB cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
void libspdm_reset_message_mut_b(libspdm_context_t *spdm_context);

/**
 * Reset message MutC cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 **/
void libspdm_reset_message_mut_c(libspdm_context_t *spdm_context);

/**
 * Reset message M cache in SPDM context.
 * If session_info is NULL, this function will use M cache of SPDM context,
 * else will use M cache of SPDM session context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  session_info  A pointer to the SPDM session context.
 **/
void libspdm_reset_message_m(libspdm_context_t *spdm_context, void *session_info);

/**
 * Reset message K cache in SPDM context.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  spdm_session_info  A pointer to the SPDM session context.
 **/
void libspdm_reset_message_k(libspdm_context_t *spdm_context, void *spdm_session_info);

/**
 * Reset message EncapD cache in SPDM context.
 *
 * @param  spdm_session_info  A pointer to the SPDM session context.
 **/
void libspdm_reset_message_encap_d(void *spdm_session_info);

/**
 * Reset message F cache in SPDM context.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  spdm_session_info  A pointer to the SPDM session context.
 **/
void libspdm_reset_message_f(libspdm_context_t *spdm_context, void *spdm_session_info);

/**
 * Reset message E cache in SPDM context.
 * If session_info is NULL, this function will use E cache of SPDM context,
 * else will use E cache of SPDM session context.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                   A pointer to the SPDM session context.
 **/
void libspdm_reset_message_e(libspdm_context_t *spdm_context, void *session_info);

/**
 * Reset message encap E cache in SPDM context.
 * If session_info is NULL, this function will use encap E cache of SPDM context,
 * else will use encap E cache of SPDM session context.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                   A pointer to the SPDM session context.
 **/
void libspdm_reset_message_encap_e(libspdm_context_t *spdm_context, void *session_info);

/**
 * Append message A cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  message       Message buffer.
 * @param  message_size  Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_a(libspdm_context_t *spdm_context, const void *message,
                                          size_t message_size);

/**
 * Append message D cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  message       Message buffer.
 * @param  message_size  Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_d(libspdm_context_t *spdm_context, const void *message,
                                          size_t message_size);

/**
 * Append message B cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  message       Message buffer.
 * @param  message_size  Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_b(libspdm_context_t *spdm_context, const void *message,
                                          size_t message_size);

/**
 * Append message C cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  message       Message buffer.
 * @param  message_size  Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_c(libspdm_context_t *spdm_context, const void *message,
                                          size_t message_size);

/**
 * Append message MutB cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  message       Message buffer.
 * @param  message_size  Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_mut_b(libspdm_context_t *spdm_context, const void *message,
                                              size_t message_size);

/**
 * Append message MutC cache in SPDM context.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  message       Message buffer.
 * @param  message_size  Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_mut_c(libspdm_context_t *spdm_context, const void *message,
                                              size_t message_size);

/**
 * Append message M cache in SPDM context.
 * If session_info is NULL, this function will use M cache of SPDM context,
 * else will use M cache of SPDM session context.
 *
 * If the Responder cannot sign measurements then the message is not appended, as message M is only
 * used for the signature.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  session_info  A pointer to the SPDM session context.
 * @param  message       Message buffer.
 * @param  message_size  Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended, or the Responder cannot sign measurements.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_m(libspdm_context_t *spdm_context,
                                          void *session_info,
                                          const void *message, size_t message_size);

/**
 * Append message K cache in SPDM context.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  spdm_session_info  A pointer to the SPDM session context.
 * @param  is_requester       Indicate of the key generation for a requester or a responder.
 * @param  message            Message buffer.
 * @param  message_size       Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_k(libspdm_context_t *spdm_context,
                                          void *spdm_session_info,
                                          bool is_requester, const void *message,
                                          size_t message_size);

/**
 * Append message EncapD cache in SPDM context.
 *
 * @param  spdm_session_info  A pointer to the SPDM session context.
 * @param  message            Message buffer.
 * @param  message_size       Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_encap_d(void *spdm_session_info,
                                                const void *message,
                                                size_t message_size);

/**
 * Append message F cache in SPDM context.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  spdm_session_info  A pointer to the SPDM session context.
 * @param  is_requester       Indicate of the key generation for a requester or a responder.
 * @param  message            Message buffer.
 * @param  message_size       Size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_f(libspdm_context_t *spdm_context,
                                          void *spdm_session_info,
                                          bool is_requester, const void *message,
                                          size_t message_size);

/**
 * Append message E cache in SPDM context.
 * If session_info is NULL, this function will use E cache of SPDM context,
 * else will use E cache of SPDM session context.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                  A pointer to the SPDM session context.
 * @param  message                      message buffer.
 * @param  message_size                  size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_e(libspdm_context_t *spdm_context, void *session_info,
                                          const void *message, size_t message_size);

/**
 * Append message encap E cache in SPDM context.
 * If session_info is NULL, this function will use encap E cache of SPDM context,
 * else will use encap E cache of SPDM session context.
 *
 * @param  spdm_context                  A pointer to the SPDM context.
 * @param  session_info                  A pointer to the SPDM session context.
 * @param  message                      message buffer.
 * @param  message_size                  size in bytes of message buffer.
 *
 * @retval LIBSPDM_STATUS_SUCCESS      message is appended.
 * @retval LIBSPDM_STATUS_BUFFER_FULL  message is not appended because the internal cache is full.
 **/
libspdm_return_t libspdm_append_message_encap_e(libspdm_context_t *spdm_context, void *session_info,
                                                const void *message, size_t message_size);

/**
 * This function generates a session ID by concatenating req_session_id and rsp_session_id.
 *
 * @param[in]  req_session_id
 * @param[in]  rsp_session_id
 *
 * @return Session ID.
 **/
uint32_t libspdm_generate_session_id(uint16_t req_session_id, uint16_t rsp_session_id);

#if (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP)
/**
 * This function assigns a new session ID.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  session_id    The SPDM session ID.
 *
 * @return session info associated with this new session ID.
 **/
libspdm_session_info_t *libspdm_assign_session_id(libspdm_context_t *spdm_context,
                                                  uint32_t session_id,
                                                  spdm_version_number_t secured_message_version,
                                                  bool use_psk);
#endif /* (LIBSPDM_ENABLE_CAPABILITY_KEY_EX_CAP) || (LIBSPDM_ENABLE_CAPABILITY_PSK_CAP) */

/**
 * This function frees a session ID.
 *
 * @param  spdm_context  A pointer to the SPDM context.
 * @param  session_id    The SPDM session ID.
 **/
void libspdm_free_session_id(libspdm_context_t *spdm_context, uint32_t session_id);

#if LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP
/**
 * This function ends a chunk transfer and clears its buffer.
 *
 * @param  chunk_info  The chunk transfer to reset.
 **/
void libspdm_reset_chunk_info(libspdm_chunk_info_t *chunk_info);
#endif /* LIBSPDM_ENABLE_CAPABILITY_CHUNK_CAP */

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
/*
 * This function calculates current TH data with message A and message K.
 *
 * @param  spdm_context            A pointer to the SPDM context.
 * @param  spdm_session_info       A pointer to the SPDM session context.
 * @param  cert_chain_buffer       Certificate chain buffer with spdm_cert_chain_t header.
 * @param  cert_chain_buffer_size  Size in bytes of the certificate chain buffer.
 * @param  th_curr                 The managed buffer to store the TH data.
 *
 * @retval true  current TH data is calculated.
 */
bool libspdm_calculate_th_for_exchange(
    libspdm_context_t *spdm_context, void *spdm_session_info,
    const uint8_t *cert_chain_buffer, size_t cert_chain_buffer_size,
    libspdm_th_managed_buffer_t *th_curr);
#else
/*
 * This function calculates current TH hash with message A and message K.
 *
 * @param  spdm_context         A pointer to the SPDM context.
 * @param  spdm_session_info    A pointer to the SPDM session context.
 * @param  th_hash_buffer_size  Size in bytes of the th_hash_buffer
 * @param  th_hash_buffer       The buffer to store the th_hash_buffer
 *
 * @retval true  current TH hash is calculated.
 */
bool libspdm_calculate_th_hash_for_exchange(
    libspdm_context_t *spdm_context, void *spdm_session_info,
    size_t *th_hash_buffer_size, void *th_hash_buffer);

/*
 * This function calculates current TH hmac with message A and message K, with response finished_key.
 *
 * @param  spdm_context         A pointer to the SPDM context.
 * @param  spdm_session_info    A pointer to the SPDM session context.
 * @param  th_hmac_buffer_size  Size in bytes of the th_hmac_buffer
 * @param  th_hmac_buffer       The buffer to store the th_hmac_buffer
 *
 * @retval true  current TH hmac is calculated.
 */
bool libspdm_calculate_th_hmac_for_exchange_rsp(
    libspdm_context_t *spdm_context, void *spdm_session_info,
    size_t *th_hmac_buffer_size, void *th_hmac_buffer);
#endif

#if LIBSPDM_RECORD_TRANSCRIPT_DATA_SUPPORT
/*
 * This function calculates current TH data with message A, message K and message F.
 *
 * @param  spdm_context                A pointer to the SPDM context.
 * @param  spdm_session_info           A pointer to the SPDM session context.
 * @param  cert_chain_buffer           Certificate chain buffer with spdm_cert_chain_t header.
 * @param  cert_chain_buffer_size      Size in bytes of the certificate chain buffer.
 * @param  mut_cert_chain_buffer       Certificate chain buffer with spdm_cert_chain_t header in mutual authentication.
 * @param  mut_cert_chain_buffer_size  Size in bytes of the certificate chain buffer in mutual authentication.
 * @param  th_curr                     The managed buffer to store the TH data.
 *
 * @retval true  current TH data is calculated.
 */
bool libspdm_calculate_th_for_finish(libspdm_context_t *spdm_context,
                                     void *spdm_session_info,
                                     const uint8_t *cert_chain_buffer,
                                     size_t cert_chain_buffer_size,
                                     const uint8_t *mut_cert_chain_buffer,
                                     size_t mut_cert_chain_buffer_size,
                                     libspdm_th_managed_buffer_t *th_curr);
#else
/*
 * This function calculates current TH hash with message A, message K and message F.
 *
 * @param  spdm_context         A pointer to the SPDM context.
 * @param  spdm_session_info    A pointer to the SPDM session context.
 * @param  th_hash_buffer_size  Size in bytes of the th_hash_buffer
 * @param  th_hash_buffer       The buffer to store the th_hash_buffer
 *
 * @retval true  current TH hash is calculated.
 */
bool libspdm_calculate_th_hash_for_finish(libspdm_context_t *spdm_context,
                                          void *spdm_session_info,
                                          size_t *th_hash_buffer_size,
                                          void *th_hash_buffer);

/*
 * This function calculates current TH hmac with message A, message K and message F, with response finished_key.
 *
 * @param  spdm_context         A pointer to the SPDM context.
 * @param  spdm_session_info    A pointer to the SPDM session context.
 * @param  th_hmac_buffer_size  Size in bytes of the th_hmac_buffer
 * @param  th_hmac_buffer       The buffer to store the th_hmac_buffer
 *
 * @retval true  current TH hmac is calculated.
 */
bool libspdm_calculate_th_hmac_for_finish_rsp(libspdm_context_t *spdm_context,
                                              void *spdm_session_info,
                                              size_t *th_hmac_buffer_size,
                                              void *th_hmac_buffer);

/*
 * This function calculates current TH hmac with message A, message K and message F, with request finished_key.
 *
 * @param  spdm_context         A pointer to the SPDM context.
 * @param  spdm_session_info    A pointer to the SPDM session context.
 * @param  th_hmac_buffer_size  Size in bytes of the th_hmac_buffer
 * @param  th_hmac_buffer       The buffer to store the th_hmac_buffer
 *
 * @retval true  current TH hmac is calculated.
 */
bool libspdm_calculate_th_hmac_for_finish_req(libspdm_context_t *spdm_context,
                                              void *spdm_session_info,
                                              size_t *th_hmac_buffer_size,
                                              void *th_hmac_buffer);
#endif

/*
 * This function calculates th1 hash.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  spdm_session_info  A pointer to the SPDM session context.
 * @param  is_requester       Indicate of the key generation for a requester or a responder.
 * @param  th1_hash_data      Th1 hash.
 *
 * @retval true  th1 hash is calculated.
 */
bool libspdm_calculate_th1_hash(libspdm_context_t *spdm_context,
                                void *spdm_session_info,
                                bool is_requester,
                                uint8_t *th1_hash_data);

/*
 * This function calculates th2 hash.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  spdm_session_info  A pointer to the SPDM session context.
 * @param  is_requester       Indicate of the key generation for a requester or a responder.
 * @param  th2_hash_data      Th2 hash
 *
 * @retval true  th2 hash is calculated.
 */
bool libspdm_calculate_th2_hash(libspdm_context_t *spdm_context,
                                void *spdm_session_info,
                                bool is_requester,
                                uint8_t *th2_hash_data);

/**
 * Determine if bitmask has at most one bit set.
 *
 * @param mask  The bitmask to be tested.
 *
 * @retval true   At most one bit is set.
 * @retval false  More than one bit is set.
 */
static inline bool libspdm_onehot0(uint32_t mask)
{
    return !mask || !(mask & (mask - 1));
}

static inline uint64_t libspdm_byte_swap_64(uint64_t value)
{
    return (((value & 0x00000000000000ff) << 56) |
            ((value & 0x000000000000ff00) << 40) |
            ((value & 0x0000000000ff0000) << 24) |
            ((value & 0x00000000ff000000) << 8) |
            ((value & 0x000000ff00000000) >> 8) |
            ((value & 0x0000ff0000000000) >> 24) |
            ((value & 0x00ff000000000000) >> 40) |
            ((value & 0xff00000000000000) >> 56));
}

static inline uint32_t libspdm_byte_swap_32(uint32_t value)
{
    return ((value & 0x000000FF) << 24) |
           ((value & 0x0000FF00) << 8)  |
           ((value & 0x00FF0000) >> 8)  |
           ((value & 0xFF000000) >> 24);
}

static inline uint16_t libspdm_byte_swap_16(uint16_t value)
{
    return ((value & 0x00FF) << 8) |
           ((value & 0xFF00) >> 8);
}

/**
 * Return capability flags that are masked by the negotiated SPDM version.
 *
 * @param  spdm_context      A pointer to the SPDM context.
 * @param  is_request_flags  If true then flags are from a request message or Requester.
 *                           If false then flags are from a response message or Responder.
 * @param  flags             A bitmask of capability flags.
 *
 * @return The masked capability flags.
 */
uint32_t libspdm_mask_capability_flags(libspdm_context_t *spdm_context,
                                       bool is_request_flags, uint32_t flags);

/**
 * Return capability extended flags that are masked by the negotiated SPDM version.
 *
 * @param  spdm_context      A pointer to the SPDM context.
 * @param  is_request_flags  If true then flags are from a request message or Requester.
 *                           If false then flags are from a response message or Responder.
 * @param  ext_flags         A bitmask of capability extended flags.
 *
 * @return The masked capability extended flags.
 */
uint16_t libspdm_mask_capability_ext_flags(libspdm_context_t *spdm_context,
                                           bool is_request_flags, uint16_t ext_flags);

/**
 * Return BaseHashAlgo that is masked by the negotiated SPDM version.
 *
 * @param  spdm_context    A pointer to the SPDM context.
 * @param  base_hash_algo  Unmasked BaseHashAlgo.
 *
 * @return The masked BaseHashAlgo.
 */
uint32_t libspdm_mask_base_hash_algo(libspdm_context_t *spdm_context, uint32_t base_hash_algo);

/**
 * Return MeasurementHashAlgo that is masked by the negotiated SPDM version.
 *
 * @param  spdm_context           A pointer to the SPDM context.
 * @param  measurement_hash_algo  Unmasked MeasurementHashAlgo.
 *
 * @return The masked MeasurementHashAlgo.
 */
uint32_t libspdm_mask_measurement_hash_algo(libspdm_context_t *spdm_context,
                                            uint32_t measurement_hash_algo);

/**
 * Return MeasurementSpecification that is masked by the negotiated SPDM version.
 *
 * @param  measurement_specification  Unmasked MeasurementSpecification.
 *
 * @return The masked MeasurementSpecification.
 */
uint8_t libspdm_mask_measurement_specification(uint8_t measurement_specification);

/**
 * Return MELspecification that is masked by the negotiated SPDM version.
 *
 * @param  spdm_context       A pointer to the SPDM context.
 * @param  mel_specification  Unmasked MELspecification.
 *
 * @return The masked MELspecification.
 */
uint8_t libspdm_mask_mel_specification(libspdm_context_t *spdm_context, uint8_t mel_specification);

/**
 * Return BaseAsymAlgo that is masked by the negotiated SPDM version.
 *
 * @param  spdm_context    A pointer to the SPDM context.
 * @param  base_asym_algo  Unmasked BaseAsymAlgo.
 *
 * @return The masked BaseAsymAlgo.
 */
uint32_t libspdm_mask_base_asym_algo(libspdm_context_t *spdm_context, uint32_t base_asym_algo);

/**
 * Returns the AlgSupported of an AlgStruct that is masked by the negotiated SPDM version.
 *
 * @param  spdm_context   A pointer to the SPDM context.
 * @param  alg_type       AlgType of the AlgStruct.
 * @param  alg_supported  Unmasked AlgSupported.
 *
 * @return The masked AlgSupported.
 */
uint16_t libspdm_mask_alg_supported(libspdm_context_t *spdm_context, uint8_t alg_type,
                                    uint16_t alg_supported);

/**
 * Check if the combination of SVH ID and VendorIDLen are legal.
 *
 * @param  id             Registry or standards body identifier (SPDM_REGISTRY_ID_*).
 *                        Its size is two bytes due to the vendor-defined messages.
 * @param  vendor_id_len  Length, in bytes, of the VendorID field.
 * @retval true  The ID and VendorIDLen are legal.
 * @retval false The ID and VendorIDLen are illegal.
 */
bool libspdm_validate_svh_vendor_id_len(uint16_t id, uint8_t vendor_id_len);

/**
 * Map slot ID to key pair ID.
 *
 * @param  spdm_context   A pointer to the SPDM context.
 * @param  slot_id        The slot ID.
 * @param  is_requester   Indicate of the key generation for a requester or a responder.
 *
 * @return key pair ID.
 */
uint8_t libspdm_slot_id_to_key_pair_id (
    void *spdm_context,
    uint8_t slot_id,
    bool is_requester);

#if LIBSPDM_EVENT_RECIPIENT_SUPPORT
/**
 * Check if the combination of DMTF EventTypeId and EventDetailLen is legal in a SEND_EVENT message.
 *
 * @param  spdm_version      Negotiated SPDM version of the connection.
 * @param  event_type_id     Value of the DMTF EventTypeId.
 * @param  event_detail_len  Size, in bytes, of EventDetail.
 *
 * @retval true  The EventTypeId and EventDetailLen are legal.
 * @retval false The EventTypeId and EventDetailLen are illegal.
 */
bool libspdm_validate_dmtf_event_type(uint8_t spdm_version, uint16_t event_type_id,
                                      uint16_t event_detail_len);

/**
 * Given a list of events, finds the event identified by the target EventInstanceID.
 *
 * @param  events_list_start         Pointer to list of events.
 * @param  event_count               Number of events in the list.
 * @param  target_event_instance_id  EventInstanceID to be found.
 *
 * @retval  NULL     Could not find the EventInstanceID.
 * @retval  non-NULL Pointer to the event corresponding to the target EventInstanceID
 */
const void *libspdm_find_event_instance_id(const void *events_list_start, uint32_t event_count,
                                           uint32_t target_event_instance_id);
/**
 * Parses and sends an event to the Integrator. This function shall not be called if the Integrator
 * has not registered an event handler via libspdm_register_event_callback.
 *
 * @param  context          A pointer to the SPDM context.
 * @param  session_id       Secure session identifier.
 * @param  event_data       A pointer to the event to be parsed and sent to Integrator.
 * @param  next_event_data  On output, returns a pointer to the next event in event_data.
 *
 * @retval  true   The event was successfully parsed and sent to the Integrator.
 * @retval  false  Unable to parse the event or the Integrator returned an error for the event.
 */
bool libspdm_parse_and_send_event(libspdm_context_t *context, uint32_t session_id,
                                  const void *event_data, const void **next_event_data);
#endif /* LIBSPDM_EVENT_RECIPIENT_SUPPORT */

/**
 * Given a buffer that spans from ptr to end_ptr, check if ptr + increment is within the buffer.
 *
 * @retval true  There is enough space in the buffer.
 * @retval false There is not enough space in the buffer.
 */
bool libspdm_check_for_space(const uint8_t *ptr, const uint8_t *end_ptr, size_t increment);

#endif /* SPDM_COMMON_LIB_INTERNAL_H */
