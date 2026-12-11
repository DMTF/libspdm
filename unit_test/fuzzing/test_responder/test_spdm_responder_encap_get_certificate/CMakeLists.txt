cmake_minimum_required(VERSION 3.16)

add_executable(test_spdm_responder_encap_get_certificate)

target_include_directories(test_spdm_responder_encap_get_certificate
    PRIVATE
        ${LIBSPDM_DIR}/unit_test/include
        ${LIBSPDM_DIR}/unit_test/fuzzing/spdm_unit_fuzzing_common
)

target_sources(test_spdm_responder_encap_get_certificate
    PRIVATE
        encap_get_certificate.c
        ${PROJECT_SOURCE_DIR}/unit_test/fuzzing/spdm_unit_fuzzing_common/common.c
        ${PROJECT_SOURCE_DIR}/unit_test/fuzzing/spdm_unit_fuzzing_common/toolchain_harness.c
        ${PROJECT_SOURCE_DIR}/unit_test/fuzzing/spdm_unit_fuzzing_common/algo.c
)

target_link_libraries(test_spdm_responder_encap_get_certificate
    PRIVATE
        memlib
        debuglib
        spdm_responder_lib
        spdm_common_lib
        ${CRYPTO_LIB_PATHS}
        rnglib
        cryptlib_${CRYPTO}
        malloclib
        spdm_crypt_lib
        spdm_crypt_ext_lib
        spdm_secured_message_lib
        spdm_transport_test_lib
        spdm_device_secret_lib_${DEVICE}
        cmockalib
        platform_lib_null
)
