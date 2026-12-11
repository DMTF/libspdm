cmake_minimum_required(VERSION 3.16)

add_executable(test_spdm_tpm)

target_include_directories(test_spdm_tpm
    PRIVATE
        ${LIBSPDM_DIR}/unit_test/include
        ${CMAKE_BINARY_DIR}/os_stub/spdm_device_secret_lib_tpm
        ${LIBSPDM_DIR}/unit_test/spdm_unit_test_common
)

target_sources(test_spdm_tpm
    PRIVATE
        test_spdm_tpm.c
        ${LIBSPDM_DIR}/unit_test/spdm_unit_test_common/support.c
        ${LIBSPDM_DIR}/unit_test/spdm_unit_test_common/algo.c
)

target_link_libraries(test_spdm_tpm
    PRIVATE
        memlib
        debuglib
        spdm_crypt_lib
        cryptlib_${CRYPTO}
        malloclib
        cmockalib
        spdm_device_secret_lib_tpm
        spdm_crypt_ext_lib
        spdm_common_lib
        spdm_secured_message_lib
)

