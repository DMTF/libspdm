cmake_minimum_required(VERSION 3.16)

add_library(spdm_device_secret_lib_null STATIC "")

target_include_directories(spdm_device_secret_lib_null
    PRIVATE
        ${LIBSPDM_DIR}/include
)

target_sources(spdm_device_secret_lib_null
    PRIVATE
        lib.c
)