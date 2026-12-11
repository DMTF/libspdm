cmake_minimum_required(VERSION 3.16)

add_library(malloclib_null STATIC "")

target_sources(malloclib_null
    PRIVATE
        malloclib.c
)
