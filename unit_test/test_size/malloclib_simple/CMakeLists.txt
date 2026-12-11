cmake_minimum_required(VERSION 3.16)

add_library(malloclib_simple STATIC "")

target_sources(malloclib_simple
    PRIVATE
        malloclib.c
)
