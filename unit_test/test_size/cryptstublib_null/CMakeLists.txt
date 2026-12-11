cmake_minimum_required(VERSION 3.16)

add_library(cryptstublib_null STATIC "")

target_sources(cryptstublib_null
    PRIVATE
        rand_null.c
)