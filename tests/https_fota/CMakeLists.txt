cmake_minimum_required(VERSION 3.20.0)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pigeon_https_fota_test)

# coap_fota's host and image cases, built against the HTTPS connector: the kept image connection
# lives in pigeon_https.c whichever connector carries the shadow.
target_sources(app PRIVATE ../coap_fota/src/main.c src/endpoint_scheme.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../src)
