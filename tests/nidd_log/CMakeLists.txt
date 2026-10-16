cmake_minimum_required(VERSION 3.20.0)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# As tests/telemetry_batch: the module for its include path, the sources under test compiled
# straight into the app. pigeon_nidd.c needs the nRF91 modem, so the pure parts of its LOG frame
# are tested here instead.
list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pigeon_nidd_log_test)

target_sources(app PRIVATE
  src/main.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../../src/pigeon_cobs.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../../src/pigeon_log_records.c
)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../src)
