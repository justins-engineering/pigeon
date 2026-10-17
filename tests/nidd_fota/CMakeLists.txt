cmake_minimum_required(VERSION 3.20.0)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# As tests/nidd_log: the module for its include path, the sources under test compiled straight
# into the app. pigeon_nidd.c needs the nRF91 modem, so the pure parts of a NIDD firmware pull
# are tested here instead.
list(APPEND ZEPHYR_EXTRA_MODULES ${CMAKE_CURRENT_SOURCE_DIR}/../..)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pigeon_nidd_fota_test)

target_sources(app PRIVATE
  src/main.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../../src/pigeon_cobs.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../../src/pigeon_nidd_fota.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../../src/pigeon_fota_resume.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../../src/pigeon_fota_attempts.c
)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../src)

# As tests/fota_attempts: the gate itself, with the budget a NIDD build ships, reaches the app
# target alone, since a NIDD build's CONFIG_PIGEON_FOTA needs the nRF91 modem.
target_compile_definitions(app PRIVATE
  CONFIG_PIGEON_FOTA_ATTEMPT_BUDGET=1
  CONFIG_PIGEON_FOTA_MAX_ATTEMPTS_PER_VERSION=3
)
