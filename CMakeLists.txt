# Guard clause ensuring this is handled via a Zephyr project build pass
if(NOT ZEPHYR_BASE)
  message(FATAL_ERROR "Zephyr base environment not found. This module must be built within a Zephyr app context.")
endif()

zephyr_library_named(pigeon)

# Public include directory path allows users to simply call #include <pigeon.h>
# Must be zephyr_include_directories (global/INTERFACE), not the _library_
# variant, which only adds PRIVATE to this library's own sources — consumers
# like an app's main.c would still fail to find the header otherwise.
zephyr_include_directories(include)

# Bind the underlying core implementation sources
zephyr_library_sources(src/pigeon_core.c)

# Unconditional since the telemetry POST reads Retry-After on every build, not
# just FOTA ones: a 429 from the free-tier allowance fuse is something any
# device can meet, and answering it with a bare -EIO is what made a paced
# request indistinguishable from a broken one. One pure parse function.
zephyr_library_sources(src/pigeon_http_status.c)

# Every reboot in the library and in the samples goes through this, whatever
# else is configured. Gated on the library itself, unlike the two above:
# REBOOT is selected from PIGEON, so compiling this with the library off
# would leave a call to sys_reboot() that nothing defines, resolved only by
# the linker happening to discard the whole function as unreachable.
zephyr_library_sources_ifdef(CONFIG_PIGEON src/pigeon_reboot.c)

# Conditionally compile modules based on structural Kconfig choices
zephyr_library_sources_ifdef(CONFIG_PIGEON_CONNECTOR_COAP  src/pigeon_coap.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_COAP_TRANSPORT_TCP src/pigeon_coap_tcp.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_COAP_TRANSPORT_UDP src/pigeon_coap_udp.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_COAP_TRANSPORT_UDP src/pigeon_coap_udp_match.c)
# pigeon_https.c is two things: the HTTPS connector, and the FOTA image
# fetch. A firmware image stays on HTTPS on the MQTT and CoAP connectors (it
# runs to megabytes and the device route already serves it Range-chunked), and
# so may a NIDD build, so those compile this file for its second half only --
# the connector hooks inside it are #ifdef'd out there, since the other
# connector defines those same symbols. A NIDD build pulling in frames defines
# the fetch itself, in pigeon_nidd.c.
if(CONFIG_PIGEON_CONNECTOR_HTTPS OR (CONFIG_PIGEON_CONNECTOR_MQTT AND CONFIG_PIGEON_FOTA) OR
   (CONFIG_PIGEON_CONNECTOR_COAP AND CONFIG_PIGEON_FOTA) OR CONFIG_PIGEON_FOTA_TRANSPORT_HTTPS)
  zephyr_library_sources(src/pigeon_https.c)
endif()
# The shadow document every connector but NIDD receives as JSON.
if(CONFIG_PIGEON_CONNECTOR_HTTPS OR CONFIG_PIGEON_CONNECTOR_COAP OR CONFIG_PIGEON_CONNECTOR_MQTT)
  zephyr_library_sources(src/pigeon_shadow_wire.c)
endif()
zephyr_library_sources_ifdef(CONFIG_PIGEON_CONNECTOR_MQTT  src/pigeon_mqtt.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_CONNECTOR_MQTT  src/pigeon_mqtt_policy.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_CONNECTOR_NIDD  src/pigeon_nidd.c)

# TLS-PSK credential registration, shared by every connector that
# authenticates with a pre-shared key rather than a certificate -- the CoAP
# transports and the MQTT connector's PSK sessions. One copy, because the
# modem-store branch inside it is the part least worth duplicating.
if(CONFIG_PIGEON_CONNECTOR_COAP OR CONFIG_PIGEON_CONNECTOR_MQTT)
  zephyr_library_sources(src/pigeon_psk.c)
endif()
zephyr_library_sources_ifdef(CONFIG_PIGEON_LOG_UPLOAD      src/pigeon_log_backend.c)
if(CONFIG_PIGEON_LOG_UPLOAD AND CONFIG_PIGEON_CONNECTOR_NIDD)
  zephyr_library_sources(src/pigeon_log_records.c)
endif()
if(CONFIG_PIGEON_CONNECTOR_NIDD AND (CONFIG_PIGEON_LOG_UPLOAD OR CONFIG_PIGEON_FOTA_TRANSPORT_NIDD))
  zephyr_library_sources(src/pigeon_cobs.c)
endif()
zephyr_library_sources_ifdef(CONFIG_PIGEON_FOTA_TRANSPORT_NIDD src/pigeon_nidd_fota.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_FOTA            src/pigeon_fota.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_TELEMETRY_BATCH src/pigeon_telemetry_batch.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_FOTA_RESUME     src/pigeon_fota_resume.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_FOTA_ATTEMPT_BUDGET src/pigeon_fota_attempts.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_TOKEN_ROTATION  src/pigeon_token.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_WS              src/pigeon_ws.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_SHELL           src/pigeon_shell.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_WATCHDOG        src/pigeon_watchdog.c)
zephyr_library_sources_ifdef(CONFIG_PIGEON_REBOOT_ON_FATAL  src/pigeon_fatal.c)
