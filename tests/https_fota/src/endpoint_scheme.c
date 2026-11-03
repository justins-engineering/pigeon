#include <errno.h>
#include <zephyr/ztest.h>

#include "pigeon_internal.h"

/* An endpoint minted for another connector would dial 443 and fail as an unreachable host, so the
 * HTTPS connector refuses any scheme but https:// before it connects. */

#define PATH "://example.invalid/device/pigeons/1"

ZTEST_SUITE(https_endpoint_scheme, NULL, NULL, NULL, NULL, NULL);

ZTEST(https_endpoint_scheme, test_coaps_is_refused) {
  zassert_equal(pigeon_https_check_scheme("coaps" PATH), -EINVAL);
}

ZTEST(https_endpoint_scheme, test_coap_is_refused) {
  zassert_equal(pigeon_https_check_scheme("coap" PATH), -EINVAL);
}

ZTEST(https_endpoint_scheme, test_http_is_refused) {
  zassert_equal(pigeon_https_check_scheme("http" PATH), -EINVAL);
}

ZTEST(https_endpoint_scheme, test_missing_scheme_is_refused) {
  zassert_equal(pigeon_https_check_scheme("example.invalid/device/pigeons/1"), -EINVAL);
}

ZTEST(https_endpoint_scheme, test_scheme_case_must_match) {
  zassert_equal(pigeon_https_check_scheme("HTTPS" PATH), -EINVAL);
}

ZTEST(https_endpoint_scheme, test_https_is_accepted) {
  zassert_ok(pigeon_https_check_scheme("https" PATH));
}

/* Only the scheme is judged, so a port, a bare host or a "://" later in the path cannot trip it. */
ZTEST(https_endpoint_scheme, test_https_with_port_is_accepted) {
  zassert_ok(pigeon_https_check_scheme("https://example.invalid:8443/device/pigeons/1"));
}

ZTEST(https_endpoint_scheme, test_https_host_only_is_accepted) {
  zassert_ok(pigeon_https_check_scheme("https://example.invalid"));
}

ZTEST(https_endpoint_scheme, test_https_with_scheme_in_path_is_accepted) {
  zassert_ok(pigeon_https_check_scheme("https://example.invalid/a?next=coaps://b"));
}

ZTEST(https_endpoint_scheme, test_scheme_prefix_is_refused) {
  zassert_equal(pigeon_https_check_scheme("httpsx" PATH), -EINVAL);
}

/* The endpoint the https_fota suite's pigeon_init() accepts. */
ZTEST(https_endpoint_scheme, test_configured_endpoint_is_accepted) {
  zassert_ok(pigeon_https_check_scheme(CONFIG_PIGEON_ENDPOINT));
}
