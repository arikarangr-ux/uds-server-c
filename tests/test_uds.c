/**
 * @file test_uds.c
 * @brief Host unit tests for the UDS server. No framework needed: build and run.
 */
#include "uds.h"

#include <stdio.h>
#include <string.h>

static int tests_run;
static int tests_failed;

#define CHECK(cond)                                                          \
    do {                                                                     \
        tests_run++;                                                         \
        if (!(cond)) {                                                       \
            tests_failed++;                                                  \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
        }                                                                    \
    } while (0)

/* ---- Fixtures ----------------------------------------------------------- */

/* String literal includes a NUL; the DID length below excludes it. */
static uint8_t vin[]        = "WDB0000000TEST001";
#define VIN_LEN             (sizeof(vin) - 1u)
static uint8_t sw_version[] = {0x02, 0x05, 0x01};
static uint8_t config[2]    = {0x00, 0x00};

static const uds_did_t dids[] = {
    {0xF190, vin,        VIN_LEN,            false},
    {0xF195, sw_version, sizeof(sw_version), false},
    {0x0100, config,     sizeof(config),     true},
};

static int     reset_count;
static uint8_t last_reset_type;

static uint32_t test_seed(void)            { return 0x12345678u; }
static uint32_t test_key(uint32_t seed)    { return (seed ^ 0xA5A5A5A5u) + 0x1111u; }
static void     test_reset(uint8_t type)   { reset_count++; last_reset_type = type; }

static const uds_hooks_t hooks = {test_seed, test_key, test_reset};

static uds_server_t srv;
static uint8_t      rsp[64];

static size_t send(const uint8_t *req, size_t len)
{
    memset(rsp, 0, sizeof(rsp));
    return uds_process(&srv, req, len, rsp, sizeof(rsp));
}

static void setup(void)
{
    uds_init(&srv, dids, sizeof(dids) / sizeof(dids[0]), &hooks);
    memset(config, 0, sizeof(config));
    reset_count = 0;
}

static void unlock(void)
{
    const uint8_t ext[]  = {0x10, 0x03};
    const uint8_t seed[] = {0x27, 0x01};
    send(ext, sizeof(ext));
    send(seed, sizeof(seed));
    uint32_t key = test_key(0x12345678u);
    const uint8_t key_req[] = {0x27, 0x02, (uint8_t)(key >> 24), (uint8_t)(key >> 16),
                               (uint8_t)(key >> 8), (uint8_t)key};
    send(key_req, sizeof(key_req));
}

/* ---- Tests -------------------------------------------------------------- */

static void test_unknown_service_returns_nrc_11(void)
{
    setup();
    const uint8_t req[] = {0x85, 0x01};
    size_t n = send(req, sizeof(req));
    CHECK(n == 3);
    CHECK(rsp[0] == 0x7F && rsp[1] == 0x85 && rsp[2] == 0x11);
}

static void test_session_control_extended(void)
{
    setup();
    const uint8_t req[] = {0x10, 0x03};
    size_t n = send(req, sizeof(req));
    CHECK(n == 6);
    CHECK(rsp[0] == 0x50 && rsp[1] == 0x03);
    CHECK(srv.session == UDS_SESSION_EXTENDED);
}

static void test_programming_session_requires_extended(void)
{
    setup();
    const uint8_t req[] = {0x10, 0x02};
    send(req, sizeof(req));
    CHECK(rsp[0] == 0x7F && rsp[2] == 0x22);
    CHECK(srv.session == UDS_SESSION_DEFAULT);
}

static void test_session_suppress_positive_response(void)
{
    setup();
    const uint8_t req[] = {0x10, 0x83};
    CHECK(send(req, sizeof(req)) == 0);
    CHECK(srv.session == UDS_SESSION_EXTENDED);
}

static void test_read_vin(void)
{
    setup();
    const uint8_t req[] = {0x22, 0xF1, 0x90};
    size_t n = send(req, sizeof(req));
    CHECK(n == 3 + 17);
    CHECK(rsp[0] == 0x62 && rsp[1] == 0xF1 && rsp[2] == 0x90);
    CHECK(memcmp(&rsp[3], vin, 17) == 0);
}

static void test_read_multiple_dids(void)
{
    setup();
    const uint8_t req[] = {0x22, 0xF1, 0x95, 0x01, 0x00};
    size_t n = send(req, sizeof(req));
    CHECK(n == 1 + (2 + 3) + (2 + 2));
    CHECK(rsp[3] == 0x02 && rsp[4] == 0x05 && rsp[5] == 0x01);
}

static void test_read_unknown_did_returns_nrc_31(void)
{
    setup();
    const uint8_t req[] = {0x22, 0xDE, 0xAD};
    send(req, sizeof(req));
    CHECK(rsp[0] == 0x7F && rsp[2] == 0x31);
}

static void test_read_odd_length_returns_nrc_13(void)
{
    setup();
    const uint8_t req[] = {0x22, 0xF1};
    send(req, sizeof(req));
    CHECK(rsp[2] == 0x13);
}

static void test_security_access_not_in_default_session(void)
{
    setup();
    const uint8_t req[] = {0x27, 0x01};
    send(req, sizeof(req));
    CHECK(rsp[0] == 0x7F && rsp[2] == 0x7F);
}

static void test_security_access_unlock(void)
{
    setup();
    unlock();
    CHECK(rsp[0] == 0x67 && rsp[1] == 0x02);
    CHECK(srv.unlocked);
}

static void test_send_key_without_seed_is_sequence_error(void)
{
    setup();
    const uint8_t ext[] = {0x10, 0x03};
    send(ext, sizeof(ext));
    const uint8_t req[] = {0x27, 0x02, 0, 0, 0, 0};
    send(req, sizeof(req));
    CHECK(rsp[2] == 0x24);
}

static void test_wrong_key_lockout_after_three_attempts(void)
{
    setup();
    const uint8_t ext[]  = {0x10, 0x03};
    const uint8_t seed[] = {0x27, 0x01};
    const uint8_t bad[]  = {0x27, 0x02, 0xDE, 0xAD, 0xBE, 0xEF};
    send(ext, sizeof(ext));

    send(seed, sizeof(seed)); send(bad, sizeof(bad));
    CHECK(rsp[2] == 0x35);
    send(seed, sizeof(seed)); send(bad, sizeof(bad));
    CHECK(rsp[2] == 0x35);
    send(seed, sizeof(seed)); send(bad, sizeof(bad));
    CHECK(rsp[2] == 0x36);

    /* Penalty delay active: requestSeed rejected. */
    send(seed, sizeof(seed));
    CHECK(rsp[2] == 0x37);

    /* Keep session alive while the delay runs out. */
    const uint8_t tp[] = {0x3E, 0x80};
    for (int i = 0; i < 10; i++) {
        send(tp, sizeof(tp));
        uds_tick(&srv, 1000);
    }
    send(seed, sizeof(seed));
    CHECK(rsp[0] == 0x67);
}

static void test_write_did_requires_unlock(void)
{
    setup();
    const uint8_t ext[] = {0x10, 0x03};
    send(ext, sizeof(ext));
    const uint8_t req[] = {0x2E, 0x01, 0x00, 0xAB, 0xCD};
    send(req, sizeof(req));
    CHECK(rsp[2] == 0x33);
}

static void test_write_did_after_unlock(void)
{
    setup();
    unlock();
    const uint8_t req[] = {0x2E, 0x01, 0x00, 0xAB, 0xCD};
    size_t n = send(req, sizeof(req));
    CHECK(n == 3 && rsp[0] == 0x6E);
    CHECK(config[0] == 0xAB && config[1] == 0xCD);
}

static void test_write_read_only_did_rejected(void)
{
    setup();
    unlock();
    const uint8_t req[] = {0x2E, 0xF1, 0x95, 0x01, 0x02, 0x03};
    send(req, sizeof(req));
    CHECK(rsp[2] == 0x31);
}

static void test_s3_timeout_returns_to_default_and_locks(void)
{
    setup();
    unlock();
    CHECK(srv.unlocked);
    uds_tick(&srv, UDS_S3_SERVER_TIMEOUT_MS);
    CHECK(srv.session == UDS_SESSION_DEFAULT);
    CHECK(!srv.unlocked);
}

static void test_tester_present_keeps_session(void)
{
    setup();
    const uint8_t ext[] = {0x10, 0x03};
    const uint8_t tp[]  = {0x3E, 0x80};
    send(ext, sizeof(ext));
    for (int i = 0; i < 5; i++) {
        uds_tick(&srv, 2000);
        CHECK(send(tp, sizeof(tp)) == 0); /* suppressed */
    }
    CHECK(srv.session == UDS_SESSION_EXTENDED);
}

static void test_ecu_reset_calls_hook(void)
{
    setup();
    unlock();
    const uint8_t req[] = {0x11, 0x01};
    size_t n = send(req, sizeof(req));
    CHECK(n == 2 && rsp[0] == 0x51);
    CHECK(reset_count == 1 && last_reset_type == 0x01);
    CHECK(srv.session == UDS_SESSION_DEFAULT && !srv.unlocked);
}

int main(void)
{
    test_unknown_service_returns_nrc_11();
    test_session_control_extended();
    test_programming_session_requires_extended();
    test_session_suppress_positive_response();
    test_read_vin();
    test_read_multiple_dids();
    test_read_unknown_did_returns_nrc_31();
    test_read_odd_length_returns_nrc_13();
    test_security_access_not_in_default_session();
    test_security_access_unlock();
    test_send_key_without_seed_is_sequence_error();
    test_wrong_key_lockout_after_three_attempts();
    test_write_did_requires_unlock();
    test_write_did_after_unlock();
    test_write_read_only_did_rejected();
    test_s3_timeout_returns_to_default_and_locks();
    test_tester_present_keeps_session();
    test_ecu_reset_calls_hook();

    printf("%d checks, %d failed\n", tests_run, tests_failed);
    return tests_failed == 0 ? 0 : 1;
}
