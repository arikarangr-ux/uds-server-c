/**
 * @file demo.c
 * @brief Walks through a typical tester session against the UDS server
 *        and prints each request/response as hex, like a CANoe trace.
 */
#include "uds.h"

#include <stdio.h>

static uint8_t vin[]   = "WDB0000000DEMO001"; /* 17 chars + NUL */
static uint8_t odo[4]  = {0x00, 0x01, 0xE2, 0x40}; /* 123456 km */

static const uds_did_t dids[] = {
    {0xF190, vin, sizeof(vin) - 1u, false},
    {0x0200, odo, sizeof(odo), true},
};

static uint32_t demo_seed(void)         { return 0xC0FFEE42u; }
static uint32_t demo_key(uint32_t seed) { return (seed ^ 0xA5A5A5A5u) + 0x1111u; }

static const uds_hooks_t hooks = {demo_seed, demo_key, NULL};

static void exchange(uds_server_t *srv, const char *label,
                     const uint8_t *req, size_t len)
{
    uint8_t rsp[64];
    size_t n = uds_process(srv, req, len, rsp, sizeof(rsp));

    printf("%-28s Tx:", label);
    for (size_t i = 0; i < len; i++) printf(" %02X", req[i]);
    printf("\n%-28s Rx:", "");
    if (n == 0) printf(" (suppressed)");
    for (size_t i = 0; i < n; i++) printf(" %02X", rsp[i]);
    printf("\n");
}

int main(void)
{
    uds_server_t srv;
    uds_init(&srv, dids, 2, &hooks);

    const uint8_t read_vin[]   = {0x22, 0xF1, 0x90};
    const uint8_t extended[]   = {0x10, 0x03};
    const uint8_t write_odo[]  = {0x2E, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00};
    const uint8_t req_seed[]   = {0x27, 0x01};
    uint32_t key = demo_key(demo_seed());
    const uint8_t send_key[]   = {0x27, 0x02, (uint8_t)(key >> 24), (uint8_t)(key >> 16),
                                  (uint8_t)(key >> 8), (uint8_t)key};
    const uint8_t read_odo[]   = {0x22, 0x02, 0x00};
    const uint8_t tester[]     = {0x3E, 0x80};

    exchange(&srv, "ReadDID VIN (F190)",           read_vin,  sizeof(read_vin));
    exchange(&srv, "Session -> extended",          extended,  sizeof(extended));
    exchange(&srv, "WriteDID odo (locked)",        write_odo, sizeof(write_odo));
    exchange(&srv, "SecurityAccess requestSeed",   req_seed,  sizeof(req_seed));
    exchange(&srv, "SecurityAccess sendKey",       send_key,  sizeof(send_key));
    exchange(&srv, "WriteDID odo (unlocked)",      write_odo, sizeof(write_odo));
    exchange(&srv, "ReadDID odo (0200)",           read_odo,  sizeof(read_odo));
    exchange(&srv, "TesterPresent (suppressed)",   tester,    sizeof(tester));
    return 0;
}
