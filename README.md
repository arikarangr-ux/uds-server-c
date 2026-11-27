# uds-server-c

![CI](https://github.com/arikarangr-ux/uds-server-c/actions/workflows/ci.yml/badge.svg)

A small, dependency-free **UDS (ISO 14229-1) diagnostic server** in C99, written the way ECU diagnostic stacks are: static memory, no OS calls, transport-agnostic, unit tested on the host.

You feed it a complete request PDU (already reassembled by ISO-TP / DoIP) and it builds the response, including the right negative response codes.

## Supported services

| SID | Service | Notes |
|---|---|---|
| `0x10` | DiagnosticSessionControl | Default / Extended / Programming (Programming only from Extended), returns P2/P2* timing |
| `0x11` | ECUReset | hardReset, softReset; application hook called |
| `0x22` | ReadDataByIdentifier | Multiple DIDs per request |
| `0x2E` | WriteDataByIdentifier | Non-default session + SecurityAccess required, per-DID write flag |
| `0x27` | SecurityAccess | Seed/key level 1, attempt counter, penalty delay (NRC 0x36 / 0x37) |
| `0x3E` | TesterPresent | Keeps non-default sessions alive |

Also handles: `suppressPosRspMsgIndicationBit`, the **S3 server timeout** (drops back to the default session and re-locks), and NRCs `0x11 0x12 0x13 0x22 0x24 0x31 0x33 0x35 0x36 0x37 0x7F`.

## Example trace

`make demo` runs a tester session against the server:

```text
ReadDID VIN (F190)           Tx: 22 F1 90
                             Rx: 62 F1 90 57 44 42 30 30 30 30 30 30 30 44 45 4D 4F 30 30 31
Session -> extended          Tx: 10 03
                             Rx: 50 03 00 32 01 F4
WriteDID odo (locked)        Tx: 2E 02 00 00 00 00 00
                             Rx: 7F 2E 33
SecurityAccess requestSeed   Tx: 27 01
                             Rx: 67 01 C0 FF EE 42
SecurityAccess sendKey       Tx: 27 02 65 5A 5C F8
                             Rx: 67 02
WriteDID odo (unlocked)      Tx: 2E 02 00 00 00 00 00
                             Rx: 6E 02 00
TesterPresent (suppressed)   Tx: 3E 80
                             Rx: (suppressed)
```

## Usage

```c
#include "uds.h"

static uint8_t vin[] = "WDB0000000TEST001";   /* 17 chars + NUL */
static const uds_did_t dids[] = {
    {0xF190, vin, sizeof(vin) - 1u, false},
};

static uint32_t get_seed(void)        { return trng_read(); }
static uint32_t compute_key(uint32_t s) { return oem_key_algorithm(s); }

static const uds_hooks_t hooks = {get_seed, compute_key, NULL};
static uds_server_t srv;

void diag_init(void) { uds_init(&srv, dids, 1, &hooks); }

/* Called by ISO-TP when a full request has been received. */
void diag_on_request(const uint8_t *req, size_t len)
{
    uint8_t rsp[64];
    size_t n = uds_process(&srv, req, len, rsp, sizeof(rsp));
    if (n > 0) isotp_send(rsp, n);
}

/* 10 ms task */
void diag_task_10ms(void) { uds_tick(&srv, 10); }
```

## Build and test

```sh
make test   # 41 checks
make demo
```

CI builds with GCC and Clang (`-Wall -Wextra -Wpedantic -Wconversion -Werror`) and runs the tests under AddressSanitizer and UBSan.

## Layout

```
include/uds.h        Public API, SIDs, NRCs, timing constants
src/uds.c            Server implementation
tests/test_uds.c     Host unit tests (no framework needed)
examples/demo.c      Tester session trace
```

## Notes

The seed/key algorithm in the tests is a placeholder. Real ECUs use an OEM-specific algorithm, usually in an HSM.
