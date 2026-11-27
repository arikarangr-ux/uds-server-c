/**
 * @file uds.h
 * @brief Minimal UDS (ISO 14229-1) diagnostic server for embedded targets.
 *
 * Transport-agnostic: feed a complete request PDU (already reassembled by
 * ISO-TP / DoIP) into uds_process() and send back the response it builds.
 * No dynamic allocation, no OS dependencies.
 */
#ifndef UDS_H
#define UDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- Service identifiers (SIDs) ---------------------------------------- */
#define UDS_SID_DIAG_SESSION_CTRL     0x10u
#define UDS_SID_ECU_RESET             0x11u
#define UDS_SID_READ_DID              0x22u
#define UDS_SID_SECURITY_ACCESS       0x27u
#define UDS_SID_WRITE_DID             0x2Eu
#define UDS_SID_TESTER_PRESENT        0x3Eu

#define UDS_POSITIVE_RESPONSE_OFFSET  0x40u
#define UDS_NEGATIVE_RESPONSE_SID     0x7Fu
#define UDS_SUPPRESS_POS_RSP_BIT      0x80u

/* ---- Negative response codes (NRCs) ------------------------------------ */
typedef enum {
    UDS_NRC_SERVICE_NOT_SUPPORTED          = 0x11,
    UDS_NRC_SUBFUNCTION_NOT_SUPPORTED      = 0x12,
    UDS_NRC_INCORRECT_LENGTH               = 0x13,
    UDS_NRC_CONDITIONS_NOT_CORRECT         = 0x22,
    UDS_NRC_REQUEST_SEQUENCE_ERROR         = 0x24,
    UDS_NRC_REQUEST_OUT_OF_RANGE           = 0x31,
    UDS_NRC_SECURITY_ACCESS_DENIED         = 0x33,
    UDS_NRC_INVALID_KEY                    = 0x35,
    UDS_NRC_EXCEEDED_NUMBER_OF_ATTEMPTS    = 0x36,
    UDS_NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED = 0x37,
    UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION = 0x7F
} uds_nrc_t;

/* ---- Sessions ---------------------------------------------------------- */
typedef enum {
    UDS_SESSION_DEFAULT     = 0x01,
    UDS_SESSION_PROGRAMMING = 0x02,
    UDS_SESSION_EXTENDED    = 0x03
} uds_session_t;

/* ---- Data identifiers -------------------------------------------------- */
typedef struct {
    uint16_t did;
    uint8_t *data;          /**< Backing storage owned by the application. */
    uint8_t  len;
    bool     writable;      /**< Writable via 0x2E (needs extended session + unlock). */
} uds_did_t;

/* ---- Application hooks ------------------------------------------------- */
typedef struct {
    /** Produce a seed for SecurityAccess level 1 (e.g. from a TRNG). */
    uint32_t (*get_seed)(void);
    /** Compute the expected key for a given seed (OEM-specific algorithm). */
    uint32_t (*compute_key)(uint32_t seed);
    /** Called after a positive 0x11 response has been sent. */
    void (*on_reset)(uint8_t reset_type);
} uds_hooks_t;

#define UDS_MAX_SECURITY_ATTEMPTS  3u
#define UDS_SECURITY_DELAY_MS      10000u
#define UDS_S3_SERVER_TIMEOUT_MS   5000u
#define UDS_P2_SERVER_MAX_MS       50u
#define UDS_P2_STAR_SERVER_MAX_MS  5000u

typedef struct {
    uds_session_t      session;
    bool               unlocked;
    bool               seed_issued;
    uint32_t           seed;
    uint8_t            failed_attempts;
    uint32_t           delay_remaining_ms;
    uint32_t           s3_elapsed_ms;
    const uds_did_t   *dids;
    size_t             num_dids;
    const uds_hooks_t *hooks;
} uds_server_t;

/**
 * @brief Initialise the server in the default session, locked.
 */
void uds_init(uds_server_t *srv, const uds_did_t *dids, size_t num_dids,
              const uds_hooks_t *hooks);

/**
 * @brief Process one request PDU.
 *
 * @param req      Request bytes (req[0] = SID).
 * @param req_len  Number of request bytes.
 * @param rsp      Response buffer.
 * @param rsp_size Size of the response buffer.
 * @return Number of response bytes to send, or 0 if the response is suppressed.
 */
size_t uds_process(uds_server_t *srv, const uint8_t *req, size_t req_len,
                   uint8_t *rsp, size_t rsp_size);

/**
 * @brief Advance server timers. Call periodically (e.g. every 10 ms).
 *
 * Handles the S3 session timeout (falls back to default session and locks)
 * and the SecurityAccess penalty delay.
 */
void uds_tick(uds_server_t *srv, uint32_t elapsed_ms);

#endif /* UDS_H */
