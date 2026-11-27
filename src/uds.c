/**
 * @file uds.c
 * @brief Minimal UDS (ISO 14229-1) diagnostic server implementation.
 */
#include "uds.h"

#include <string.h>

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

static size_t negative_response(uint8_t sid, uds_nrc_t nrc,
                                uint8_t *rsp, size_t rsp_size)
{
    if (rsp_size < 3u) {
        return 0u;
    }
    rsp[0] = UDS_NEGATIVE_RESPONSE_SID;
    rsp[1] = sid;
    rsp[2] = (uint8_t)nrc;
    return 3u;
}

static const uds_did_t *find_did(const uds_server_t *srv, uint16_t did)
{
    for (size_t i = 0; i < srv->num_dids; i++) {
        if (srv->dids[i].did == did) {
            return &srv->dids[i];
        }
    }
    return NULL;
}

static void enter_default_session(uds_server_t *srv)
{
    srv->session     = UDS_SESSION_DEFAULT;
    srv->unlocked    = false;
    srv->seed_issued = false;
}

/* ------------------------------------------------------------------------ */
/* 0x10 DiagnosticSessionControl                                            */
/* ------------------------------------------------------------------------ */

static size_t svc_session_control(uds_server_t *srv, const uint8_t *req,
                                  size_t req_len, uint8_t *rsp,
                                  size_t rsp_size, bool *suppress)
{
    if (req_len != 2u) {
        return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH, rsp, rsp_size);
    }

    uint8_t sub = req[1] & (uint8_t)~UDS_SUPPRESS_POS_RSP_BIT;
    *suppress   = (req[1] & UDS_SUPPRESS_POS_RSP_BIT) != 0u;

    switch (sub) {
    case UDS_SESSION_DEFAULT:
        enter_default_session(srv);
        break;
    case UDS_SESSION_EXTENDED:
        srv->session = UDS_SESSION_EXTENDED;
        break;
    case UDS_SESSION_PROGRAMMING:
        /* Programming session only reachable from extended session. */
        if (srv->session != UDS_SESSION_EXTENDED) {
            return negative_response(req[0], UDS_NRC_CONDITIONS_NOT_CORRECT,
                                     rsp, rsp_size);
        }
        srv->session = UDS_SESSION_PROGRAMMING;
        break;
    default:
        return negative_response(req[0], UDS_NRC_SUBFUNCTION_NOT_SUPPORTED,
                                 rsp, rsp_size);
    }

    if (rsp_size < 6u) {
        return 0u;
    }
    rsp[0] = UDS_SID_DIAG_SESSION_CTRL + UDS_POSITIVE_RESPONSE_OFFSET;
    rsp[1] = sub;
    /* Session parameter record: P2 (1 ms) and P2* (10 ms resolution). */
    rsp[2] = (uint8_t)(UDS_P2_SERVER_MAX_MS >> 8);
    rsp[3] = (uint8_t)(UDS_P2_SERVER_MAX_MS & 0xFFu);
    rsp[4] = (uint8_t)((UDS_P2_STAR_SERVER_MAX_MS / 10u) >> 8);
    rsp[5] = (uint8_t)((UDS_P2_STAR_SERVER_MAX_MS / 10u) & 0xFFu);
    return 6u;
}

/* ------------------------------------------------------------------------ */
/* 0x11 ECUReset                                                            */
/* ------------------------------------------------------------------------ */

static size_t svc_ecu_reset(uds_server_t *srv, const uint8_t *req,
                            size_t req_len, uint8_t *rsp, size_t rsp_size,
                            bool *suppress)
{
    if (req_len != 2u) {
        return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH, rsp, rsp_size);
    }

    uint8_t sub = req[1] & (uint8_t)~UDS_SUPPRESS_POS_RSP_BIT;
    *suppress   = (req[1] & UDS_SUPPRESS_POS_RSP_BIT) != 0u;

    /* 0x01 hardReset, 0x03 softReset */
    if (sub != 0x01u && sub != 0x03u) {
        return negative_response(req[0], UDS_NRC_SUBFUNCTION_NOT_SUPPORTED,
                                 rsp, rsp_size);
    }

    if (srv->hooks != NULL && srv->hooks->on_reset != NULL) {
        srv->hooks->on_reset(sub);
    }
    enter_default_session(srv);

    rsp[0] = UDS_SID_ECU_RESET + UDS_POSITIVE_RESPONSE_OFFSET;
    rsp[1] = sub;
    return 2u;
}

/* ------------------------------------------------------------------------ */
/* 0x22 ReadDataByIdentifier                                                */
/* ------------------------------------------------------------------------ */

static size_t svc_read_did(uds_server_t *srv, const uint8_t *req,
                           size_t req_len, uint8_t *rsp, size_t rsp_size)
{
    /* One or more 2-byte DIDs. */
    if (req_len < 3u || ((req_len - 1u) % 2u) != 0u) {
        return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH, rsp, rsp_size);
    }

    size_t pos = 0u;
    rsp[pos++] = UDS_SID_READ_DID + UDS_POSITIVE_RESPONSE_OFFSET;

    for (size_t i = 1u; i < req_len; i += 2u) {
        uint16_t did = (uint16_t)((req[i] << 8) | req[i + 1u]);
        const uds_did_t *entry = find_did(srv, did);
        if (entry == NULL) {
            return negative_response(req[0], UDS_NRC_REQUEST_OUT_OF_RANGE,
                                     rsp, rsp_size);
        }
        if (pos + 2u + entry->len > rsp_size) {
            return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH,
                                     rsp, rsp_size);
        }
        rsp[pos++] = req[i];
        rsp[pos++] = req[i + 1u];
        memcpy(&rsp[pos], entry->data, entry->len);
        pos += entry->len;
    }
    return pos;
}

/* ------------------------------------------------------------------------ */
/* 0x2E WriteDataByIdentifier                                               */
/* ------------------------------------------------------------------------ */

static size_t svc_write_did(uds_server_t *srv, const uint8_t *req,
                            size_t req_len, uint8_t *rsp, size_t rsp_size)
{
    if (req_len < 4u) {
        return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH, rsp, rsp_size);
    }
    if (srv->session == UDS_SESSION_DEFAULT) {
        return negative_response(req[0], UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION,
                                 rsp, rsp_size);
    }

    uint16_t did = (uint16_t)((req[1] << 8) | req[2]);
    const uds_did_t *entry = find_did(srv, did);
    if (entry == NULL || !entry->writable) {
        return negative_response(req[0], UDS_NRC_REQUEST_OUT_OF_RANGE, rsp, rsp_size);
    }
    if (!srv->unlocked) {
        return negative_response(req[0], UDS_NRC_SECURITY_ACCESS_DENIED, rsp, rsp_size);
    }
    if ((req_len - 3u) != entry->len) {
        return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH, rsp, rsp_size);
    }

    memcpy(entry->data, &req[3], entry->len);

    rsp[0] = UDS_SID_WRITE_DID + UDS_POSITIVE_RESPONSE_OFFSET;
    rsp[1] = req[1];
    rsp[2] = req[2];
    return 3u;
}

/* ------------------------------------------------------------------------ */
/* 0x27 SecurityAccess (level 1: 0x01 requestSeed / 0x02 sendKey)           */
/* ------------------------------------------------------------------------ */

static size_t svc_security_access(uds_server_t *srv, const uint8_t *req,
                                  size_t req_len, uint8_t *rsp, size_t rsp_size)
{
    if (req_len < 2u) {
        return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH, rsp, rsp_size);
    }
    if (srv->session == UDS_SESSION_DEFAULT) {
        return negative_response(req[0], UDS_NRC_SERVICE_NOT_SUPPORTED_IN_SESSION,
                                 rsp, rsp_size);
    }
    if (srv->hooks == NULL || srv->hooks->get_seed == NULL ||
        srv->hooks->compute_key == NULL) {
        return negative_response(req[0], UDS_NRC_CONDITIONS_NOT_CORRECT, rsp, rsp_size);
    }

    uint8_t sub = req[1];

    if (sub == 0x01u) { /* requestSeed */
        if (req_len != 2u) {
            return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH, rsp, rsp_size);
        }
        if (srv->delay_remaining_ms > 0u) {
            return negative_response(req[0], UDS_NRC_REQUIRED_TIME_DELAY_NOT_EXPIRED,
                                     rsp, rsp_size);
        }
        /* Already unlocked: ISO 14229 says reply with an all-zero seed. */
        uint32_t seed = srv->unlocked ? 0u : srv->hooks->get_seed();
        srv->seed        = seed;
        srv->seed_issued = !srv->unlocked;

        rsp[0] = UDS_SID_SECURITY_ACCESS + UDS_POSITIVE_RESPONSE_OFFSET;
        rsp[1] = sub;
        rsp[2] = (uint8_t)(seed >> 24);
        rsp[3] = (uint8_t)(seed >> 16);
        rsp[4] = (uint8_t)(seed >> 8);
        rsp[5] = (uint8_t)(seed);
        return 6u;
    }

    if (sub == 0x02u) { /* sendKey */
        if (req_len != 6u) {
            return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH, rsp, rsp_size);
        }
        if (!srv->seed_issued) {
            return negative_response(req[0], UDS_NRC_REQUEST_SEQUENCE_ERROR,
                                     rsp, rsp_size);
        }
        uint32_t key = ((uint32_t)req[2] << 24) | ((uint32_t)req[3] << 16) |
                       ((uint32_t)req[4] << 8)  |  (uint32_t)req[5];
        srv->seed_issued = false;

        if (key != srv->hooks->compute_key(srv->seed)) {
            srv->failed_attempts++;
            if (srv->failed_attempts >= UDS_MAX_SECURITY_ATTEMPTS) {
                srv->delay_remaining_ms = UDS_SECURITY_DELAY_MS;
                srv->failed_attempts    = 0u;
                return negative_response(req[0], UDS_NRC_EXCEEDED_NUMBER_OF_ATTEMPTS,
                                         rsp, rsp_size);
            }
            return negative_response(req[0], UDS_NRC_INVALID_KEY, rsp, rsp_size);
        }

        srv->unlocked        = true;
        srv->failed_attempts = 0u;
        rsp[0] = UDS_SID_SECURITY_ACCESS + UDS_POSITIVE_RESPONSE_OFFSET;
        rsp[1] = sub;
        return 2u;
    }

    return negative_response(req[0], UDS_NRC_SUBFUNCTION_NOT_SUPPORTED, rsp, rsp_size);
}

/* ------------------------------------------------------------------------ */
/* 0x3E TesterPresent                                                       */
/* ------------------------------------------------------------------------ */

static size_t svc_tester_present(const uint8_t *req, size_t req_len,
                                 uint8_t *rsp, size_t rsp_size, bool *suppress)
{
    if (req_len != 2u) {
        return negative_response(req[0], UDS_NRC_INCORRECT_LENGTH, rsp, rsp_size);
    }
    uint8_t sub = req[1] & (uint8_t)~UDS_SUPPRESS_POS_RSP_BIT;
    *suppress   = (req[1] & UDS_SUPPRESS_POS_RSP_BIT) != 0u;
    if (sub != 0x00u) {
        return negative_response(req[0], UDS_NRC_SUBFUNCTION_NOT_SUPPORTED,
                                 rsp, rsp_size);
    }
    rsp[0] = UDS_SID_TESTER_PRESENT + UDS_POSITIVE_RESPONSE_OFFSET;
    rsp[1] = 0x00u;
    return 2u;
}

/* ------------------------------------------------------------------------ */
/* Public API                                                               */
/* ------------------------------------------------------------------------ */

void uds_init(uds_server_t *srv, const uds_did_t *dids, size_t num_dids,
              const uds_hooks_t *hooks)
{
    memset(srv, 0, sizeof(*srv));
    srv->dids     = dids;
    srv->num_dids = num_dids;
    srv->hooks    = hooks;
    enter_default_session(srv);
}

size_t uds_process(uds_server_t *srv, const uint8_t *req, size_t req_len,
                   uint8_t *rsp, size_t rsp_size)
{
    if (req == NULL || rsp == NULL || req_len == 0u || rsp_size < 3u) {
        return 0u;
    }

    /* Any request keeps a non-default session alive (S3 timer reset). */
    srv->s3_elapsed_ms = 0u;

    bool   suppress = false;
    size_t len;

    switch (req[0]) {
    case UDS_SID_DIAG_SESSION_CTRL:
        len = svc_session_control(srv, req, req_len, rsp, rsp_size, &suppress);
        break;
    case UDS_SID_ECU_RESET:
        len = svc_ecu_reset(srv, req, req_len, rsp, rsp_size, &suppress);
        break;
    case UDS_SID_READ_DID:
        len = svc_read_did(srv, req, req_len, rsp, rsp_size);
        break;
    case UDS_SID_WRITE_DID:
        len = svc_write_did(srv, req, req_len, rsp, rsp_size);
        break;
    case UDS_SID_SECURITY_ACCESS:
        len = svc_security_access(srv, req, req_len, rsp, rsp_size);
        break;
    case UDS_SID_TESTER_PRESENT:
        len = svc_tester_present(req, req_len, rsp, rsp_size, &suppress);
        break;
    default:
        len = negative_response(req[0], UDS_NRC_SERVICE_NOT_SUPPORTED, rsp, rsp_size);
        break;
    }

    /* suppressPosRspMsgIndicationBit only suppresses *positive* responses. */
    if (suppress && len > 0u && rsp[0] != UDS_NEGATIVE_RESPONSE_SID) {
        return 0u;
    }
    return len;
}

void uds_tick(uds_server_t *srv, uint32_t elapsed_ms)
{
    if (srv->delay_remaining_ms > 0u) {
        srv->delay_remaining_ms = (elapsed_ms >= srv->delay_remaining_ms)
                                      ? 0u
                                      : srv->delay_remaining_ms - elapsed_ms;
    }

    if (srv->session != UDS_SESSION_DEFAULT) {
        srv->s3_elapsed_ms += elapsed_ms;
        if (srv->s3_elapsed_ms >= UDS_S3_SERVER_TIMEOUT_MS) {
            enter_default_session(srv);
            srv->s3_elapsed_ms = 0u;
        }
    }
}
