/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Key Manager plugin — compiled as a separate binary loaded at runtime by
 * esptool. Implements the seven Key Manager deploy/recovery sub-commands
 * (random, AES, ECDH0, ECDH1, key recovery, HUK deploy, HUK recovery)
 * that drive the Key Manager peripheral on ESP32-P4 (>= v3.0) and
 * ESP32-C5 (any revision).
 *
 * Wire protocol convention:
 *   - Each opcode receives a small payload (or empty) for the operation.
 *   - The handler returns RESPONSE_SUCCESS immediately if the operation
 *     started cleanly, then a post_process callback streams the result
 *     bytes back via slip_send_frame.
 *   - Handlers that need to stream data stash it in BSS (`s_km_state`)
 *     before returning, so the streaming happens after the success frame
 *     has reached the host.
 *
 * The host writes any persistent partition to flash itself (via the
 * existing FLASH_BEGIN/DATA/END opcodes) — the plugin does no flash I/O.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "commands.h"
#include "command_handler.h"
#include "plugin_table.h"
#include <target/key_mgr.h>

/* SLIP frame helpers — resolved to base stub via PROVIDE in the linker
 * script. Used by post_process callbacks to stream large responses. */
extern void slip_send_frame(const void *data, size_t size);

/* CRC32 from ROM. Used to compute huk_info / key_info checksums. */
extern uint32_t esp_rom_crc32_le(uint32_t crc, const uint8_t *buf, uint32_t len);

/* ---------- Plugin BSS state -------------------------------------------- */
/*
 * All persistent state lives in BSS (zero-initialized; .data is forbidden
 * by the plugin linker script — it pulls in initialized data the host
 * doesn't upload).
 *
 * The HUK info buffer is 388 bytes (384 huk_info + 4 CRC32) — large enough
 * to also serve as a host-supplied input buffer for huk_recovery in a
 * later commit. Aligned to 4 bytes because the KM memory blocks accept
 * only 32-bit stores.
 */
#define STUB_KM_HUK_INFO_WIRE_SIZE  (STUB_KM_HUK_INFO_SIZE + sizeof(uint32_t))

static struct {
    /* Outbound buffer for post_process streaming. */
    uint8_t  huk_info[STUB_KM_HUK_INFO_WIRE_SIZE] __attribute__((aligned(4)));
    /* Selects which response payload post_process should stream. */
    uint8_t  pending_kind;
} s_km_state;

enum {
    KM_PENDING_NONE     = 0,
    KM_PENDING_HUK_INFO = 1,
};

/* ---------- post_process: stream the staged response -------------------- */

static int s_km_post_process(const struct cmd_ctx *ctx)
{
    (void)ctx;
    uint8_t kind = s_km_state.pending_kind;
    s_km_state.pending_kind = KM_PENDING_NONE;

    if (kind == KM_PENDING_HUK_INFO) {
        slip_send_frame(s_km_state.huk_info, STUB_KM_HUK_INFO_WIRE_SIZE);
    }
    return RESPONSE_SUCCESS;
}

/* ---------- Plugin handler implementations ------------------------------ */

int km_plugin_key_deploy_random(uint8_t command, const uint8_t *data,
                                uint32_t len, struct command_response_data *resp)
{
    (void)command; (void)data; (void)len; (void)resp;
    return RESPONSE_CMD_NOT_IMPLEMENTED;
}

int km_plugin_key_deploy_aes(uint8_t command, const uint8_t *data,
                             uint32_t len, struct command_response_data *resp)
{
    (void)command; (void)data; (void)len; (void)resp;
    return RESPONSE_CMD_NOT_IMPLEMENTED;
}

int km_plugin_key_deploy_ecdh0(uint8_t command, const uint8_t *data,
                               uint32_t len, struct command_response_data *resp)
{
    (void)command; (void)data; (void)len; (void)resp;
    return RESPONSE_CMD_NOT_IMPLEMENTED;
}

int km_plugin_key_deploy_ecdh1(uint8_t command, const uint8_t *data,
                               uint32_t len, struct command_response_data *resp)
{
    (void)command; (void)data; (void)len; (void)resp;
    return RESPONSE_CMD_NOT_IMPLEMENTED;
}

int km_plugin_key_recovery(uint8_t command, const uint8_t *data,
                           uint32_t len, struct command_response_data *resp)
{
    (void)command; (void)data; (void)len; (void)resp;
    return RESPONSE_CMD_NOT_IMPLEMENTED;
}

/*
 * km_plugin_huk_deploy: drive the HUK Generator in GENERATE mode and
 * stream back a 388-byte `esp_key_mgr_huk_info_t` (384 huk_info + 4
 * little-endian CRC32 over those 384 bytes). Idempotent within one stub
 * session — the chip will simply re-run the GENERATE flow on each call,
 * producing fresh huk_info bytes. Burning HUK_GEN_STATE in eFuse so the
 * HUK_RECOVERY mode latches is the host's responsibility (espefuse).
 *
 * Payload: empty.
 */
int km_plugin_huk_deploy(uint8_t command, const uint8_t *data,
                         uint32_t len, struct command_response_data *resp)
{
    (void)command; (void)data;
    if (len != 0U) {
        return RESPONSE_BAD_DATA_LEN;
    }

    int err = stub_target_huk_configure(STUB_HUK_MODE_GENERATE, s_km_state.huk_info);
    if (err != 0) {
        return RESPONSE_INVALID_COMMAND;  /* Generic failure; the host's
                                           * espefuse / sanity checks should
                                           * already have ensured PUF SRAM is
                                           * writable on this part. */
    }

    /* Append CRC32 in little-endian over the 384-byte huk_info — the same
     * layout `struct esp_key_mgr_huk_info_t` uses on flash. */
    uint32_t crc = esp_rom_crc32_le(0U, s_km_state.huk_info, STUB_KM_HUK_INFO_SIZE);
    s_km_state.huk_info[STUB_KM_HUK_INFO_SIZE + 0] = (uint8_t)(crc & 0xFFU);
    s_km_state.huk_info[STUB_KM_HUK_INFO_SIZE + 1] = (uint8_t)((crc >> 8) & 0xFFU);
    s_km_state.huk_info[STUB_KM_HUK_INFO_SIZE + 2] = (uint8_t)((crc >> 16) & 0xFFU);
    s_km_state.huk_info[STUB_KM_HUK_INFO_SIZE + 3] = (uint8_t)((crc >> 24) & 0xFFU);

    s_km_state.pending_kind = KM_PENDING_HUK_INFO;
    resp->post_process = s_km_post_process;
    return RESPONSE_SUCCESS;
}

/*
 * km_plugin_huk_recovery: drive the HUK Generator in RECOVER mode using a
 * previously-deployed huk_info. Verifies the host-supplied 4-byte CRC over
 * the 384-byte huk_info before loading; rejects mismatches up front rather
 * than letting the HW silently produce an invalid HUK.
 *
 * Payload: 388 bytes (huk_info[384] || crc32_le[4]).
 * Response: status only; no streamed payload.
 */
int km_plugin_huk_recovery(uint8_t command, const uint8_t *data,
                           uint32_t len, struct command_response_data *resp)
{
    (void)command; (void)resp;
    if (len != STUB_KM_HUK_INFO_WIRE_SIZE) {
        return RESPONSE_BAD_DATA_LEN;
    }

    uint32_t expected_crc = esp_rom_crc32_le(0U, data, STUB_KM_HUK_INFO_SIZE);
    uint32_t supplied_crc = ((uint32_t)data[STUB_KM_HUK_INFO_SIZE + 0])
                          | ((uint32_t)data[STUB_KM_HUK_INFO_SIZE + 1] << 8)
                          | ((uint32_t)data[STUB_KM_HUK_INFO_SIZE + 2] << 16)
                          | ((uint32_t)data[STUB_KM_HUK_INFO_SIZE + 3] << 24);
    if (supplied_crc != expected_crc) {
        return RESPONSE_BAD_DATA_CHECKSUM;
    }

    /* Copy huk_info into our aligned BSS buffer — the HAL writes 32-bit
     * stores into HUK_INFO_MEM and `data` points into the SLIP RX buffer
     * with no alignment guarantee. */
    memcpy(s_km_state.huk_info, data, STUB_KM_HUK_INFO_SIZE);

    int err = stub_target_huk_configure(STUB_HUK_MODE_RECOVER, s_km_state.huk_info);
    if (err != 0) {
        return RESPONSE_INVALID_COMMAND;
    }
    return RESPONSE_SUCCESS;
}
