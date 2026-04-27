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
 * Wire protocol: each command opcode receives a payload with the IDF
 * `esp_key_mgr_*_key_config_t` struct laid out as raw bytes; on success
 * the handler streams back the resulting `esp_key_mgr_key_recovery_info_t`
 * (552 bytes) via a post_process callback. ECDH0 also streams a leading
 * 64-byte `esp_key_mgr_ecdh0_info_t` (k2*G) before the recovery info.
 *
 * The host writes the recovery info to flash itself (via the existing
 * FLASH_BEGIN/DATA/END opcodes) — the plugin does no flash I/O.
 *
 * Phase 2 milestone 2 status: scaffolding only. Every handler currently
 * returns RESPONSE_CMD_NOT_IMPLEMENTED to validate FPT patching and
 * dispatch end-to-end. BSS state, post_process streaming, payload
 * structs, and HAL include surface are all added in subsequent
 * milestones alongside the handler implementations that need them.
 */
#include <stdint.h>
#include "commands.h"
#include "command_handler.h"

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

int km_plugin_huk_deploy(uint8_t command, const uint8_t *data,
                         uint32_t len, struct command_response_data *resp)
{
    (void)command; (void)data; (void)len; (void)resp;
    return RESPONSE_CMD_NOT_IMPLEMENTED;
}

int km_plugin_huk_recovery(uint8_t command, const uint8_t *data,
                           uint32_t len, struct command_response_data *resp)
{
    (void)command; (void)data; (void)len; (void)resp;
    return RESPONSE_CMD_NOT_IMPLEMENTED;
}
