// SPDX-License-Identifier: MIT
// PC cloud saves (JianguoYun WebDAV). The Rust crate crates/mhgu-cloud does the network, TLS, ZIP and
// GU <-> MHXX conversion work; this is the C surface used by the settings/cloud page. All calls are blocking.
#pragma once
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CLOUD_NAME_MAX 256
#define CLOUD_DATE_MAX 64
#define CLOUD_FOLDER_MAX 8

typedef struct {
    char name[CLOUD_NAME_MAX];
    char modified[CLOUD_DATE_MAX];
    long long size;
} CloudItem;

// folder: "MHGU" or "MHXX" (the fixed root is /MH存档/<folder>).
// 0 ok, -1 error (why, NUL terminated).
int cloud_test(const char *user, const char *password, char *why, size_t why_size);
int cloud_list(const char *user, const char *password, const char *folder, CloudItem *items, int max, int *count,
               char *why, size_t why_size);

// Upload save_path. MHGU: the file is 5,159,100 bytes and is uploaded as system. MHXX: save_path is MHGU and is
// converted to a 4,726,152-byte MHXX save using template_path (a 3DS MHXX system file). template_path is NULL/empty
// for MHGU. Never overwrites a same-named cloud file.
int cloud_upload(const char *user, const char *password, const char *folder, const char *save_path,
                 const char *template_path, const char *name, char *why, size_t why_size);

// Download remote_name. MHGU: writes the validated MHGU save to save_path. MHXX: the downloaded 3DS save is converted
// to MHGU using template_path (the current MHGU save) and written to save_path. Writes atomically; on failure the
// existing save_path is left unchanged.
int cloud_download(const char *user, const char *password, const char *folder, const char *remote_name,
                   const char *save_path, const char *template_path, char *why, size_t why_size);

// Convert a 3DS MHXX save to a validated MHGU save. template_path is the current MHGU save;
// out_path is written atomically. Used by the PC local save importer.
int save_convert_xx_to_gu(const char *xx_path, const char *template_path, const char *out_path,
                          char *why, size_t why_size);

// Save a local ZIP (apply=0), or restore with optional backup (apply=1).
int cloud_snapshot(int apply, const char *system, const char *archive, const char *backup, char *why, size_t capacity);

// Free a string returned by the library (reserved).
void cloud_free(char *p);

#ifdef __cplusplus
}
#endif
