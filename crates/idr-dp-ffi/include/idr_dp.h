#pragma once

/* C ABI for idr-dp crypto (desktop Target FFI).
 *
 * Windows: idr_dp.dll
 * macOS:   libidr_dp.dylib
 * Linux:   libidr_dp.so
 */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void idr_dp_string_free(char *ptr);
const char *idr_dp_last_error(void);

int idr_dp_generate_ed25519(char **out_json);
int idr_dp_build_csr(const char *private_pem, const char *fqhn, char **out_pem);
int idr_dp_sign(const char *private_pem, const unsigned char *msg, size_t msg_len,
                char **out_b64);
int idr_dp_sign_json(const char *private_pem, const char *json, char **out_b64);
int idr_dp_ski(const char *public_b64url, char **out_ski);
/* DNS-safe Target FQHN: "laptop--me@x.com" -> "laptop--me-40x-2ecom.idr.to". */
int idr_dp_dns_fqhn(const char *fqhn, char **out);
/* Logical Target FQHN: "laptop--me-40x-2ecom.idr.to" -> "laptop--me@x.com.idr.to". */
int idr_dp_canonical_fqhn(const char *fqhn, char **out);
/* Self-signed CA cert PEM from CA private JWK JSON + CN (= CA SKI by convention). */
int idr_dp_ca_cert_pem_from_jwk(const char *ca_private_jwk_json, const char *common_name,
                                char **out_pem);
/* host may be NULL. out_json is {"leaf_pem":"...","chain_pem":"..."}. */
int idr_dp_sign_csr(const char *csr_pem, const char *ca_private_jwk_json,
                    const char *issuer_ski, const char *host, char **out_json);

/* CA backup (ADR-0021). Errors return -3 with idr_dp_last_error() = "code: detail". */
/* request_json: {local:{adminCa,zoneCas}, entityId, package, createdAt}; out_file: .idrca text. */
int idr_dp_ca_backup_export(const char *request_json, const char *password, char **out_file);
/* out_json: {entityId, package, createdAt, authorities:[{role, ski, zone}]}. */
int idr_dp_ca_backup_inspect(const char *file, char **out_json);
/* out_json: {adminCa, zoneCas} to store, only when every check passes. */
int idr_dp_ca_backup_restore(const char *file, const char *password, const char *evidence_json,
                             const char *context_json, char **out_json);

#ifdef __cplusplus
}
#endif
