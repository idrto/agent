/// CA backup over the `idr_dp_ca_backup_*` C ABI (ADR-0021).
///
/// All crypto and validation run in Rust; these calls only move JSON.
abstract interface class IdrCaBackupNative {
  /// `.idrca` file text. [requestJson] = `{local:{adminCa,zoneCas}, entityId,
  /// package, createdAt}`.
  String caBackupExport(
      {required String requestJson, required String password});

  /// Plaintext header JSON: `{entityId, package, createdAt, authorities}`.
  String caBackupInspect(String file);

  /// `{adminCa, zoneCas}` JSON to store; throws [CaBackupException] unless
  /// every check passes.
  String caBackupRestore({
    required String file,
    required String password,
    required String evidenceJson,
    required String contextJson,
  });
}

/// A refused export / restore. [code] is the stable Rust error code
/// (`wrong_password_or_damaged`, `revoked`, `not_authorized`, ...).
class CaBackupException implements Exception {
  const CaBackupException(this.code, this.detail);

  /// Split `code: detail` from the native error text.
  factory CaBackupException.fromNative(String message) {
    final i = message.indexOf(':');
    return i < 0
        ? CaBackupException(message.trim(), '')
        : CaBackupException(
            message.substring(0, i).trim(), message.substring(i + 1).trim());
  }

  final String code;
  final String detail;

  @override
  String toString() => detail.isEmpty ? code : '$code: $detail';
}
