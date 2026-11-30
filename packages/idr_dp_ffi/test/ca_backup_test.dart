import 'dart:convert';
import 'dart:io';

import 'package:idr_dp_ffi/idr_dp_ffi.dart';
import 'package:test/test.dart';

/// Round trip over the real C ABI; validation detail is covered in Rust.
void main() {
  final available = File(IdrDpCrypto.resolveLibraryPath(null)).existsSync();

  test('export, inspect, and typed refusal over FFI', () {
    final c = IdrDpCrypto.open();
    final ca = c.generateEd25519();
    final jwk =
        ed25519PrivateJwk(privatePem: ca.privatePem, publicJwk: ca.publicJwk);
    final request = jsonEncode({
      'local': {
        'adminCa': {
          'issuerSki': ca.ski,
          'privateJwk': jwk,
          'caCertPem':
              c.caCertPemFromPrivateJwk(privateJwk: jwk, commonName: ca.ski),
        },
        'zoneCas': <String, dynamic>{},
      },
      'entityId': 'me@example.com',
      'package': 'personal',
      'createdAt': '2026-11-27T00:00:00Z',
    });

    expect(
      () => c.caBackupExport(requestJson: request, password: 'short'),
      throwsA(isA<CaBackupException>()
          .having((e) => e.code, 'code', 'weak_password')),
    );

    final file = c.caBackupExport(
        requestJson: request, password: 'long enough password');
    expect(file, isNot(contains(jwk['d'] as String)));
    final header = jsonDecode(c.caBackupInspect(file)) as Map;
    expect(header['entityId'], 'me@example.com');
    expect((header['authorities'] as List).single['ski'], ca.ski);

    expect(
      () => c.caBackupRestore(
        file: file,
        password: 'not the password',
        evidenceJson:
            '{"entityId":"x","package":"personal","rootSki":"x","caCertPem":"","caller":{"isOwner":true}}',
        contextJson:
            '{"accountEntityId":"me@example.com","package":"personal"}',
      ),
      throwsA(isA<CaBackupException>()
          .having((e) => e.code, 'code', 'wrong_password_or_damaged')),
    );
  }, skip: available ? false : 'idr_dp native library not built');
}
