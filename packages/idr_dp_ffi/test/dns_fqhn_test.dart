import 'package:idr_dp_ffi/idr_dp_ffi.dart';
import 'package:test/test.dart';

void main() {
  test('dnsFqhn comes from Rust and is idempotent', () {
    const want = 'laptop--muzamiltest9-40gmail-2ecom.idr.to';
    final c = IdrDpCrypto.open();
    expect(c.dnsFqhn('laptop--muzamiltest9@gmail.com.idr.to'), want);
    expect(c.dnsFqhn(want), want);
    expect(dnsFqhn('laptop--muzamiltest9@gmail.com'), want);
    // The FQHN stays DNS-safe through every IDR flow (fqhn fix).
    expect(canonicalFqhn(want), want);
  });
}
