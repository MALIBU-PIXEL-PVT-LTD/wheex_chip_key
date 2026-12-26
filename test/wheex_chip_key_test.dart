import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:wheex_chip_key/wheex_chip_key.dart';

void main() {
  test('authorized_keys line has the right shape', () {
    final point = Uint8List(65)..[0] = 4;
    final line = WheexChipKey.authorizedKeysLine(point);
    final parts = line.split(' ');
    expect(parts[0], 'ecdsa-sha2-nistp256');
    expect(parts[2], 'wheex-code');
    // 4+19 + 4+8 + 4+65 bytes
    expect(base64.decode(parts[1]).length, 104);
  });

  test('DER signature becomes SSH mpints', () {
    // r = 0x80 (needs a leading zero), s = 0x01
    final der = Uint8List.fromList([0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01]);
    final blob = WheexChipKey.sshSignatureBlob(der);
    final inner = blob.sublist(4 + 19 + 4);
    expect(inner, [0, 0, 0, 2, 0x00, 0x80, 0, 0, 0, 1, 0x01]);
  });
}
