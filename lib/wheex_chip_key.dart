/// Keys made inside the phone's security chip (Secure Enclave on iPhone,
/// Android Keystore / StrongBox on Android). The private key never leaves
/// the chip; every signature needs Face ID or a fingerprint.
library;

import 'dart:convert';
import 'package:flutter/services.dart';

import 'wheex_chip_key_platform_interface.dart';

class ChipKeyException implements Exception {
  ChipKeyException(this.code, this.message);

  /// One of: unavailable, no_key, cancelled, auth_failed, invalidated,
  /// no_activity, failed.
  final String code;
  final String? message;

  @override
  String toString() => 'ChipKeyException($code): $message';
}

class WheexChipKey {
  const WheexChipKey();

  static const sshKeyType = 'ecdsa-sha2-nistp256';

  WheexChipKeyPlatform get _p => WheexChipKeyPlatform.instance;

  Future<bool> isAvailable() => _guard(_p.isAvailable);

  /// Returns the new public key (65-byte uncompressed point).
  Future<Uint8List> createKey(String alias) => _guard(() => _p.createKey(alias));

  Future<Uint8List?> publicKey(String alias) => _guard(() => _p.publicKey(alias));

  /// DER-encoded ECDSA-SHA256 signature over [data].
  Future<Uint8List> sign(String alias, Uint8List data, {required String reason}) =>
      _guard(() => _p.sign(alias, data, reason));

  Future<void> deleteKey(String alias) => _guard(() => _p.deleteKey(alias));

  /// SSH wire-format public key blob (string type, string curve, string point).
  static Uint8List sshPublicKeyBlob(Uint8List point) => _concat([
        _sshString(utf8.encode(sshKeyType)),
        _sshString(utf8.encode('nistp256')),
        _sshString(point),
      ]);

  /// The line that goes in ~/.ssh/authorized_keys.
  static String authorizedKeysLine(Uint8List point, {String comment = 'wheex-code'}) =>
      '$sshKeyType ${base64.encode(sshPublicKeyBlob(point))} $comment';

  /// Turns a DER ECDSA signature into the SSH wire-format signature blob.
  static Uint8List sshSignatureBlob(Uint8List der) {
    final (r, s) = _parseDer(der);
    return _concat([
      _sshString(utf8.encode(sshKeyType)),
      _sshString(_concat([_mpint(r), _mpint(s)])),
    ]);
  }

  Future<T> _guard<T>(Future<T> Function() f) async {
    try {
      return await f();
    } on PlatformException catch (e) {
      throw ChipKeyException(e.code, e.message);
    }
  }
}

Uint8List _concat(List<List<int>> parts) =>
    Uint8List.fromList([for (final p in parts) ...p]);

Uint8List _sshString(List<int> bytes) {
  final len = ByteData(4)..setUint32(0, bytes.length);
  return _concat([len.buffer.asUint8List(), bytes]);
}

Uint8List _mpint(Uint8List n) {
  var i = 0;
  while (i < n.length - 1 && n[i] == 0) {
    i++;
  }
  var v = n.sublist(i);
  if (v.isNotEmpty && v[0] & 0x80 != 0) v = Uint8List.fromList([0, ...v]);
  if (v.length == 1 && v[0] == 0) v = Uint8List(0);
  return _sshString(v);
}

(Uint8List, Uint8List) _parseDer(Uint8List der) {
  var pos = 0;
  int readLen() {
    final b = der[pos++];
    if (b < 0x80) return b;
    var len = 0;
    for (var k = 0; k < (b & 0x7f); k++) {
      len = (len << 8) | der[pos++];
    }
    return len;
  }

  Uint8List readInt() {
    if (der[pos++] != 0x02) throw const FormatException('bad DER integer');
    final len = readLen();
    final v = der.sublist(pos, pos + len);
    pos += len;
    return v;
  }

  if (der[pos++] != 0x30) throw const FormatException('bad DER signature');
  readLen();
  return (readInt(), readInt());
}
