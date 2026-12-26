import 'dart:typed_data';

import 'package:plugin_platform_interface/plugin_platform_interface.dart';

import 'wheex_chip_key_method_channel.dart';

abstract class WheexChipKeyPlatform extends PlatformInterface {
  WheexChipKeyPlatform() : super(token: _token);

  static final Object _token = Object();

  static WheexChipKeyPlatform _instance = MethodChannelWheexChipKey();

  static WheexChipKeyPlatform get instance => _instance;

  static set instance(WheexChipKeyPlatform instance) {
    PlatformInterface.verifyToken(instance, _token);
    _instance = instance;
  }

  /// True when the phone has a security chip and strong biometrics set up.
  Future<bool> isAvailable() => throw UnimplementedError();

  /// Makes a new P-256 key inside the chip (replacing any key with this alias)
  /// and returns its public key as a 65-byte uncompressed point.
  Future<Uint8List> createKey(String alias) => throw UnimplementedError();

  /// The public key for [alias], or null if there is none.
  Future<Uint8List?> publicKey(String alias) => throw UnimplementedError();

  /// Signs [data] (SHA-256 + ECDSA) after Face ID / fingerprint.
  /// Returns a DER-encoded ECDSA signature.
  Future<Uint8List> sign(String alias, Uint8List data, String reason) =>
      throw UnimplementedError();

  Future<void> deleteKey(String alias) => throw UnimplementedError();
}
