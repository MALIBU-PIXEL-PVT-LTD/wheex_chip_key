import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'wheex_chip_key_platform_interface.dart';

class MethodChannelWheexChipKey extends WheexChipKeyPlatform {
  @visibleForTesting
  final methodChannel = const MethodChannel('wheex_chip_key');

  @override
  Future<bool> isAvailable() async =>
      await methodChannel.invokeMethod<bool>('isAvailable') ?? false;

  @override
  Future<Uint8List> createKey(String alias) async =>
      (await methodChannel.invokeMethod<Uint8List>('createKey', {'alias': alias}))!;

  @override
  Future<Uint8List?> publicKey(String alias) =>
      methodChannel.invokeMethod<Uint8List>('publicKey', {'alias': alias});

  @override
  Future<Uint8List> sign(String alias, Uint8List data, String reason) async =>
      (await methodChannel.invokeMethod<Uint8List>(
        'sign',
        {'alias': alias, 'data': data, 'reason': reason},
      ))!;

  @override
  Future<void> deleteKey(String alias) =>
      methodChannel.invokeMethod<void>('deleteKey', {'alias': alias});
}
