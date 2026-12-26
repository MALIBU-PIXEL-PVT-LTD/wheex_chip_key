import 'package:flutter_test/flutter_test.dart';
import 'package:wheex_chip_key/wheex_chip_key_method_channel.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final platform = MethodChannelWheexChipKey();

  setUp(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(platform.methodChannel, (call) async {
      if (call.method == 'isAvailable') return true;
      return null;
    });
  });

  test('isAvailable', () async {
    expect(await platform.isAvailable(), true);
  });
}
