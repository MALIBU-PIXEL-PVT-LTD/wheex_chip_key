import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:wheex_chip_key/wheex_chip_key.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('isAvailable returns a value', (tester) async {
    expect(await const WheexChipKey().isAvailable(), isA<bool>());
  });
}
