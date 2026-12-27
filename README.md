# wheex_chip_key

Keep an SSH key inside the phone's security chip. The private key is created in the **iOS Secure Enclave** or the **Android Keystore** (StrongBox when the phone has it), never leaves the chip, and can't be copied or exported. Every signature needs Face ID, Touch ID or a strong fingerprint.

Built for [Wheex Code](https://code.wheex.app), an SSH client for iPhone and Android, and usable in any Flutter app that needs a hardware-backed signing key.

## What it does

- Creates an **ECDSA P-256** key under an alias you choose.
- Returns the public key (65-byte uncompressed point).
- Signs data after a biometric prompt and returns a DER signature.
- Deletes the key.
- Turns the public key into an SSH public key blob or an `authorized_keys` line, and a DER signature into an SSH signature blob, so it plugs straight into an SSH library such as [dartssh2](https://pub.dev/packages/dartssh2).

## Requirements

| | Minimum | Notes |
|---|---|---|
| iOS | 15.0 | A device with a Secure Enclave. Not available in the Simulator. |
| Android | API 28 | Uses StrongBox when available, otherwise the TEE. Needs a strong (Class 3) biometric. |

**iOS:** add a Face ID reason to `Info.plist`:

```xml
<key>NSFaceIDUsageDescription</key>
<string>Unlock your SSH key.</string>
```

**Android:** your `MainActivity` must extend `FlutterFragmentActivity` so the biometric prompt can show:

```kotlin
import io.flutter.embedding.android.FlutterFragmentActivity

class MainActivity : FlutterFragmentActivity()
```

## Usage

```dart
import 'package:wheex_chip_key/wheex_chip_key.dart';

const chip = WheexChipKey();

if (await chip.isAvailable()) {
  // Create the key once and give the server its public half.
  final point = await chip.createKey('server-1');
  final line = WheexChipKey.authorizedKeysLine(point, comment: 'my-phone');
  // Add `line` to ~/.ssh/authorized_keys on the server.

  // Later: sign with a biometric prompt.
  final der = await chip.sign('server-1', data, reason: 'Sign in to server-1');
  final sshSig = WheexChipKey.sshSignatureBlob(der);
}
```

### With dartssh2

```dart
final point = (await chip.publicKey('server-1'))!;
final identity = SSHIdentity.custom(
  WheexChipKey.sshKeyType,
  publicKey: SSHRawHostKey(WheexChipKey.sshPublicKeyBlob(point)),
  signer: (data) async => SSHRawSignature(
    WheexChipKey.sshKeyType,
    WheexChipKey.sshSignatureBlob(
      await chip.sign('server-1', data, reason: 'Sign in to server-1'),
    ),
  ),
);
```

## Errors

Failures throw `ChipKeyException` with a `code`:

| Code | Meaning |
|---|---|
| `unavailable` | No secure hardware or no biometric set up |
| `no_key` | No key under that alias |
| `cancelled` | The person dismissed the biometric prompt |
| `auth_failed` | The biometric check failed |
| `invalidated` | The key can no longer be used and must be created again |
| `no_activity` | Android only: no `FragmentActivity` to show the prompt |
| `failed` | Anything else; see `message` |

## Licence

MIT. Made by [Malibu Pixel](https://malibupixel.com).
