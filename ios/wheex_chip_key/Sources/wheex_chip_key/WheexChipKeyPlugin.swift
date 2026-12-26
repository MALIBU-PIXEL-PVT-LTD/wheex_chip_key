import CryptoKit
import Flutter
import LocalAuthentication
import Security
import UIKit

public class WheexChipKeyPlugin: NSObject, FlutterPlugin {
  public static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(name: "wheex_chip_key", binaryMessenger: registrar.messenger())
    registrar.addMethodCallDelegate(WheexChipKeyPlugin(), channel: channel)
  }

  private let queue = DispatchQueue(label: "app.wheex.chipkey")

  private struct ChipError: Error {
    let code: String
    let message: String
  }

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    let reply: (Any?) -> Void = { value in DispatchQueue.main.async { result(value) } }
    queue.async {
      do {
        switch call.method {
        case "isAvailable":
          reply(Self.available())
        case "createKey":
          reply(FlutterStandardTypedData(bytes: try self.createKey(try Self.alias(args))))
        case "publicKey":
          reply(try self.publicKey(try Self.alias(args)).map { FlutterStandardTypedData(bytes: $0) })
        case "sign":
          guard let data = args["data"] as? FlutterStandardTypedData else {
            throw ChipError(code: "failed", message: "Missing data")
          }
          let reason = args["reason"] as? String ?? "Sign in to your server"
          reply(FlutterStandardTypedData(bytes: try self.sign(try Self.alias(args), data.data, reason)))
        case "deleteKey":
          SecItemDelete(Self.query(try Self.alias(args)) as CFDictionary)
          reply(nil)
        default:
          reply(FlutterMethodNotImplemented)
        }
      } catch let e as ChipError {
        reply(FlutterError(code: e.code, message: e.message, details: nil))
      } catch {
        reply(FlutterError(code: "failed", message: error.localizedDescription, details: nil))
      }
    }
  }

  private static func available() -> Bool {
    #if targetEnvironment(simulator)
      return false
    #else
      var err: NSError?
      return SecureEnclave.isAvailable
        && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    #endif
  }

  private static func alias(_ args: [String: Any]) throws -> String {
    guard let a = args["alias"] as? String, !a.isEmpty else {
      throw ChipError(code: "failed", message: "Missing alias")
    }
    return a
  }

  private static func tag(_ alias: String) -> Data { "app.wheex.chipkey.\(alias)".data(using: .utf8)! }

  private static func query(_ alias: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag(alias),
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    ]
  }

  private func createKey(_ alias: String) throws -> Data {
    guard Self.available() else {
      throw ChipError(code: "unavailable", message: "No Secure Enclave or Face ID / Touch ID not set up")
    }
    SecItemDelete(Self.query(alias) as CFDictionary)
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      kCFAllocatorDefault,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      [.privateKeyUsage, .biometryAny],
      &error
    ) else { throw Self.cfError(error) }

    let attrs: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: Self.tag(alias),
        kSecAttrAccessControl as String: access,
      ],
    ]
    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else { throw Self.cfError(error) }
    return try Self.export(key)
  }

  private func loadKey(_ alias: String, context: LAContext? = nil) throws -> SecKey? {
    var q = Self.query(alias)
    q[kSecReturnRef as String] = true
    if let context { q[kSecUseAuthenticationContext as String] = context }
    var item: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let item else {
      throw ChipError(code: "failed", message: "Keychain error \(status)")
    }
    return (item as! SecKey)
  }

  private func publicKey(_ alias: String) throws -> Data? {
    guard let key = try loadKey(alias) else { return nil }
    return try Self.export(key)
  }

  private func sign(_ alias: String, _ data: Data, _ reason: String) throws -> Data {
    let context = LAContext()
    context.localizedReason = reason
    guard let key = try loadKey(alias, context: context) else {
      throw ChipError(code: "no_key", message: "No key named \(alias)")
    }
    var error: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data as CFData, &error) else {
      let e = error?.takeRetainedValue()
      let code = e.map { CFErrorGetCode($0) } ?? 0
      if code == Int(errSecUserCanceled) || code == LAError.userCancel.rawValue
        || code == LAError.appCancel.rawValue || code == LAError.systemCancel.rawValue
      {
        throw ChipError(code: "cancelled", message: "Cancelled")
      }
      throw ChipError(code: "auth_failed", message: e.map { String(describing: $0) } ?? "Signing failed")
    }
    return sig as Data
  }

  private static func export(_ key: SecKey) throws -> Data {
    var error: Unmanaged<CFError>?
    guard let pub = SecKeyCopyPublicKey(key),
      let raw = SecKeyCopyExternalRepresentation(pub, &error)
    else { throw cfError(error) }
    return raw as Data  // 0x04 || X || Y
  }

  private static func cfError(_ error: Unmanaged<CFError>?) -> ChipError {
    ChipError(code: "failed", message: error.map { String(describing: $0.takeRetainedValue()) } ?? "Unknown error")
  }
}
