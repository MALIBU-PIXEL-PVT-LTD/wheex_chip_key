package app.wheex.wheex_chip_key

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

class WheexChipKeyPlugin : FlutterPlugin, MethodCallHandler, ActivityAware {
  private lateinit var channel: MethodChannel
  private lateinit var context: Context
  private var activity: FragmentActivity? = null

  override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
    context = binding.applicationContext
    channel = MethodChannel(binding.binaryMessenger, "wheex_chip_key")
    channel.setMethodCallHandler(this)
  }

  override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
    channel.setMethodCallHandler(null)
  }

  override fun onAttachedToActivity(binding: ActivityPluginBinding) {
    activity = binding.activity as? FragmentActivity
  }

  override fun onDetachedFromActivityForConfigChanges() { activity = null }

  override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
    activity = binding.activity as? FragmentActivity
  }

  override fun onDetachedFromActivity() { activity = null }

  override fun onMethodCall(call: MethodCall, result: Result) {
    try {
      when (call.method) {
        "isAvailable" -> result.success(isAvailable())
        "createKey" -> result.success(createKey(alias(call)))
        "publicKey" -> result.success(publicKey(alias(call)))
        "deleteKey" -> {
          keyStore().deleteEntry(name(alias(call)))
          result.success(null)
        }
        "sign" -> sign(
          alias(call),
          call.argument<ByteArray>("data") ?: throw IllegalArgumentException("Missing data"),
          call.argument<String>("reason") ?: "Sign in to your server",
          result,
        )
        else -> result.notImplemented()
      }
    } catch (e: Exception) {
      result.error("failed", e.message ?: e.toString(), null)
    }
  }

  private fun alias(call: MethodCall): String =
    call.argument<String>("alias")?.takeIf { it.isNotEmpty() }
      ?: throw IllegalArgumentException("Missing alias")

  private fun name(alias: String) = "app.wheex.chipkey.$alias"

  private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

  private fun isAvailable(): Boolean =
    BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

  private fun spec(alias: String, strongBox: Boolean): KeyGenParameterSpec =
    KeyGenParameterSpec.Builder(name(alias), KeyProperties.PURPOSE_SIGN)
      .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256)
      .setUserAuthenticationRequired(true)
      .setInvalidatedByBiometricEnrollment(false)
      .apply {
        if (Build.VERSION.SDK_INT >= 30) {
          setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
          @Suppress("DEPRECATION")
          setUserAuthenticationValidityDurationSeconds(-1)
        }
        if (strongBox) setIsStrongBoxBacked(true)
      }
      .build()

  private fun createKey(alias: String): ByteArray {
    if (!isAvailable()) throw IllegalStateException("No strong fingerprint or face unlock set up")
    val ks = keyStore()
    if (ks.containsAlias(name(alias))) ks.deleteEntry(name(alias))
    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
    try {
      kpg.initialize(spec(alias, strongBox = true))
      kpg.generateKeyPair()
    } catch (e: StrongBoxUnavailableException) {
      // No StrongBox chip: fall back to the phone's TEE (still hardware-backed).
      kpg.initialize(spec(alias, strongBox = false))
      kpg.generateKeyPair()
    }
    return publicKey(alias)!!
  }

  private fun publicKey(alias: String): ByteArray? {
    val key = keyStore().getCertificate(name(alias))?.publicKey as? ECPublicKey ?: return null
    return byteArrayOf(0x04) + fixed32(key.w.affineX) + fixed32(key.w.affineY)
  }

  private fun fixed32(n: BigInteger): ByteArray {
    val b = n.toByteArray()
    return when {
      b.size == 32 -> b
      b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
      else -> ByteArray(32 - b.size) + b
    }
  }

  private fun sign(alias: String, data: ByteArray, reason: String, result: Result) {
    val act = activity
      ?: return result.error("no_activity", "MainActivity must extend FlutterFragmentActivity", null)
    val entry = keyStore().getEntry(name(alias), null) as? KeyStore.PrivateKeyEntry
      ?: return result.error("no_key", "No key named $alias", null)
    val sig = Signature.getInstance("SHA256withECDSA")
    try {
      sig.initSign(entry.privateKey)
    } catch (e: KeyPermanentlyInvalidatedException) {
      return result.error("invalidated", "Key no longer usable; make a new one", null)
    }

    var done = false
    fun finish(block: () -> Unit) { if (!done) { done = true; block() } }

    val prompt = BiometricPrompt(act, ContextCompat.getMainExecutor(act),
      object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
          finish {
            try {
              val s = r.cryptoObject?.signature ?: throw IllegalStateException("No signature object")
              s.update(data)
              result.success(s.sign())
            } catch (e: Exception) {
              result.error("failed", e.message ?: e.toString(), null)
            }
          }
        }

        override fun onAuthenticationError(code: Int, msg: CharSequence) {
          finish {
            val cancelled = code == BiometricPrompt.ERROR_USER_CANCELED ||
              code == BiometricPrompt.ERROR_NEGATIVE_BUTTON || code == BiometricPrompt.ERROR_CANCELED
            result.error(if (cancelled) "cancelled" else "auth_failed", msg.toString(), null)
          }
        }
      })

    val info = BiometricPrompt.PromptInfo.Builder()
      .setTitle(reason)
      .setNegativeButtonText("Cancel")
      .setAllowedAuthenticators(BIOMETRIC_STRONG)
      .build()
    prompt.authenticate(info, BiometricPrompt.CryptoObject(sig))
  }
}
