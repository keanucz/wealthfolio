package com.teymz.wealthfolio

import android.app.Activity
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyStore
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

private const val ERROR = "Biometric unlock unavailable"
private const val STORE = "AndroidKeyStore"

// The Rust plugin rejects webview calls. Check the origin here too so only
// run_mobile_plugin_async can submit or receive an encrypted profile value.
@TauriPlugin
class ProfileBiometricsPlugin(activity: Activity) : Plugin(activity) {
  private var host = activity as AppCompatActivity
  private val main = Handler(Looper.getMainLooper())
  private var pending: Request? = null

  private class Request(val invoke: Invoke) {
    val signal = CancellationSignal()
  }

  private companion object {
    // Serialise creation and deletion even when Android cancels a prompt
    // before the new key has finished generating.
    val worker = Executors.newSingleThreadExecutor()
  }

  private fun foreground() = !host.isFinishing && !host.isDestroyed &&
    host.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)

  private fun store() = KeyStore.getInstance(STORE).apply { load(null) }

  @RequiresApi(30)
  private fun available(activity: Activity): Boolean =
    activity.getSystemService(BiometricManager::class.java)
      ?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
      BiometricManager.BIOMETRIC_SUCCESS

  @RequiresApi(30)
  private fun decrypt(args: JSObject): Cipher {
    val alias = ProfileEnvelope.alias(args.getString("key"))
    val key = store().getKey(alias, null) as SecretKey
    return ProfileEnvelope.decrypt(key, args.getString("wrapped"))
  }

  @RequiresApi(30)
  private fun encrypt(id: String): Cipher {
    val alias = ProfileEnvelope.alias(id)
    check(!store().containsAlias(alias))
    val spec = KeyGenParameterSpec.Builder(
      alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setUserAuthenticationRequired(true)
      .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
      .setInvalidatedByBiometricEnrollment(true)
      .build()
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE)
    generator.init(spec)
    return ProfileEnvelope.encrypt(generator.generateKey())
  }

  @Command
  fun status(invoke: Invoke) {
    if (invoke.isContextual) return invoke.reject(ERROR)
    val activity = host
    worker.execute {
      if (Build.VERSION.SDK_INT < 30) {
        invoke.resolve(JSObject().put("available", false).put("ready", false))
        return@execute
      }
      val available = runCatching { available(activity) }.getOrDefault(false)
      val ready = available && runCatching {
        val args = invoke.getArgs()
        if (!args.has("key")) return@runCatching false
        decrypt(args)
        true
      }.getOrDefault(false)
      invoke.resolve(JSObject().put("available", available).put("ready", ready))
    }
  }

  @Command
  fun forget(invoke: Invoke) {
    if (invoke.isContextual) return invoke.reject(ERROR)
    if (Build.VERSION.SDK_INT < 30) return invoke.resolve()
    worker.execute {
      try {
        store().deleteEntry(ProfileEnvelope.alias(invoke.getArgs().getString("key")))
        invoke.resolve()
      } catch (_: Exception) {
        invoke.reject(ERROR)
      }
    }
  }

  @Command
  fun enrol(invoke: Invoke) = start(invoke, true)

  @Command
  fun open(invoke: Invoke) = start(invoke, false)

  private fun start(invoke: Invoke, enrolling: Boolean) {
    if (invoke.isContextual || Build.VERSION.SDK_INT < 30) return invoke.reject(ERROR)
    main.post {
      if (pending != null || !foreground()) {
        invoke.reject(ERROR)
        return@post
      }
      val request = Request(invoke)
      pending = request
      main.postAtTime({ cancel(request) }, request, android.os.SystemClock.uptimeMillis() + 60_000)
      val activity = host
      worker.execute {
        val prepared = runCatching {
          check(available(activity))
          val args = invoke.getArgs()
          if (enrolling) encrypt(args.getString("key")) else decrypt(args)
        }
        main.post {
          if (pending === request) {
            try {
              check(foreground() && host === activity)
              show(request, prepared.getOrThrow(), enrolling)
            } catch (_: Exception) {
              cancel(request)
            }
          }
        }
      }
    }
  }

  @RequiresApi(30)
  private fun show(request: Request, cipher: Cipher, enrolling: Boolean) {
    val title = if (enrolling) R.string.profile_biometric_enable else R.string.profile_biometric_open
    val prompt = BiometricPrompt.Builder(host)
      .setTitle(host.getString(title))
      .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
      .setNegativeButton(host.getString(android.R.string.cancel), host.mainExecutor) { _, _ ->
        cancel(request)
      }
      .build()

    val callback = object : BiometricPrompt.AuthenticationCallback() {
      override fun onAuthenticationError(code: Int, message: CharSequence) = cancel(request)

      // An unrecognised finger stays in the Android prompt for another attempt.
      override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
        if (pending !== request) return
        try {
          check(foreground())
          check(result.authenticationType == BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC)
          check(result.cryptoObject?.cipher === cipher)
          val args = request.invoke.getArgs()
          val id = args.getString("key")
          val value = if (enrolling) {
            ProfileEnvelope.seal(cipher, id, args.getString("value"))
          } else {
            ProfileEnvelope.unseal(cipher, id, args.getString("wrapped"))
          }
          pending = null
          main.removeCallbacksAndMessages(request)
          request.invoke.resolve(JSObject().put("value", value))
        } catch (_: Exception) {
          cancel(request)
        }
      }
    }
    prompt.authenticate(BiometricPrompt.CryptoObject(cipher), request.signal, host.mainExecutor, callback)
  }

  private fun cancel(request: Request) {
    if (pending !== request) return
    pending = null
    main.removeCallbacksAndMessages(request)
    request.signal.cancel()
    request.invoke.reject(ERROR)
  }

  override fun onResume(activity: AppCompatActivity) {
    if (activity is MainActivity) host = activity
  }

  override fun onPause(activity: AppCompatActivity) {
    if (activity === host) pending?.let { cancel(it) }
  }

  override fun onDestroy(activity: AppCompatActivity) = onPause(activity)
}
