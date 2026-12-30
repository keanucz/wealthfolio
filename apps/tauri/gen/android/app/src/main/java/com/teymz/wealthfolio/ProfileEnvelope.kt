package com.teymz.wealthfolio

import androidx.annotation.RequiresApi
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// This class also runs in JVM tests with disposable software keys. In the app
// only the AndroidKeyStore provider can supply the key or authorise doFinal.
@RequiresApi(30)
internal object ProfileEnvelope {
  private const val VERSION: Byte = 1
  private const val IV_BYTES = 12
  private const val TAG_BYTES = 16
  private const val VALUE_BYTES = 64
  private const val CIPHER = "AES/GCM/NoPadding"

  fun alias(id: String): String {
    require(UUID.fromString(id).toString() == id)
    return "local.profile.biometric.v1.$id"
  }

  fun encrypt(key: SecretKey): Cipher =
    Cipher.getInstance(CIPHER).apply { init(Cipher.ENCRYPT_MODE, key) }

  private fun decode(wrapped: String): ByteArray {
    require(wrapped.length in 1..256)
    val bytes = Base64.getDecoder().decode(wrapped)
    require(bytes.size == 1 + IV_BYTES + VALUE_BYTES + TAG_BYTES && bytes[0] == VERSION)
    return bytes
  }

  fun decrypt(key: SecretKey, wrapped: String): Cipher {
    val bytes = decode(wrapped)
    return Cipher.getInstance(CIPHER).apply {
      init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, bytes, 1, IV_BYTES))
    }
  }

  fun seal(cipher: Cipher, id: String, value: String): String {
    require(value.matches(Regex("[0-9a-f]{64}")))
    val bytes = value.toByteArray(Charsets.US_ASCII)
    try {
      require(cipher.iv.size == IV_BYTES)
      cipher.updateAAD(alias(id).toByteArray(Charsets.US_ASCII))
      val data = byteArrayOf(VERSION) + cipher.iv + cipher.doFinal(bytes)
      return Base64.getEncoder().encodeToString(data)
    } finally {
      bytes.fill(0)
    }
  }

  fun unseal(cipher: Cipher, id: String, wrapped: String): String {
    val bytes = decode(wrapped)
    cipher.updateAAD(alias(id).toByteArray(Charsets.US_ASCII))
    val value = cipher.doFinal(bytes, 1 + IV_BYTES, VALUE_BYTES + TAG_BYTES)
    try {
      require(value.size == VALUE_BYTES)
      return value.toString(Charsets.US_ASCII)
    } finally {
      value.fill(0)
    }
  }
}
