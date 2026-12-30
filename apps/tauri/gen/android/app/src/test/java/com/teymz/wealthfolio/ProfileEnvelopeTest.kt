package com.teymz.wealthfolio

import java.util.Base64
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test

// JVM round-trip tests use a fresh disposable key. They do not exercise
// AndroidKeyStore, the system prompt or biometric hardware.
class ProfileEnvelopeTest {
  private val id = UUID.randomUUID().toString()
  private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
  private val dummy = "0123456789abcdef".repeat(4)
  private fun wrap() = ProfileEnvelope.seal(ProfileEnvelope.encrypt(key), id, dummy)

  @Test fun roundTripUsesFreshIvAndRequiresTheOriginalAlias() {
    val wrapped = wrap()
    assertNotEquals(wrapped, wrap())
    assertEquals(dummy, ProfileEnvelope.unseal(ProfileEnvelope.decrypt(key, wrapped), id, wrapped))
    assertThrows(AEADBadTagException::class.java) {
      ProfileEnvelope.unseal(ProfileEnvelope.decrypt(key, wrapped), UUID.randomUUID().toString(), wrapped)
    }
  }

  @Test fun invalidRecordsAndNonProfileKeysAreRejected() {
    val encoded = Base64.getDecoder().decode(wrap())
    encoded[0] = 2
    val unknown = Base64.getEncoder().encodeToString(encoded)
    for (input in listOf("", "malformed", "A".repeat(257), unknown)) {
      assertThrows(IllegalArgumentException::class.java) { ProfileEnvelope.decrypt(key, input) }
    }
    for (input in listOf("other", "0-0-0-0-0", " $id", "local.profile.biometric.v1.$id")) {
      assertThrows(IllegalArgumentException::class.java) { ProfileEnvelope.alias(input) }
    }
    assertThrows(IllegalArgumentException::class.java) {
      ProfileEnvelope.seal(ProfileEnvelope.encrypt(key), id, "wrong shape")
    }
  }

  @Test fun corruptedPayloadIsRejected() {
    val bytes = Base64.getDecoder().decode(wrap())
    bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
    val wrapped = Base64.getEncoder().encodeToString(bytes)
    assertThrows(AEADBadTagException::class.java) {
      ProfileEnvelope.unseal(ProfileEnvelope.decrypt(key, wrapped), id, wrapped)
    }
  }
}
