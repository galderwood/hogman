package network.hogman.mobile.core

import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceKeyStoreTest {

    private fun generateTestAesKey(): SecretKey {
        val gen = KeyGenerator.getInstance("AES")
        gen.init(256, SecureRandom())
        return gen.generateKey()
    }

    @Test
    fun wrapAndUnwrapV1EnforcesVersionAndAad() {
        val kek = generateTestAesKey()
        val dek = ByteArray(32) { (it + 1).toByte() }

        val blob = DeviceKeyStore.wrapDekWithKey(kek, dek)
        assertEquals(61, blob.size)
        assertEquals(0x01.toByte(), blob[0])

        val unwrapped = DeviceKeyStore.unwrapDekWithKey(kek, blob)
        assertFalse(unwrapped.isLegacy)
        assertArrayEquals(dek, unwrapped.dek)

        // Flipping the version prefix byte must fail.
        val badVer = blob.copyOf().also { it[0] = 0x02 }
        assertThrows(IllegalArgumentException::class.java) {
            DeviceKeyStore.unwrapDekWithKey(kek, badVer)
        }

        // Tampering with ciphertext/tag must fail GCM authentication.
        val badTag = blob.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xff).toByte() }
        assertThrows(AEADBadTagException::class.java) {
            DeviceKeyStore.unwrapDekWithKey(kek, badTag)
        }
    }

    @Test
    fun legacyUnversionedBlobUnwrapsAsLegacyAndRewrapsToV1() {
        val kek = generateTestAesKey()
        val dek = ByteArray(32) { (0x80 + it).toByte() }

        // Produce a legacy 60-byte blob (12-byte IV + ciphertext + 16-byte tag, no AAD).
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, kek)
        val iv = cipher.iv
        val ct = cipher.doFinal(dek)
        val legacyBlob = ByteArray(iv.size + ct.size)
        System.arraycopy(iv, 0, legacyBlob, 0, iv.size)
        System.arraycopy(ct, 0, legacyBlob, iv.size, ct.size)
        assertEquals(60, legacyBlob.size)

        val unwrapped = DeviceKeyStore.unwrapDekWithKey(kek, legacyBlob)
        assertTrue(unwrapped.isLegacy)
        assertArrayEquals(dek, unwrapped.dek)

        val upgraded = DeviceKeyStore.wrapDekWithKey(kek, unwrapped.dek)
        assertEquals(61, upgraded.size)
        val roundTripped = DeviceKeyStore.unwrapDekWithKey(kek, upgraded)
        assertFalse(roundTripped.isLegacy)
        assertArrayEquals(dek, roundTripped.dek)
    }
}
