package io.xudao.android.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import io.xudao.android.vpn.NativeErrorCode
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// The VPN provider resolver can open files anywhere under noBackupFilesDir.
// A separate directory alone cannot keep subscription credentials private.
internal class ProfileMetadata(
    val name: String,
    val url: String? = null,
    val globalNodes: Boolean = false,
    val available: Boolean = true,
) {
    fun forInstall(nodesOnly: Boolean, approved: Boolean): ProfileMetadata {
        if (!nodesOnly) return this
        checkProfile(approved && url != null && available, NativeErrorCode.SUBSCRIPTION_RULES)
        return ProfileMetadata(name, url, globalNodes = true)
    }

    fun useGlobal(status: Int): Boolean {
        checkProfile(available, NativeErrorCode.IO)
        if (status == NativeErrorCode.OK) return false
        checkProfile(status == NativeErrorCode.SUBSCRIPTION_RULES && url != null && globalNodes, status)
        return true
    }

    fun encrypt(file: String): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(file.encodeToByteArray())
        val policy = if (globalNodes) "\n$GLOBAL_NODES" else ""
        return cipher.iv + cipher.doFinal((name + "\n" + url.orEmpty() + policy).encodeToByteArray())
    }

    companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val ALIAS = "xudao.profile.metadata.v1"
        private const val STORE = "AndroidKeyStore"
        private const val IV_BYTES = 12
        private const val GLOBAL_NODES = "global-nodes-v1"
        private val key by lazy {
            val store = KeyStore.getInstance(STORE).apply { load(null) }
            store.getKey(ALIAS, null) as? SecretKey ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).run {
                init(
                    KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .build(),
                )
                generateKey()
            }
        }

        fun load(file: String, read: () -> ByteArray): ProfileMetadata {
            checkProfile(profileFiles.matches(file) || bundleFiles.matches(file))
            return try {
                decrypt(file, read())
            } catch (_: Exception) {
                // Keep the encrypted record intact if the key is only temporarily unavailable.
                ProfileMetadata(file.substringBefore('/'), available = false)
            }
        }

        private fun decrypt(file: String, bytes: ByteArray): ProfileMetadata {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, IV_BYTES))
            cipher.updateAAD(file.encodeToByteArray())
            val record = cipher.doFinal(bytes, IV_BYTES, bytes.size - IV_BYTES).decodeToString(throwOnInvalidSequence = true)
            return parseRecord(file, record)
        }

        // Legacy records have only a display name and an optional URL.
        internal fun parseRecord(file: String, record: String): ProfileMetadata {
            val fields = record.split('\n', limit = 3)
            checkProfile(fields.size >= 2)
            val url = fields[1].ifEmpty { null }
            if (url != null) {
                checkProfile(profileFiles.matches(file))
                subscriptionUri(url)
            }
            val approved = fields.size == 3
            if (approved) checkProfile(url != null && fields[2] == GLOBAL_NODES)
            return ProfileMetadata(profileName(fields[0]), url, approved)
        }
    }
}
