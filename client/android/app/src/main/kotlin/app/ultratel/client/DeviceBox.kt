package app.ultratel.client

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.Process
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Background workers only. Local CAS does not prove remote rollback protection
 * or replace signed authorization.
 */
internal class DeviceBox(context: Context) {
    private val app = context.applicationContext

    private companion object {
        val lock = Any()
        const val NAMESPACE = "app.ultratel.box.v1"
        const val STORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val NONCE = 12
        const val TAG = 16
        const val HEADER = 1 + NONCE
        const val LIMIT = 8192
        const val MLS_LIMIT = 32 * 1024 * 1024
        const val MODE = 384 // 0600
    }

    private fun limit(slot: String): Int = if (slot == "mls") MLS_LIMIT else LIMIT

    internal fun read(slot: String): ByteArray? {
        check(slot != "entry")
        return readSlot(slot)
    }

    internal fun readEntry(access: Any): ByteArray? {
        check(EntryRecord.holds(access))
        return readSlot("entry")
    }

    private fun readSlot(slot: String): ByteArray? {
        var result: ByteArray? = null
        try {
            guarded(slot) { file -> result = load(file, slot) }
            return result
        } catch (_: Exception) {
            result?.fill(0)
            throw IllegalStateException()
        }
    }

    internal fun swap(slot: String, expected: ByteArray?, next: ByteArray?): Boolean {
        check(slot != "entry")
        return swapSlot(slot, expected, next)
    }

    internal fun swapEntry(access: Any, expected: ByteArray?, next: ByteArray): Boolean {
        check(EntryRecord.holds(access))
        return swapSlot("entry", expected, next)
    }

    private fun swapSlot(slot: String, expected: ByteArray?, next: ByteArray?): Boolean {
        var previous: ByteArray? = null
        var replacement: ByteArray? = null
        return try {
            guarded(slot) { file ->
                val maxSize = limit(slot)
                check(expected == null || expected.size in 1..maxSize)
                check(next == null || next.size in 1..maxSize)
                previous = expected?.copyOf()
                replacement = next?.copyOf()
                val current = load(file, slot)
                try {
                    if (!same(current, previous) || same(current, replacement)) {
                        return@guarded false
                    }
                    requireUnlocked()
                    val value = replacement
                    if (value == null) {
                        check(current != null)
                        checked(file, false)
                        Os.remove(file.path)
                        syncDirectory(file.parentFile!!)
                    } else {
                        val sealed = seal(slot, value, current == null)
                        try {
                            replace(file, sealed, current == null)
                        } finally {
                            sealed.fill(0)
                        }
                    }
                    val verified = load(file, slot)
                    try {
                        same(verified, value)
                    } finally {
                        verified?.fill(0)
                    }
                } finally {
                    current?.fill(0)
                }
            }
        } catch (_: Exception) {
            false
        } finally {
            previous?.fill(0)
            replacement?.fill(0)
        }
    }

    private fun same(a: ByteArray?, b: ByteArray?): Boolean =
        if (a == null || b == null) a == null && b == null else MessageDigest.isEqual(a, b)

    private fun requireUnlocked() {
        check(Build.VERSION.SDK_INT >= 28)
        val manager = checkNotNull(app.getSystemService(KeyguardManager::class.java))
        check(manager.isDeviceSecure && !manager.isDeviceLocked && !manager.isKeyguardLocked)
    }

    private fun <T> guarded(slot: String, action: (File) -> T): T = synchronized(lock) {
        try {
            requireUnlocked()
            check(slot == "catalog" || slot == "session" || slot == "restart" || slot == "private" || slot == "mls" || slot == "entry")
            val dir = app.noBackupFilesDir
            val stat = Os.lstat(dir.path)
            check(OsConstants.S_ISDIR(stat.st_mode) && stat.st_uid == Process.myUid())
            check(dir.canonicalFile == dir.absoluteFile)
            val mutex = File(dir, "$NAMESPACE.lock")
            val existing = checked(mutex, true)
            val flags = if (existing == null) OsConstants.O_CREAT or OsConstants.O_EXCL else 0
            opened(mutex, OsConstants.O_RDWR or flags, existing) { fd ->
                FileOutputStream(fd).use { stream ->
                    stream.channel.lock().use {
                        match(Os.fstat(fd), checkNotNull(checked(mutex, false)))
                        requireUnlocked()
                        action(File(dir, "$NAMESPACE.$slot"))
                    }
                }
            }
        } finally {
            requireUnlocked()
        }
    }

    private fun validate(stat: StructStat) {
        check(OsConstants.S_ISREG(stat.st_mode) && stat.st_uid == Process.myUid())
        check(stat.st_nlink == 1L && (stat.st_mode and 0x1ff) == MODE)
    }

    private fun checked(file: File, allowMissing: Boolean): StructStat? {
        val stat = try {
            Os.lstat(file.path)
        } catch (e: ErrnoException) {
            if (allowMissing && e.errno == OsConstants.ENOENT) return null
            throw e
        }
        validate(stat)
        return stat
    }

    private fun match(actual: StructStat, expected: StructStat) {
        validate(actual)
        check(actual.st_dev == expected.st_dev && actual.st_ino == expected.st_ino)
    }

    private fun <T> opened(file: File, flags: Int, existing: StructStat?, action: (FileDescriptor) -> T): T {
        val fd = Os.open(file.path, flags or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC, MODE)
        try {
            val actual = Os.fstat(fd)
            if (existing != null) match(actual, existing)
            match(actual, checkNotNull(checked(file, false)))
            return action(fd)
        } finally {
            Os.close(fd)
        }
    }

    private fun load(file: File, slot: String): ByteArray? {
        val stat = checked(file, true) ?: return null
        check(stat.st_size in (HEADER + TAG + 1).toLong()..(HEADER + TAG + limit(slot)).toLong())
        val frame = ByteArray(stat.st_size.toInt())
        try {
            opened(file, OsConstants.O_RDONLY, stat) { fd ->
                var offset = 0
                while (offset < frame.size) {
                    val count = Os.read(fd, frame, offset, frame.size - offset)
                    check(count > 0)
                    offset += count
                }
                check(Os.read(fd, ByteArray(1), 0, 1) == 0)
                check(Os.fstat(fd).st_size == stat.st_size)
            }
            check(frame[0] == VERSION)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            val params = GCMParameterSpec(TAG * 8, frame, 1, NONCE)
            cipher.init(Cipher.DECRYPT_MODE, key(slot, false), params)
            cipher.updateAAD(aad(slot))
            val plain = cipher.doFinal(frame, HEADER, frame.size - HEADER)
            if (plain.size != frame.size - HEADER - TAG) {
                plain.fill(0)
                throw IllegalStateException()
            }
            return plain
        } finally {
            frame.fill(0)
        }
    }

    private fun aad(slot: String) = "$NAMESPACE\u0000$slot\u0000$VERSION".toByteArray(Charsets.UTF_8)

    private fun key(slot: String, create: Boolean): SecretKey {
        val alias = "$NAMESPACE.$slot"
        val store = KeyStore.getInstance(STORE).apply { load(null) }
        val secret = if (store.containsAlias(alias)) {
            store.getKey(alias, null) as SecretKey
        } else {
            check(create && Build.VERSION.SDK_INT >= 28)
            requireUnlocked()
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUnlockedDeviceRequired(true)
                .build()
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).run {
                init(spec)
                generateKey()
            }
        }
        check(secret.algorithm == KeyProperties.KEY_ALGORITHM_AES && secret.encoded == null)
        val info = SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE)
            .getKeySpec(secret, KeyInfo::class.java) as KeyInfo
        check(info.keystoreAlias == alias && info.keySize == 256)
        check(info.origin == KeyProperties.ORIGIN_GENERATED)
        check(info.purposes == (KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT))
        check(info.blockModes.single() == KeyProperties.BLOCK_MODE_GCM)
        check(info.encryptionPaddings.single() == KeyProperties.ENCRYPTION_PADDING_NONE)
        requireHardwareKey(info)
        return secret
    }

    private fun seal(slot: String, value: ByteArray, create: Boolean): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key(slot, create))
        val iv = checkNotNull(cipher.iv)
        try {
            val params = cipher.parameters.getParameterSpec(GCMParameterSpec::class.java)
            check(iv.size == NONCE && params.tLen == TAG * 8 && iv.contentEquals(params.iv))
            cipher.updateAAD(aad(slot))
            val encrypted = cipher.doFinal(value)
            try {
                check(encrypted.size == value.size + TAG)
                return ByteArray(HEADER + encrypted.size).also {
                    it[0] = VERSION
                    iv.copyInto(it, 1)
                    encrypted.copyInto(it, HEADER)
                }
            } finally {
                encrypted.fill(0)
            }
        } finally {
            iv.fill(0)
        }
    }

    private fun replace(file: File, frame: ByteArray, absent: Boolean) {
        val dir = file.parentFile!!
        val temp = File(dir, "${file.name}.${SecureRandom().nextLong()}.tmp")
        val written = opened(temp, OsConstants.O_WRONLY or OsConstants.O_CREAT or OsConstants.O_EXCL, null) { fd ->
            var offset = 0
            while (offset < frame.size) {
                val count = Os.write(fd, frame, offset, frame.size - offset)
                check(count > 0)
                offset += count
            }
            Os.fsync(fd)
            Os.fstat(fd).also { check(it.st_size == frame.size.toLong()) }
        }
        match(checkNotNull(checked(temp, false)), written)
        check((checked(file, true) == null) == absent)
        requireUnlocked()
        Os.rename(temp.path, file.path)
        syncDirectory(dir)
    }

    private fun syncDirectory(dir: File) {
        val fd = Os.open(dir.path, OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC, 0)
        try {
            val stat = Os.fstat(fd)
            check(OsConstants.S_ISDIR(stat.st_mode) && stat.st_uid == Process.myUid())
            Os.fsync(fd)
        } finally {
            Os.close(fd)
        }
    }
}

// Shared by the sealed journal and signing key. The legacy flag is the
// platform signal on API 28-30 only. An unknown level cannot prove custody.
internal fun requireHardwareKey(info: KeyInfo) {
    check(Build.VERSION.SDK_INT >= 28)
    if (Build.VERSION.SDK_INT >= 31) {
        val level = info.securityLevel
        check(level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
            level == KeyProperties.SECURITY_LEVEL_STRONGBOX)
    } else {
        @Suppress("DEPRECATION")
        val backed = info.isInsideSecureHardware
        check(backed)
    }
}
