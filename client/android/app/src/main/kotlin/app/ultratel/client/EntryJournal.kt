package app.ultratel.client

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import java.io.File
import java.io.FileDescriptor
import java.security.MessageDigest

/**
 * Storage only. A row never grants a right, even after a successful fsync.
 * The exclusive EntryRecord owner authenticates URJ1 on both boundaries.
 */
internal class EntryJournal(access: Any, context: Context, private val checkpoint: () -> Unit) {
    init {
        check(EntryRecord.holds(access))
    }

    private val app = context.applicationContext

    internal companion object {
        const val HEADER = 9 + 2 * 98
        // Native allocation ceiling for one sealed packet, separate from
        // the wire's unsigned length and the much smaller DeviceBox anchor.
        const val MAX_PACKET = HEADER + 32 * 1024 * 1024
        private const val READ_ONLY = 256 // 0400, even at creation
    }

    private fun unlocked() {
        check(Build.VERSION.SDK_INT >= 28 && !app.isDeviceProtectedStorage)
        val guard = checkNotNull(app.getSystemService(KeyguardManager::class.java))
        check(guard.isDeviceSecure && !guard.isDeviceLocked && !guard.isKeyguardLocked)
        checkpoint()
    }

    private fun directory(dir: File, pinned: StructStat) {
        val current = Os.lstat(dir.path)
        check(OsConstants.S_ISDIR(current.st_mode) && current.st_uid == Process.myUid())
        check((current.st_mode and 2) == 0)
        check(current.st_dev == pinned.st_dev && current.st_ino == pinned.st_ino)
        check(dir.absoluteFile == dir.canonicalFile)
    }

    private fun <T> at(locator: ByteArray, action: (String, FileDescriptor) -> T): T {
        check(locator.size == 32 && locator.any { it != 0.toByte() })
        val name = MessageDigest.getInstance("SHA-256").digest(locator)
            .joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
        unlocked()
        val dir = app.noBackupFilesDir
        val pinned = Os.lstat(dir.path)
        directory(dir, pinned)
        val flags = OsConstants.O_NONBLOCK or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC
        val root = Os.open(dir.path, OsConstants.O_RDONLY or flags, 0)
        try {
            val actual = Os.fstat(root)
            check(OsConstants.S_ISDIR(actual.st_mode) && actual.st_uid == Process.myUid())
            check(actual.st_dev == pinned.st_dev && actual.st_ino == pinned.st_ino)
            // Android Os has no openat. Use our own live directory descriptor
            // for relative access, never re-resolve a swappable parent path.
            val result = ParcelFileDescriptor.dup(root).use { lease ->
                checkpoint()
                action("/proc/self/fd/${lease.fd}/app.ultratel.journal.v1.$name", root)
            }
            directory(dir, pinned)
            unlocked()
            return result
        } finally {
            Os.close(root)
        }
    }

    private fun regular(stat: StructStat): StructStat {
        check(OsConstants.S_ISREG(stat.st_mode) && stat.st_uid == Process.myUid())
        check(stat.st_nlink == 1L && (stat.st_mode and 0xfff) == READ_ONLY)
        return stat
    }

    private fun match(expected: StructStat, actual: StructStat) {
        regular(actual)
        check(expected.st_dev == actual.st_dev && expected.st_ino == actual.st_ino)
        check(expected.st_size == actual.st_size)
    }

    private fun open(path: String, flags: Int): FileDescriptor =
        Os.open(path, flags or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC or OsConstants.O_NONBLOCK, READ_ONLY)

    private fun load(path: String, expected: StructStat, bytes: ByteArray) {
        val fd = open(path, OsConstants.O_RDONLY)
        try {
            match(expected, Os.fstat(fd))
            var offset = 0
            while (offset < bytes.size) {
                val n = Os.read(fd, bytes, offset, bytes.size - offset)
                check(n > 0)
                offset += n
            }
            check(Os.read(fd, ByteArray(1), 0, 1) == 0)
            match(expected, Os.fstat(fd))
            match(expected, Os.lstat(path))
        } finally {
            Os.close(fd)
        }
    }

    internal fun read(locator: ByteArray): ByteArray {
        var borrowed: ByteArray? = null
        try {
            val result = at(locator) { path, _ ->
                val stat = regular(Os.lstat(path))
                check(stat.st_size > HEADER && stat.st_size <= MAX_PACKET)
                ByteArray(stat.st_size.toInt()).also {
                    borrowed = it
                    load(path, stat, it)
                }
            }
            borrowed = null
            return result
        } finally {
            borrowed?.fill(0)
        }
    }

    // No rename, replacement, unlink or retry. On interruption even a short
    // unreferenced file permanently occupies its locator for reconciliation.
    internal fun append(locator: ByteArray, bytes: ByteArray) = at(locator) { path, root ->
        check(bytes.size in (HEADER + 1)..MAX_PACKET)
        val fd = open(path, OsConstants.O_WRONLY or OsConstants.O_CREAT or OsConstants.O_EXCL)
        val written: StructStat
        try {
            val empty = regular(Os.fstat(fd))
            check(empty.st_size == 0L)
            match(empty, Os.lstat(path))
            var offset = 0
            while (offset < bytes.size) {
                checkpoint()
                val n = Os.write(fd, bytes, offset, bytes.size - offset)
                check(n > 0)
                offset += n
            }
            Os.fsync(fd)
            written = regular(Os.fstat(fd))
            check(written.st_size == bytes.size.toLong())
            match(written, Os.lstat(path))
        } finally {
            Os.close(fd)
        }
        Os.fsync(root)
        val copy = ByteArray(bytes.size)
        try {
            load(path, written, copy)
            check(MessageDigest.isEqual(bytes, copy))
        } finally {
            copy.fill(0)
        }
    }
}
