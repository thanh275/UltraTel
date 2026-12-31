package app.ultratel.client

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Looper

/**
 * Private Android resident for the compiled supervisor. Use a serial background
 * worker. There is one EntryRecord and one captured owner across the physical
 * anchor, its immutable EntryJournal, certified head and publication lock.
 */
internal class JournalOwner private constructor(
    private val record: EntryRecord,
    private val authority: EntryAuthority
) : AutoCloseable {
    internal companion object {
        @Suppress("DEPRECATION")
        fun open(context: Context, pins: JournalPins, supervisor: JournalSupervisor): JournalOwner {
            check(Build.VERSION.SDK_INT >= 28 && Looper.myLooper() !== Looper.getMainLooper())
            val app = context.applicationContext
            check(app.packageName == "app.ultratel.client" && !app.isDeviceProtectedStorage)
            check((app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0)
            val pkg = app.packageManager.getPackageInfo(
                app.packageName, PackageManager.GET_SIGNING_CERTIFICATES
            )
            check(pkg.versionName == "0.5.0" && pkg.longVersionCode == 5L)
            val info = checkNotNull(pkg.signingInfo)
            val certificate = checkNotNull(info.apkContentsSigners).single()
            check(pins.matchesSigner(certificate.toByteArray()))

            val authority = EntryAuthority(pins, supervisor)
            val record = EntryRecord.open(app, pins.installation(), pins.epoch, pins.platform, authority)
            var ready = false
            try {
                // Non-null expected point forces DeviceProof to check an
                // existing hardware key. Never create a key during startup.
                val proof = DeviceProof(app, record::live, {
                    authority.certified().utcMicros / 1_000_000L
                }, pins.device())
                check(proof.provision().contentEquals(pins.device()))
                check(record.live())
                authority.finishTurn()
                return JournalOwner(record, authority).also { ready = true }
            } catch (_: Exception) {
                throw IllegalStateException()
            } finally {
                if (!ready) {
                    authority.interrupt(true)
                    record.close()
                }
            }
        }
    }

    private val gate = Any()
    private var busy = false
    private var closed = false
    private var held: Publication? = null
    private var decision: (() -> ByteArray?)? = null

    // Never hold the local monitor across a host call. Reentry poisons both
    // frames. A racing close removes admission immediately and leaves physical
    // cleanup to the outer frame, which still owns the process-wide slot.
    private fun <T> runOwned(lock: Publication? = null, action: () -> T): T {
        synchronized(gate) {
            check(!closed && (lock == null || lock === held))
            if (busy || Looper.myLooper() === Looper.getMainLooper()) {
                closed = true
                authority.interrupt(true)
                if (busy) throw IllegalStateException()
            }
            busy = true
        }
        var returned = false
        try {
            synchronized(gate) { check(!closed) }
            val result = action()
            synchronized(gate) {
                check(!closed)
                authority.finishTurn()
                busy = false
                returned = true
            }
            return result
        } catch (_: Exception) {
            throw IllegalStateException()
        } finally {
            if (!returned) {
                synchronized(gate) {
                    closed = true
                    busy = false
                    decision = null
                    held = null
                    authority.interrupt(true)
                }
                record.close()
            }
        }
    }

    fun read(): EntryRecord.Snapshot? = runOwned { record.read() }

    fun certified(): JournalReceipt = runOwned {
        check(record.live())
        authority.certified()
    }

    fun sampleUtcMicros(): Long = certified().utcMicros

    fun append(locator: ByteArray, encrypted: ByteArray): Boolean = runOwned {
        check(held == null)
        record.append(authority.owner(), locator, encrypted)
    }

    fun readJournal(locator: ByteArray): ByteArray {
        var borrowed: ByteArray? = null
        try {
            val value = runOwned {
                record.read(authority.owner(), locator).also { borrowed = it }
            }
            borrowed = null
            return value
        } finally {
            borrowed?.fill(0)
        }
    }

    fun withdraw(packetDigest: ByteArray) = runOwned {
        check(held == null)
        authority.withdraw(packetDigest)
        check(record.live())
    }

    // The measured binding supplies JournalPublication.takeDecision for this
    // exact URJ1 digest. A non-null result is the supervisor's opaque 32-byte
    // commitment to the canonical frame. Only a signed transition can spend it.
    fun hold(packetDigest: ByteArray, takeDecision: () -> ByteArray?): Publication = runOwned {
        check(held == null && packetDigest.size == 32)
        val pinned = packetDigest.copyOf()
        // Read through EntryRecord to authenticate the durable packet and
        // exact digest again. The physical transition also rechecks it.
        val locator = authority.stagedLocator(pinned)
        try {
            record.read(authority.owner(), locator).fill(0)
        } finally {
            locator.fill(0)
        }
        val at = authority.hold(pinned)
        synchronized(gate) {
            check(!closed)
            decision = takeDecision
            Publication(at).also { held = it }
        }
    }

    internal inner class Publication internal constructor(val utcMicros: Long) {
        private var confirmed = false
        private var finished = false

        private fun decide(): ByteArray? {
            check(held === this)
            authority.checkpoint()
            val once = synchronized(gate) {
                check(!closed && held === this)
                checkNotNull(decision).also { decision = null }
            }
            val result = once()
            authority.checkpoint()
            return result
        }

        fun advance(expectedRevision: Long, anchor: ByteArray): Long = runOwned(this) {
            check(anchor.size == 44)
            val bytes = anchor.copyOf()
            val commitment = checkNotNull(decide())
            authority.vote(expectedRevision, bytes, commitment)
            record.advance(expectedRevision, bytes)
        }

        fun refuse(): Boolean = runOwned(this) {
            check(decide() == null)
            authority.refuse()
            true
        }

        fun confirm(): JournalReceipt = runOwned(this) {
            check(held === this && decision == null && !confirmed)
            check(record.live())
            authority.confirm().also { confirmed = true }
        }

        // Terminal revocation also drains the durable lock. A late release
        // never addresses a newer reservation on this or another owner.
        fun release(): Boolean {
            synchronized(gate) {
                if (finished) return true
                if (closed) return authority.released
                if (held !== this) return false
            }
            return runOwned(this) {
                check(held === this && confirmed)
                authority.release()
                synchronized(gate) {
                    held = null
                    finished = true
                }
                true
            }
        }
    }

    fun fence(uncertain: Boolean): Boolean {
        synchronized(gate) {
            if (closed) return authority.released
            closed = true
            authority.interrupt(uncertain || busy)
            if (busy) return false
            decision = null
            held = null
        }
        record.close()
        return authority.released
    }

    override fun close() {
        fence(false)
    }
}
