package app.ultratel.client

import android.content.Context
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Background, in-process owner of DeviceBox("entry"). This is a bounded anchor,
 * never a channel or storage for credentials. The immutable sealed row must be
 * durable before its opaque locator is advanced. A local CAS cannot detect a
 * restore of the entire box.
 */
internal class EntryRecord private constructor(
    installation: ByteArray,
    private val epoch: Long,
    private val platform: String,
    private val authority: Authority
) : AutoCloseable {
    internal class Snapshot(val revision: Long, val anchor: ByteArray)
    internal enum class Use { OPEN, READ, LIVE, ADVANCE, TRANSITION, CONFIRM, APPEND_ROW, READ_ROW }
    internal class Request(val owner: Any, val use: Use)

    // Only the independent verifier produces these. A null frame is a signed
    // assertion of never provisioned at revision zero, not a missing proof.
    internal class VerifiedHead(
        val request: Request,
        val platform: String,
        val installation: ByteArray,
        val epoch: Long,
        val revision: Long,
        val frame: ByteArray?
    )

    internal class VerifiedRow(val head: VerifiedHead, val packetSha256: ByteArray)

    private class Pending(packet: ByteArray, val digest: ByteArray) {
        val next = packet.copyOfRange(EntryJournal.HEADER - RECORD, EntryJournal.HEADER)
        fun clear() {
            digest.fill(0)
            next.fill(0)
        }
    }

    /**
     * Required compiled provider. Bind the exact owner by identity to the
     * signed installed digest, AN build, origin, epoch and device key. On
     * every use independently verify current policy, permission, revocation,
     * freshness and the signed monotonic head outside DeviceBox. Authorize
     * must fetch that head independently of the app's local bytes. Return
     * the exact Request with each verified result. Its identity correlates
     * this invocation only and cannot authenticate a head by itself.
     *
     * advance atomically authenticates and spends the one-use transition
     * permit for this owner and exact old/new frames, verifies the sealed
     * row and advances the independent head before returning its signed
     * result. Never silently provision a missing head or retry a write.
     * revoke must cover even partial claims, fence uncertain writes against
     * new admission until independently reconciled and never undo the head.
     * Input arrays are borrowed only for each synchronous call.
     */
    internal interface Authority {
        fun claim(owner: Any, installation: ByteArray, epoch: Long): Boolean
        fun authorize(request: Request): VerifiedHead
        // Independently authenticate the entire URJ1 packet, including the
        // 205-byte associated data, and return its exact digest and live
        // certified head on this request. APPEND_ROW requires the issuer's
        // outstanding, unspent proposal. READ_ROW permits only that proposal
        // or a member of the authenticated current chain. Neither call spends
        // a permit, advances a head, decrypts for the caller or grants access.
        fun journal(request: Request, packet: ByteArray): VerifiedRow
        fun advance(request: Request, previous: ByteArray?, next: ByteArray): VerifiedHead
        fun revoke(owner: Any, uncertain: Boolean): Boolean
    }

    internal companion object {
        private val gate = Any()
        private var active: Any? = null
        private var fenced = false
        // Kept entirely inside this class. The provider sees a separate owner.
        private val access = Any()
        internal fun holds(candidate: Any): Boolean = candidate === access
        private const val MAGIC = 0x55455201 // UER, format 1
        private const val HEADER = 4 + 32 + 8 + 8 + 2
        private const val ENTRY = 0x554c4501 // ULE1
        private const val JOURNAL = 0x55524a01 // URJ1
        private const val RECORD = HEADER + 44
        private const val MAX_NUMBER = 9007199254740991L

        internal fun open(
            context: Context,
            installation: ByteArray,
            epoch: Long,
            platform: String,
            authority: Authority
        ): EntryRecord {
            check(installation.size == 32 && epoch in 1..MAX_NUMBER)
            check(platform == "AN" || platform == "TA")
            val record = EntryRecord(installation, epoch, platform, authority)
            check(record.identity.any { it != 0.toByte() })
            record.start(context)
            return record
        }
    }

    private val owner = Any()
    private val identity = installation.copyOf()
    private lateinit var box: DeviceBox
    private lateinit var journal: EntryJournal
    private var floor: ByteArray? = null
    private var pending: Pending? = null
    private var busy = false
    private var closed = false
    private var uncertain = false

    private fun start(context: Context) = guarded(opening = true) {
        val borrowed = identity.copyOf()
        try {
            check(authority.claim(owner, borrowed, epoch))
        } finally {
            borrowed.fill(0)
        }
        checkpoint()
        box = DeviceBox(context)
        journal = EntryJournal(access, context, ::checkpoint)
        checkpoint()
        floor = box.readEntry(access)
        checkpoint()
        sample(Use.OPEN)
        Unit
    }

    internal fun read(): Snapshot? = guarded {
        val revision = sample(Use.READ)
        floor?.let { Snapshot(revision, it.copyOfRange(HEADER, it.size)) }
    }

    // Candidate is the unexported identity passed to Authority.claim. The
    // caller never selects a path or receives a filesystem capability.
    internal fun append(candidate: Any, locator: ByteArray, encrypted: ByteArray): Boolean = guarded {
        check(candidate === owner && locator.size == 32)
        check(encrypted.size in (EntryJournal.HEADER + 1)..EntryJournal.MAX_PACKET)
        val key = locator.copyOf()
        val packet = encrypted.copyOf()
        try {
            sample(Use.READ)
            val digest = authenticate(Use.APPEND_ROW, key, packet)
            checkpoint()
            uncertain = true
            journal.append(key, packet)
            sample(Use.READ)
            confirmPacket(key, packet)
            pending?.clear()
            pending = Pending(packet, digest)
            true
        } finally {
            key.fill(0)
            packet.fill(0)
        }
    }

    // The resident opens the complete parent chain on a cold read. Never
    // require an ancestor's revision to equal the current monotonic head.
    internal fun read(candidate: Any, locator: ByteArray): ByteArray {
        var borrowed: ByteArray? = null
        try {
            val result = guarded {
                check(candidate === owner && locator.size == 32)
                val key = locator.copyOf()
                try {
                    sample(Use.READ)
                    val packet = journal.read(key)
                    borrowed = packet
                    authenticate(Use.READ_ROW, key, packet)
                    confirmPacket(key, packet)
                    packet
                } finally {
                    key.fill(0)
                }
            }
            borrowed = null
            return result
        } finally {
            borrowed?.fill(0)
        }
    }

    // The authority can synchronously invalidate the row it just observed.
    // Only the private storage check remains between proof and publication.
    private fun confirmPacket(key: ByteArray, expected: ByteArray) {
        val actual = journal.read(key)
        try {
            check(same(actual, expected))
            checkpoint()
        } finally {
            actual.fill(0)
        }
    }

    private fun authenticate(use: Use, locator: ByteArray, packet: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256").digest(packet)
        val revision = revisionOf(floor)
        val row = validatePacket(packet, locator, null)
        if (use == Use.APPEND_ROW) check(row == revision + 1)
        if (use == Use.READ_ROW && row > revision) check(same(pending?.digest, digest))
        val request = Request(owner, use)
        val copy = packet.copyOf()
        try {
            checkpoint()
            val proof = authority.journal(request, copy)
            verify(request, proof.head, floor, revision)
            check(same(proof.packetSha256, digest))
            verifyStored(floor)
            return digest
        } finally {
            copy.fill(0)
        }
    }

    private fun validatePacket(bytes: ByteArray, locator: ByteArray, expected: ByteArray?): Long {
        val data = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        check(data.int == JOURNAL)
        val flag = data.get().toInt()
        check(flag in 0..1 && data.int == bytes.size - EntryJournal.HEADER)
        val parent = ByteArray(RECORD)
        val next = ByteArray(RECORD)
        try {
            data.get(parent).get(next)
            val revision = revisionOf(next)
            check(expected == null || same(next, expected))
            check(locator.indices.all { next[RECORD - 32 + it] == locator[it] })
            if (flag == 0) {
                check(revision == 1L && parent.all { it == 0.toByte() })
            } else {
                check(revisionOf(parent) + 1 == revision)
                check(locator.indices.any { parent[RECORD - 32 + it] != locator[it] })
            }
            val current = revisionOf(floor)
            check(revision <= current + 1)
            if (revision == current) check(same(next, floor))
            if (revision > current) check(same(if (flag == 0) null else parent, floor))
            return revision
        } finally {
            parent.fill(0)
            next.fill(0)
        }
    }

    // A digest pins the exact append across later reads. It never substitutes
    // for the issuer's live transition permit, including after withdrawal.
    private fun requirePending(next: ByteArray) {
        val reservation = checkNotNull(pending)
        check(same(reservation.next, next))
        val key = next.copyOfRange(RECORD - 32, RECORD)
        try {
            val packet = journal.read(key)
            try {
                validatePacket(packet, key, next)
                check(same(reservation.digest, MessageDigest.getInstance("SHA-256").digest(packet)))
            } finally {
                packet.fill(0)
            }
        } finally {
            key.fill(0)
        }
    }

    internal fun live(): Boolean = try {
        guarded {
            sample(Use.LIVE)
            true
        }
    } catch (_: Exception) {
        false
    }

    internal fun advance(expectedRevision: Long, anchor: ByteArray): Long = guarded {
        check(expectedRevision >= 0 && expectedRevision < MAX_NUMBER)
        check(anchor.size == RECORD - HEADER)
        val revision = expectedRevision + 1
        // Freeze caller bytes before the first external sample.
        val next = ByteBuffer.allocate(HEADER + anchor.size).order(ByteOrder.BIG_ENDIAN)
            .putInt(MAGIC).put(identity).putLong(epoch).putLong(revision)
            .putShort(anchor.size.toShort()).put(anchor).array()
        var installed = false
        try {
            check(sample(Use.ADVANCE) == expectedRevision)
            val previous = floor
            requirePending(next)
            authorizeTransition(previous, next, revision)
            // The transition callback is the last external authority before CAS.
            // A failed re-read fences this writer without moving the local anchor.
            verifyStored(previous)
            requirePending(next)
            checkpoint()
            check(box.swapEntry(access, previous, next))
            checkpoint()
            verifyStored(next)
            authorize(Use.CONFIRM, next, revision)
            requirePending(next)
            verifyStored(next)
            floor = next
            pending?.clear()
            pending = null
            installed = true
            previous?.fill(0)
            revision
        } finally {
            if (!installed) next.fill(0)
        }
    }

    private fun authorizeTransition(previous: ByteArray?, next: ByteArray, revision: Long) {
        val old = previous?.copyOf()
        val replacement = next.copyOf()
        try {
            checkpoint()
            // A throw, lost owner, failed CAS or failed readback after this
            // point is ambiguous. Only final publication clears the fence.
            val request = Request(owner, Use.TRANSITION)
            uncertain = true
            verify(request, authority.advance(request, old, replacement), next, revision)
        } finally {
            old?.fill(0)
            replacement.fill(0)
        }
    }

    private fun sample(use: Use): Long {
        val expected = floor
        val revision = revisionOf(expected)
        verifyStored(expected)
        authorize(use, expected, revision)
        verifyStored(expected)
        return revision
    }

    private fun authorize(use: Use, expected: ByteArray?, revision: Long) {
        val request = Request(owner, use)
        checkpoint()
        verify(request, authority.authorize(request), expected, revision)
    }

    private fun verify(request: Request, head: VerifiedHead, expected: ByteArray?, revision: Long) {
        checkpoint()
        check(head.request === request && head.platform == platform && head.epoch == epoch)
        check(head.installation.size == 32 && MessageDigest.isEqual(head.installation, identity))
        check(head.revision == revision && same(head.frame, expected))
    }

    private fun verifyStored(expected: ByteArray?) {
        checkpoint()
        val actual = box.readEntry(access)
        try {
            checkpoint()
            check(same(actual, expected))
        } finally {
            actual?.fill(0)
        }
    }

    private fun same(a: ByteArray?, b: ByteArray?): Boolean =
        if (a == null || b == null) a == null && b == null
        else a.size == b.size && MessageDigest.isEqual(a, b)

    private fun revisionOf(frame: ByteArray?): Long {
        if (frame == null) return 0
        check(frame.size == RECORD)
        val input = ByteBuffer.wrap(frame).order(ByteOrder.BIG_ENDIAN)
        check(input.int == MAGIC)
        val binding = ByteArray(32)
        try {
            input.get(binding)
            check(MessageDigest.isEqual(identity, binding))
        } finally {
            binding.fill(0)
        }
        check(input.long == epoch)
        val revision = input.long
        check(revision in 1..MAX_NUMBER && input.short.toInt() == input.remaining())
        check(input.int == ENTRY && input.long == revision)
        check((input.position() until frame.size).any { frame[it] != 0.toByte() })
        return revision
    }

    private fun checkpoint() = synchronized(gate) {
        check(active === owner && busy && !closed)
    }

    // No external code executes under the gate. A nested operation poisons
    // this owner. Its outermost frame retains the slot through revocation.
    private fun <T> guarded(opening: Boolean = false, action: () -> T): T {
        synchronized(gate) {
            if (opening) {
                check(!fenced && active == null)
                active = owner
            }
            check(active === owner && !closed)
            if (busy) {
                closed = true
                throw IllegalStateException()
            }
            busy = true
        }
        var published = false
        try {
            val result = action()
            synchronized(gate) {
                check(active === owner && busy && !closed)
                uncertain = false
                busy = false
                published = true
            }
            return result
        } catch (_: Exception) {
            throw IllegalStateException()
        } finally {
            if (!published) {
                synchronized(gate) {
                    closed = true
                    busy = false
                }
                retire()
            }
        }
    }

    override fun close() {
        synchronized(gate) {
            if (closed || active !== owner) return
            closed = true
            if (busy) return
        }
        retire()
    }

    private fun retire() {
        var released = false
        try {
            released = authority.revoke(owner, uncertain)
        } catch (_: Exception) {
            // A failed retirement permanently fences this process.
        } finally {
            identity.fill(0)
            pending?.clear()
            pending = null
            floor?.fill(0)
            floor = null
            synchronized(gate) {
                if (!released || active !== owner) fenced = true
                if (active === owner) active = null
            }
        }
    }
}
