package app.ultratel.client

import android.os.SystemClock
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.URI
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec

// The measured embedder provides immutable release pins independently of
// exchange. The image digest covers the installed code, catalog and modules.
internal class JournalPins(
    val platform: String,
    origin: String,
    installation: ByteArray,
    val epoch: Long,
    image: ByteArray,
    apkSigner: ByteArray,
    devicePoint: ByteArray,
    issuerSpki: ByteArray
) {
    private val identity = installation.copyOf()
    private val signer = apkSigner.copyOf()
    private val point = devicePoint.copyOf()
    private val imageHash = image.copyOf()
    private val encoded = issuerSpki.copyOf()
    private val issuer: ECPublicKey
    private val prefix: ByteArray

    init {
        require(platform == "AN" || platform == "TA")
        val host = requireNotNull(URI(origin).parseServerAuthority().host)
        val labels = host.split('.')
        require(origin == "https://$host" && host.length in 1..253 && labels.size >= 2 &&
            labels.last().matches(Regex("[a-z]{2,63}")) &&
            labels.all { it.matches(Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) &&
                !it.startsWith("xn--") })
        require(epoch in 1L..MAX_REVISION)
        require(listOf(identity, signer, imageHash).all { it.size == 32 && it.nonzero() })
        require(point.size == 65 && point[0] == 4.toByte())
        issuer = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded)) as ECPublicKey
        val p = AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec("secp256r1"))
        }.getParameterSpec(ECParameterSpec::class.java)
        val actual = issuer.params
        require(actual.curve == p.curve && actual.generator == p.generator &&
            actual.order == p.order && actual.cofactor == p.cofactor &&
            issuer.encoded.contentEquals(encoded))
        // Reject a device signing key substituted for the independent issuer.
        val x = java.math.BigInteger(1, point.copyOfRange(1, 33))
        val y = java.math.BigInteger(1, point.copyOfRange(33, 65))
        require(issuer.w != java.security.spec.ECPoint(x, y))
        prefix = wire {
            field("app.ultratel.resident.v1")
            field("staging")
            field(platform)
            field("0.5.0+5")
            field(origin)
            write(identity)
            writeLong(epoch)
            write(imageHash)
            write(signer)
            write(point)
            write(sha256(encoded))
        }
    }

    fun installation() = identity.copyOf()
    fun device() = point.copyOf()
    fun matchesSigner(certificate: ByteArray) = MessageDigest.isEqual(signer, sha256(certificate))
    fun header() = prefix.copyOf()

    fun verify(request: ByteArray, response: ByteArray, size: Int) {
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(issuer)
        verifier.update(request)
        verifier.update(response, 0, size)
        check(verifier.verify(response, size, response.size - size))
    }
}

private const val MAX_REVISION = 9007199254740991L
private const val RECORD = 98
private fun ByteArray.nonzero() = any { it != 0.toByte() }
private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
private fun wire(encode: DataOutputStream.() -> Unit): ByteArray {
    val bytes = ByteArrayOutputStream()
    DataOutputStream(bytes).use { it.encode() }
    return bytes.toByteArray()
}
private fun DataOutputStream.field(value: String) {
    field(value.toByteArray(Charsets.US_ASCII))
}
private fun DataOutputStream.field(value: ByteArray?) {
    writeShort(value?.size ?: 0)
    if (value != null) write(value)
}

/**
 * Synchronous measured supervisor, no channel. Both arguments are borrowed.
 * All numbers big endian. field = u16 length + bytes, strings ASCII.
 * Request = JournalPins prefix above, owner[32], challenge[32], field(operation),
 * field(previous UER), field(next UER), field(SHA256(URJ1)), field(decision).
 * Missing fields are empty. LIVE, READ and CERTIFIED bind any pending proposal. Other non-row probes send no local head. A row digest
 * names one unique reservation. Decision[32] binds the canonical approved
 * projection on ADVANCE, TRANSITION, CONFIRM, ACK_PUBLISHED and RELEASE.
 * Reply = increasing u64 serial, u64 secure UTC microseconds, u64 exclusive
 * expiry microseconds, 1 (certified pristine) or 2 + UER[98], followed by
 * DER P-256 SHA256withECDSA over request || reply before signature.
 *
 * Sign success only. CLAIM acquires exclusive ownership across processes.
 * Every positive operation rechecks measurement, pinned hardware, permissions,
 * release and revocation. The signer samples secure UTC itself and bounds
 * expiry by every applicable grant. APPEND_ROW verifies the sealed proposal.
 * READ_ROW authenticates membership in the committed chain or this exact
 * staged proposal. Both authenticate the entire packet and 205-byte AAD.
 * HOLD locks the durable proposal, its inputs and independent head through
 * RELEASE. TRANSITION verifies the canonical decision and atomically spends
 * the permit and advances that head. REFUSE and WITHDRAW consume without
 * advance. ACK_* attest actual durable disposition. CLOSE or FENCE releases
 * all locks even on partial claim. FENCE blocks readmission until reconciled.
 */
internal fun interface JournalSupervisor {
    fun exchange(request: ByteArray, encrypted: ByteArray?): ByteArray
}

// Only outbound, already verified evidence. No incoming object grants rights.
internal class JournalReceipt(
    val request: ByteArray,
    val response: ByteArray,
    val utcMicros: Long,
    val record: ByteArray?
)

internal class EntryAuthority(
    private val pins: JournalPins,
    private val supervisor: JournalSupervisor
) : EntryRecord.Authority {
    private enum class State { EMPTY, STAGED, HELD, VOTED, SWAPPED, PUBLISHED, REFUSED, CONFIRMED }
    private class Row(val previous: ByteArray?, val next: ByteArray, val digest: ByteArray)
    private class Limit(val start: Long, val at: Long, val until: Long) {
        fun remaining(now: Long): Long {
            check(now >= start)
            return until - at - (now - start) / 1000
        }

        fun checkAt(now: Long) {
            check(remaining(now) > 0)
        }
    }

    private val random = SecureRandom()
    private fun nonce() = ByteArray(32).also { random.nextBytes(it); check(it.nonzero()) }
    private val ownerId = nonce()
    private val installation = pins.installation()
    private var captured: Any? = null
    private var sequence = 0L
    private var utc = 0L
    private var current: ByteArray? = null
    private var latest: Limit? = null
    private var held: Limit? = null
    private var earliest: Limit? = null
    private var pending: Row? = null
    private var decision: ByteArray? = null
    private var state = State.EMPTY
    private var dirty = false
    @Volatile private var stopped = false
    @Volatile private var uncertain = false
    @Volatile var released = false
        private set

    fun interrupt(unknown: Boolean) {
        if (unknown) uncertain = true
        stopped = true
    }

    fun checkpoint() {
        check(!stopped)
        val now = SystemClock.elapsedRealtimeNanos()
        checkNotNull(latest).checkAt(now)
        earliest?.checkAt(now)
    }

    // Keep the hold and the tighter independent wall and elapsed
    // limits until after all protected reads and the final owner gate.
    fun finishTurn() {
        checkpoint()
        if (state == State.EMPTY) {
            check(pending == null && held == null && decision == null)
            earliest = null
        }
    }

    private fun probe(): Row? {
        if (state == State.EMPTY) {
            check(pending == null && decision == null)
            return null
        }
        val row = checkNotNull(pending)
        val prior = revision(row.previous)
        val committed = state == State.SWAPPED || state == State.PUBLISHED ||
            state == State.CONFIRMED && decision != null
        check(prior < MAX_REVISION && revision(row.next) == prior + 1 &&
            row.digest.size == 32 && row.digest.nonzero() &&
            (state == State.VOTED || committed) == (decision != null) &&
            current.contentEquals(if (committed) row.next else row.previous))
        return row
    }

    private fun revision(frame: ByteArray?): Long {
        if (frame == null) return 0
        check(frame.size == RECORD)
        val input = ByteBuffer.wrap(frame)
        check(input.int == 0x55455201)
        val binding = ByteArray(32)
        input.get(binding)
        check(MessageDigest.isEqual(installation, binding) && input.long == pins.epoch)
        val n = input.long
        check(n in 1L..MAX_REVISION && input.short.toInt() == 44 &&
            input.int == 0x554c4501 && input.long == n)
        check((input.position() until RECORD).any { frame[it] != 0.toByte() })
        return n
    }

    private fun issue(
        operation: String,
        row: Row? = null,
        packet: ByteArray? = null,
        expected: ByteArray? = current
    ): JournalReceipt {
        val terminal = operation == "CLOSE" || operation == "FENCE"
        check(terminal || !stopped)
        val request = wire {
            write(pins.header())
            write(ownerId)
            write(nonce())
            field(operation)
            field(row?.previous)
            field(row?.next)
            field(row?.digest)
            field(if (row === pending && row != null) decision else null)
        }
        val start = SystemClock.elapsedRealtimeNanos()
        if (!terminal) {
            earliest?.checkAt(start)
            check(!stopped)
        }
        val copy = request.copyOf()
        val raw = try {
            val returned = supervisor.exchange(copy, packet)
            check(returned.size in 33..195)
            returned.copyOf()
        } finally {
            copy.fill(0)
        }
        val input = ByteBuffer.wrap(raw)
        val serial = input.long
        val at = input.long
        val until = input.long
        val head = when (input.get().toInt()) {
            1 -> null
            2 -> ByteArray(RECORD).also { input.get(it) }
            else -> throw IllegalStateException()
        }
        check(input.remaining() in 8..72)
        pins.verify(request, raw, input.position())
        check(serial > sequence && at in 1L..253402300799999999L &&
            at >= utc && until > at && until <= 253402300799999999L)
        val nextRevision = revision(head)
        val horizon = if (terminal) until else minOf(until, held?.until ?: until,
            if (earliest == null) until else checkNotNull(latest).until)
        check(at < horizon)
        val window = Limit(start, at, horizon)
        val finish = SystemClock.elapsedRealtimeNanos()
        window.checkAt(finish)
        if (terminal) {
            val prior = revision(current)
            check(nextRevision > prior || head.contentEquals(current))
        } else {
            check(!stopped)
            if (operation != "CLAIM") check(head.contentEquals(expected))
            // A later secure UTC observation can shorten the monotonic
            // publication budget. A stalled clock can never extend it.
            // Keep the cumulative absolute limit even if an earlier
            // response is still the tighter monotonic constraint.
            if (held != null) held = window
            val bound = earliest
            if (bound != null) {
                bound.checkAt(finish)
                // Compare at the same clock sample. Equal whole microsecond
                // values need the remainder, otherwise a later receipt can
                // extend the original limit by up to 999 nanoseconds.
                val next = window.remaining(finish)
                val prior = bound.remaining(finish)
                if (next < prior || next == prior &&
                    (finish - window.start) % 1000L > (finish - bound.start) % 1000L) {
                    earliest = window
                }
            } else {
                earliest = window
            }
        }
        current = head
        latest = window
        sequence = serial
        utc = at
        return JournalReceipt(request, raw, at, head?.copyOf())
    }

    override fun claim(owner: Any, installation: ByteArray, epoch: Long): Boolean {
        check(captured == null && pins.epoch == epoch && this.installation.contentEquals(installation))
        captured = owner
        dirty = true
        issue("CLAIM")
        dirty = false
        return true
    }

    fun owner(): Any = checkNotNull(captured)

    private fun head(request: EntryRecord.Request): EntryRecord.VerifiedHead {
        checkpoint()
        return EntryRecord.VerifiedHead(
            request, pins.platform, installation.copyOf(), pins.epoch, revision(current), current?.copyOf()
        )
    }

    override fun authorize(request: EntryRecord.Request): EntryRecord.VerifiedHead {
        check(request.owner === owner())
        when (request.use) {
            EntryRecord.Use.OPEN -> issue("OPEN")
            EntryRecord.Use.READ -> issue("READ", probe())
            EntryRecord.Use.LIVE -> issue("LIVE", probe())
            EntryRecord.Use.ADVANCE -> {
                check(state == State.VOTED)
                issue("ADVANCE", checkNotNull(pending))
            }
            EntryRecord.Use.CONFIRM -> {
                check(state == State.SWAPPED)
                issue("CONFIRM", checkNotNull(pending))
                state = State.PUBLISHED
            }
            else -> throw IllegalStateException()
        }
        return head(request)
    }

    override fun journal(request: EntryRecord.Request, packet: ByteArray): EntryRecord.VerifiedRow {
        check(request.owner === owner())
        val append = request.use == EntryRecord.Use.APPEND_ROW
        check(append || request.use == EntryRecord.Use.READ_ROW)
        check(packet.size in (EntryJournal.HEADER + 1)..EntryJournal.MAX_PACKET)
        val input = ByteBuffer.wrap(packet)
        check(input.int == 0x55524a01)
        val flag = input.get().toInt()
        check(flag in 0..1 && input.int == packet.size - EntryJournal.HEADER)
        val parent = ByteArray(RECORD)
        val next = ByteArray(RECORD)
        input.get(parent).get(next)
        if (flag == 0) check(!parent.nonzero())
        val previous = if (flag == 0) null else parent
        val n = revision(next)
        check(n == revision(previous) + 1)
        val row = Row(previous, next, sha256(packet))
        val floor = revision(current)
        if (append) {
            check(state == State.EMPTY && n == floor + 1 && previous.contentEquals(current))
            dirty = true
        } else if (n > floor) {
            val outstanding = checkNotNull(pending)
            check(state == State.STAGED || state == State.HELD)
            check(n == floor + 1 && previous.contentEquals(current) &&
                next.contentEquals(outstanding.next) && row.digest.contentEquals(outstanding.digest))
        } else if (n == floor) {
            check(next.contentEquals(current))
            pending?.let {
                if (next.contentEquals(it.next)) check(row.digest.contentEquals(it.digest))
            }
        }
        issue(if (append) "APPEND_ROW" else "READ_ROW", row, packet)
        check(MessageDigest.isEqual(row.digest, sha256(packet)))
        if (append) {
            pending = row
            state = State.STAGED
        }
        return EntryRecord.VerifiedRow(head(request), row.digest.copyOf())
    }

    fun certified(): JournalReceipt = issue("CERTIFIED", probe())

    private fun staged(digest: ByteArray): Row {
        val row = checkNotNull(pending)
        check(state == State.STAGED && digest.contentEquals(row.digest))
        return row
    }

    fun stagedLocator(digest: ByteArray): ByteArray = staged(digest).next.copyOfRange(66, RECORD)

    fun withdraw(digest: ByteArray) {
        issue("WITHDRAW", staged(digest))
        clearRow()
    }

    fun hold(digest: ByteArray): Long {
        val row = staged(digest)
        val stamp = issue("HOLD", row)
        held = checkNotNull(latest)
        state = State.HELD
        return stamp.utcMicros
    }

    fun vote(expected: Long, anchor: ByteArray, commitment: ByteArray) {
        checkpoint()
        val row = checkNotNull(pending)
        check(state == State.HELD && expected == revision(current) &&
            anchor.contentEquals(row.next.copyOfRange(54, RECORD)))
        decision = commitment.copyOf().also { check(it.size == 32 && it.nonzero()) }
        state = State.VOTED
    }

    override fun advance(
        request: EntryRecord.Request,
        previous: ByteArray?,
        next: ByteArray
    ): EntryRecord.VerifiedHead {
        val row = checkNotNull(pending)
        check(request.owner === owner() && request.use == EntryRecord.Use.TRANSITION &&
            state == State.VOTED && decision != null &&
            previous.contentEquals(current) && previous.contentEquals(row.previous) &&
            next.contentEquals(row.next) && revision(next) == revision(previous) + 1)
        issue("TRANSITION", row, expected = next)
        state = State.SWAPPED
        return head(request)
    }

    fun refuse() {
        check(state == State.HELD && decision == null)
        issue("REFUSE", checkNotNull(pending))
        state = State.REFUSED
    }

    fun confirm(): JournalReceipt {
        check(state == State.PUBLISHED || state == State.REFUSED)
        val operation = if (state == State.PUBLISHED) "ACK_PUBLISHED" else "ACK_REFUSED"
        val result = issue(operation, checkNotNull(pending))
        state = State.CONFIRMED
        return result
    }

    fun release() {
        check(state == State.CONFIRMED)
        issue("RELEASE", checkNotNull(pending))
        clearRow()
    }

    private fun clearRow() {
        decision?.fill(0)
        decision = null
        pending = null
        held = null
        dirty = false
        state = State.EMPTY
    }

    override fun revoke(owner: Any, uncertain: Boolean): Boolean {
        if (captured !== owner) return false
        val fence = !stopped || uncertain || this.uncertain || dirty
        stopped = true
        captured = null
        try {
            issue(if (fence) "FENCE" else "CLOSE")
            released = true
            return true
        } finally {
            clearRow()
            current = null
            ownerId.fill(0)
            installation.fill(0)
        }
    }
}
