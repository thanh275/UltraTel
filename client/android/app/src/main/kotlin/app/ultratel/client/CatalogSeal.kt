package app.ultratel.client

import android.content.Context
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

internal class CatalogSeal(
    context: Context,
    key: ByteArray,
    digest: ByteArray,
    private val platform: String,
    private val build: String,
    private val origin: String
) {
    private val box = DeviceBox(context)
    private val pinnedKey: ByteArray
    private val pinnedDigest: ByteArray

    init {
        require(key.size == 32 && digest.size == 32)
        require(platform == "AN" || platform == "TA")
        // Check the complete installed image before accepting any signed
        // record. Only versionName participates in update-policy ordering.
        val app = context.applicationContext
        require(app.packageName == "app.ultratel.client")
        @Suppress("DEPRECATION")
        val installed = app.packageManager.getPackageInfo(app.packageName, 0)
        @Suppress("DEPRECATION")
        val number = if (android.os.Build.VERSION.SDK_INT >= 28) {
            installed.longVersionCode
        } else {
            installed.versionCode.toLong()
        }
        require(build == "0.5.0+5" && installed.packageName == app.packageName &&
            installed.versionName == "0.5.0" && number == 5L)
        require(origin.length <= 8192 && Regex("https://[A-Za-z0-9.:-]+").matches(origin))
        pinnedKey = key.copyOf()
        pinnedDigest = digest.copyOf()
        if (pinnedKey.all { it == 0.toByte() } || pinnedDigest.all { it == 0.toByte() }) {
            pinnedKey.fill(0)
            pinnedDigest.fill(0)
            throw IllegalArgumentException()
        }
    }

    fun commit(body: ByteArray, signature: ByteArray, now: Long): ByteArray {
        check(body.size in 1..8192 && signature.size == 64)
        val message = body.copyOf()
        val proof = signature.copyOf()
        var accepted = false
        try {
            check(message.all { it >= 0 })
            val hash = MessageDigest.getInstance("SHA-256").digest(message)
            try {
                check(MessageDigest.isEqual(hash, pinnedDigest))
            } finally {
                hash.fill(0)
            }
            val encoded = byteArrayOf(
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
            ) + pinnedKey
            try {
                val publicKey = KeyFactory.getInstance("Ed25519")
                    .generatePublic(X509EncodedKeySpec(encoded))
                val verifier = Signature.getInstance("Ed25519")
                verifier.initVerify(publicKey)
                verifier.update(message)
                check(verifier.verify(proof))
            } finally {
                encoded.fill(0)
            }
            val wire = Cursor(message)
            wire.expect("""{"domain":"ultratel.client.v1","environment":"staging","platform":"$platform","build":"$build","origin":"$origin","revision":"""" )
            val revision = wire.decimal()
            wire.expect("\",\"from\":\"")
            val from = wire.decimal()
            wire.expect("\",\"until\":\"")
            val until = wire.decimal()
            wire.expect("\"}")
            check(wire.finished())
            check(from <= now && now < until && until <= 253402300799L && until - from <= 86400L)
            commitFloor(revision)
            accepted = true
            return message
        } catch (_: Exception) {
            throw IllegalStateException()
        } finally {
            proof.fill(0)
            if (!accepted) message.fill(0)
        }
    }

    private fun commitFloor(revision: Long) {
        val digits = revision.toString()
        val next = ByteArray(digits.length + 65)
        try {
            for (i in digits.indices) next[i] = digits[i].code.toByte()
            next[digits.length] = '.'.code.toByte()
            val hex = "0123456789abcdef"
            for (i in pinnedDigest.indices) {
                val value = pinnedDigest[i].toInt() and 255
                val offset = digits.length + 1 + 2 * i
                next[offset] = hex[value ushr 4].code.toByte()
                next[offset + 1] = hex[value and 15].code.toByte()
            }
            val previous = box.read("catalog")
            try {
                if (previous != null) {
                    val floor = Cursor(previous)
                    val oldRevision = floor.decimal()
                    floor.expect(".")
                    floor.requireDigest()
                    check(oldRevision <= revision)
                    if (oldRevision == revision) {
                        check(MessageDigest.isEqual(previous, next))
                    } else {
                        check(box.swap("catalog", previous, next))
                    }
                } else {
                    check(box.swap("catalog", null, next))
                }
                val stored = checkNotNull(box.read("catalog"))
                try {
                    check(MessageDigest.isEqual(stored, next))
                } finally {
                    stored.fill(0)
                }
            } finally {
                previous?.fill(0)
            }
        } finally {
            next.fill(0)
        }
    }

    private class Cursor(private val bytes: ByteArray) {
        private var position = 0

        fun finished() = position == bytes.size

        fun expect(text: String) {
            check(text.length <= bytes.size - position)
            for (char in text) check(bytes[position++].toInt() == char.code)
        }

        fun decimal(): Long {
            check(!finished() && bytes[position].toInt() in 49..57)
            var value = 0L
            while (!finished()) {
                val digit = bytes[position].toInt() - 48
                if (digit !in 0..9) break
                value = value * 10 + digit
                check(value <= 9007199254740991L)
                position++
            }
            return value
        }

        fun requireDigest() {
            check(bytes.size - position == 64)
            var nonzero = false
            while (!finished()) {
                val char = bytes[position++].toInt()
                check(char in 48..57 || char in 97..102)
                if (char != 48) nonzero = true
            }
            check(nonzero)
        }
    }
}
