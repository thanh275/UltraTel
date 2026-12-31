package app.ultratel.client

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import java.math.BigInteger
import java.net.URI
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec

internal class DeviceProof(
    context: Context,
    private val current: () -> Boolean,
    private val utcSeconds: () -> Long,
    expectedPoint: ByteArray?
) {
    private val app = context.applicationContext
    private val expected = expectedPoint?.copyOf()
    private val random = SecureRandom()

    private companion object {
        val lock = Any()
        const val STORE = "AndroidKeyStore"
        const val ALIAS = "app.ultratel.proof.v1"
        const val CURVE = "secp256r1"
        const val BODY_LIMIT = 4 * 1024 * 1024
        val entryOps = setOf(
            "startAuth", "sendOTP", "checkOTP", "register", "createQR", "approveQR",
            "claimQR", "cancelAuth", "unlock", "restart", "beginEdit", "changeIdentity",
            "refreshLocked", "restartAccount"
        )
        val sessionMethods = setOf("GET", "POST", "PATCH", "PUT", "DELETE")
    }

    init {
        require(expected == null || (expected.size == 65 && expected[0].toInt() == 4))
    }

    internal fun provision(): ByteArray = guarded {
        val store = KeyStore.getInstance(STORE).apply { load(null) }
        if (!store.containsAlias(ALIAS)) {
            check(expected == null && Build.VERSION.SDK_INT >= 28)
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec(CURVE))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUnlockedDeviceRequired(true)
                .build()
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE)
            generator.initialize(spec)
            requireLive()
            generator.generateKeyPair()
            requireLive()
        }
        checkedKey(store).second
    }

    internal fun sign(
        family: String,
        operation: String,
        method: String,
        uri: String,
        idempotencyKey: String,
        body: String,
        bearer: String? = null,
        flow: String? = null,
        receipt: String? = null
    ): String = guarded {
        checkNotNull(expected)
        require(operation.length <= 64)
        when (family) {
            "entry" -> {
                require(operation in entryOps)
                require(method == if (operation == "changeIdentity") "PATCH" else "POST")
                require(idempotencyKey.isNotEmpty())
            }
            "session" -> {
                require(operation.isEmpty() && method in sessionMethods)
                require(bearer != null && flow == null && receipt == null)
            }
            else -> throw IllegalArgumentException()
        }
        if (idempotencyKey.isNotEmpty()) header(idempotencyKey, 256)
        bearer?.let { header(it, 8192) }
        flow?.let { header(it, 8192) }
        receipt?.let { header(it, 8192) }
        require(uri.length in 1..8192 && uri.all { it in '!'..'~' })
        val target = URI(uri).parseServerAuthority()
        require(target.isAbsolute && !target.isOpaque && target.scheme == "https")
        require(!target.host.isNullOrEmpty() && target.rawUserInfo == null && target.rawFragment == null)
        require(target.port == -1 || target.port in 1..65535)
        require(!target.rawAuthority.endsWith(':') && uri.startsWith("https://${target.rawAuthority}"))
        require(body.length <= BODY_LIMIT)
        val bytes = body.encodeToByteArray(throwOnInvalidSequence = true)
        val nonce = ByteArray(32)
        try {
            require(bytes.size <= BODY_LIMIT)
            val unix = utcSeconds().also { check(it in 1L..253402300799L) }.toString()
            random.nextBytes(nonce)
            requireLive()
            val store = KeyStore.getInstance(STORE).apply { load(null) }
            val (privateKey, point) = checkedKey(store)
            val kid = MessageDigest.getInstance("SHA-256").digest(point)
            try {
                val signer = Signature.getInstance("SHA256withECDSA")
                requireLive()
                signer.initSign(privateKey)
                requireLive()
                signer.update("UTDEVICE1".toByteArray(Charsets.US_ASCII))
                field(signer, "staging")
                field(signer, family)
                field(signer, operation)
                field(signer, method)
                field(signer, uri)
                field(signer, idempotencyKey)
                field(signer, kid)
                field(signer, nonce)
                field(signer, unix)
                hashedField(signer, bytes)
                credential(signer, bearer)
                credential(signer, flow)
                credential(signer, receipt)
                requireLive()
                val signature = signer.sign()
                try {
                    requireLive()
                    checkDer(signature)
                    "utd1.${encode(kid)}.${encode(nonce)}.$unix.${encode(signature)}"
                } finally {
                    signature.fill(0)
                }
            } finally {
                kid.fill(0)
            }
        } finally {
            bytes.fill(0)
            nonce.fill(0)
        }
    }

    private fun requireLive() {
        check(Build.VERSION.SDK_INT >= 28 && current())
        val manager = checkNotNull(app.getSystemService(KeyguardManager::class.java))
        check(manager.isDeviceSecure && !manager.isDeviceLocked && !manager.isKeyguardLocked)
    }

    private fun <T> guarded(action: () -> T): T = synchronized(lock) {
        try {
            requireLive()
            try {
                action()
            } finally {
                requireLive()
            }
        } catch (_: Exception) {
            throw IllegalStateException()
        }
    }

    private fun checkedKey(store: KeyStore): Pair<PrivateKey, ByteArray> {
        requireLive()
        val key = store.getKey(ALIAS, null) as PrivateKey
        requireLive()
        check(key.algorithm == KeyProperties.KEY_ALGORITHM_EC)
        val exported = key.encoded
        try {
            check(exported == null && key.format == null)
        } finally {
            exported?.fill(0)
        }
        val info = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE)
            .getKeySpec(key, KeyInfo::class.java)
        check(info.keystoreAlias == ALIAS && info.keySize == 256)
        check(info.origin == KeyProperties.ORIGIN_GENERATED)
        check(info.purposes == KeyProperties.PURPOSE_SIGN)
        check(info.digests.single() == KeyProperties.DIGEST_SHA256)
        requireHardwareKey(info)
        val publicKey = store.getCertificate(ALIAS).publicKey as ECPublicKey
        val parameters = AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec(CURVE))
        }.getParameterSpec(ECParameterSpec::class.java)
        val actual = publicKey.params
        check(actual.curve == parameters.curve && actual.generator == parameters.generator)
        check(actual.order == parameters.order && actual.cofactor == parameters.cofactor)
        val point = ByteArray(65)
        point[0] = 4
        coordinate(publicKey.w.affineX, point, 1)
        coordinate(publicKey.w.affineY, point, 33)
        expected?.let { check(MessageDigest.isEqual(it, point)) }
        requireLive()
        return key to point
    }

    private fun coordinate(value: BigInteger, point: ByteArray, offset: Int) {
        check(value.signum() >= 0 && value.bitLength() <= 256)
        val bytes = value.toByteArray()
        try {
            val start = if (bytes.size == 33) 1 else 0
            bytes.copyInto(point, offset + 32 - (bytes.size - start), start)
        } finally {
            bytes.fill(0)
        }
    }

    private fun header(value: String, limit: Int) {
        require(value.length in 1..limit && value.all { it in '!'..'~' && it != ',' })
    }

    private fun field(signer: Signature, value: String) {
        val bytes = value.toByteArray(Charsets.UTF_8)
        try {
            field(signer, bytes)
        } finally {
            bytes.fill(0)
        }
    }

    private fun field(signer: Signature, bytes: ByteArray) {
        val size = bytes.size
        signer.update((size ushr 24).toByte())
        signer.update((size ushr 16).toByte())
        signer.update((size ushr 8).toByte())
        signer.update(size.toByte())
        signer.update(bytes)
    }

    private fun hashedField(signer: Signature, bytes: ByteArray) {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        try {
            field(signer, digest)
        } finally {
            digest.fill(0)
        }
    }

    private fun credential(signer: Signature, value: String?) {
        val bytes = value.orEmpty().toByteArray(Charsets.UTF_8)
        try {
            hashedField(signer, bytes)
        } finally {
            bytes.fill(0)
        }
    }

    private fun checkDer(bytes: ByteArray) {
        check(bytes.size in 8..72 && bytes[0].toInt() == 0x30 && bytes[1].toInt() == bytes.size - 2)
        var position = 2
        repeat(2) {
            check(position + 2 <= bytes.size && bytes[position++].toInt() == 2)
            val length = bytes[position++].toInt()
            check(length in 1..33 && position + length <= bytes.size)
            val first = bytes[position].toInt()
            check(first >= 0)
            if (first == 0) {
                check(length > 1 && bytes[position + 1].toInt() < 0)
            } else {
                check(length <= 32)
            }
            position += length
        }
        check(position == bytes.size)
    }

    private fun encode(bytes: ByteArray): String = Base64.encodeToString(
        bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
    )
}
