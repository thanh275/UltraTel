package app.ultratel.client

import android.Manifest
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.PowerManager
import android.provider.ContactsContract.CommonDataKinds.Phone
import android.view.DragEvent
import android.view.ViewGroup
import android.view.WindowManager
import app.ultratel.lifecycle.SessionShield
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

class MainActivity : FlutterActivity() {
    private var channel: MethodChannel? = null
    private lateinit var shield: SessionShield
    private lateinit var surface: ViewGroup
    private var active: Long? = null
    private var pendingFrame = true
    private var acceptingFrame = false
    private var interactive = false
    private var resumed = false
    private var reading = false
    private val reader = Executors.newSingleThreadExecutor()
    private val contactsReader = Executors.newSingleThreadExecutor()
    private val contactCodes = mutableSetOf<Int>()
    private var contacts: ContactAttempt? = null
    private val callHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private val callCodes = mutableSetOf<Int>()
    private var callAttempt: CallAttempt? = null

    private inner class CallAttempt(
        val permission: String, val reply: MethodChannel.Result, var epoch: Long?
    ) {
        var code = -1
        var granted: Boolean? = null
        var paused = false
        val timeout = Runnable { if (callAttempt === this) cancelCallAccess() }
    }

    private class ContactAttempt(val stamp: String, var ask: MethodChannel.Result?) {
        var code = -1
        var granted: Boolean? = null
        var epoch: Long? = null
        var read: MethodChannel.Result? = null
        val signal = CancellationSignal()
    }

    private companion object {
        val nextContactCode = AtomicInteger(0x6000)
        val nextCallCode = AtomicInteger(0x4000)
        val contactStamp = Regex("[0-9a-f]{32}")
        val phoneFormat = Regex("[+][1-9][0-9]{5,14}")
        val phoneSeparators = Regex("[ ().-]")
    }

    private val display = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_OFF -> obscure("screenLock")
                Intent.ACTION_USER_PRESENT, Intent.ACTION_SCREEN_ON -> if (resumed) resumeContent()
            }
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "app.ultratel/window")
        channel?.setMethodCallHandler(::handle)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        surface = findViewById(android.R.id.content)
        shield = SessionShield(this, surface) {
            active = null
            interactive = false
            acceptingFrame = false
            if (resumed || callAttempt?.epoch != null) cancelCallAccess()
        }
        surface.setOnDragListener { _, event -> drag(event) }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(display, filter, RECEIVER_NOT_EXPORTED)
        else registerReceiver(display, filter)
    }

    private fun unlocked(): Boolean = getSystemService(PowerManager::class.java).isInteractive &&
        !getSystemService(KeyguardManager::class.java).isKeyguardLocked

    override fun onPause() {
        resumed = false
        callAttempt?.let { attempt ->
            if (attempt.paused || attempt.code < 0 || attempt.granted != null ||
                attempt.epoch != active || !unlocked() || isFinishing || isDestroyed) {
                cancelCallAccess()
            } else {
                attempt.paused = true
                attempt.epoch = null
            }
        }
        if (contacts?.ask == null || !unlocked()) cancelContacts()
        shield.onPause() // Cover immediately. A transient system dialog is not a lock.
        super.onPause()
    }

    private fun obscure(reason: String) {
        cancelCallAccess()
        cancelContacts()
        shield.onStop()
        pendingFrame = true
        channel?.invokeMethod(reason, null)
    }

    override fun onStop() {
        obscure(if (unlocked()) "hidden" else "screenLock")
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        resumeContent()
    }

    private fun resumeContent() {
        if (active != null || !unlocked()) return
        val epoch = shield.onResume()
        active = epoch
        callAttempt?.let { attempt ->
            if (attempt.paused && attempt.epoch == null && !pendingFrame) attempt.epoch = epoch
            else cancelCallAccess()
        }
        if (!pendingFrame) {
            reveal(epoch, null)
            return
        }
        channel?.invokeMethod("visible", epoch, object : MethodChannel.Result {
            override fun success(result: Any?) {
                if (active == epoch) acceptingFrame = true
            }
            override fun error(code: String, message: String?, details: Any?) = Unit
            override fun notImplemented() = Unit
        })
    }

    private fun reveal(epoch: Long, reply: MethodChannel.Result?) {
        surface.postOnAnimation {
            val safe = resumed && active == epoch && surface.isAttachedToWindow && unlocked()
            if (safe) {
                shield.lockScreenDidRender(epoch)
                interactive = true
                pendingFrame = false
                finishContactAsk()
                finishCallAccess()
            }
            reply?.success(safe)
        }
    }

    private fun handle(call: MethodCall, reply: MethodChannel.Result) {
        when (call.method) {
            "ready" -> {
                val epoch = active
                val matches = if (call.arguments == null) acceptingFrame
                    else (call.arguments as? Number)?.toLong() == epoch
                if (epoch == null || !matches) reply.success(false) else reveal(epoch, reply)
            }
            "callAccess" -> askCallAccess(call.arguments as? String, reply)
            "contactsAsk", "contactsRead", "contactsStop" -> {
                val stamp = (call.arguments as? String)?.takeIf { contactStamp.matches(it) }
                when (call.method) {
                    "contactsAsk" -> if (stamp == null) reply.success(false) else askContacts(stamp, reply)
                    "contactsRead" -> if (stamp == null) reply.success(null) else readContacts(stamp, reply)
                    else -> {
                        if (stamp != null && contacts?.stamp == stamp) cancelContacts()
                        reply.success(true)
                    }
                }
            }
            "paste" -> {
                if (!interactive || !hasWindowFocus()) { reply.success(null); return }
                val clip = runCatching { getSystemService(ClipboardManager::class.java).primaryClip }.getOrNull()
                val uri = if (clip?.itemCount == 1) clip.getItemAt(0).uri else null
                if (!receive(uri) { reply.success(it) }) reply.success(null)
            }
            else -> reply.notImplemented()
        }
    }

    private fun contactsActive(): Boolean = channel != null && resumed && interactive &&
        active != null && surface.isAttachedToWindow && hasWindowFocus() &&
        !isFinishing && !isDestroyed && unlocked()

    private fun callAllowed(permission: String): Boolean =
        runCatching { checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED }
            .getOrDefault(false)

    private fun cancelCallAccess() {
        val attempt = callAttempt ?: return
        callAttempt = null
        callHandler.removeCallbacks(attempt.timeout)
        attempt.reply.success(false)
    }

    private fun askCallAccess(input: String?, reply: MethodChannel.Result) {
        val permission = when (input) {
            "input" -> Manifest.permission.RECORD_AUDIO
            "camera" -> Manifest.permission.CAMERA
            "headset" -> if (Build.VERSION.SDK_INT >= 31) Manifest.permission.BLUETOOTH_CONNECT
                else Manifest.permission.BLUETOOTH
            else -> null
        }
        if (permission == null || callAttempt != null || contacts != null ||
            pendingFrame || !contactsActive()) {
            reply.success(false)
            return
        }
        val attempt = CallAttempt(permission, reply, active)
        callAttempt = attempt
        if (callAllowed(permission)) {
            attempt.granted = true
            finishCallAccess()
            return
        }
        if (permission == Manifest.permission.BLUETOOTH) {
            cancelCallAccess()
            return
        }
        val code = nextCallCode.getAndIncrement()
        if (code !in 0x4000..0x5fff || !callHandler.postDelayed(attempt.timeout, 60000L)) {
            cancelCallAccess()
            return
        }
        attempt.code = code
        callCodes.add(code)
        try {
            requestPermissions(arrayOf(permission), code)
        } catch (_: RuntimeException) {
            callCodes.remove(code)
            if (callAttempt === attempt) cancelCallAccess()
        }
    }

    private fun finishCallAccess() {
        val attempt = callAttempt ?: return
        if (channel == null || isFinishing || isDestroyed || !unlocked() ||
            !surface.isAttachedToWindow || pendingFrame || attempt.epoch != active) {
            cancelCallAccess()
            return
        }
        val granted = attempt.granted ?: return
        if (!contactsActive()) {
            if (attempt.code < 0) cancelCallAccess()
            return
        }
        val allowed = granted && callAllowed(attempt.permission) &&
            attempt.epoch == active && !pendingFrame && contactsActive()
        callAttempt = null
        callHandler.removeCallbacks(attempt.timeout)
        attempt.reply.success(allowed)
    }

    private fun contactsAllowed(): Boolean =
        checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED

    private fun cancelContacts() {
        val attempt = contacts ?: return
        contacts = null
        attempt.signal.cancel()
        attempt.ask?.success(false)
        attempt.read?.success(null)
        attempt.ask = null
        attempt.read = null
    }

    private fun askContacts(stamp: String, reply: MethodChannel.Result) {
        if (callAttempt != null || contacts != null || !contactsActive()) {
            reply.success(false)
            return
        }
        val attempt = ContactAttempt(stamp, reply)
        contacts = attempt
        if (contactsAllowed()) {
            attempt.granted = true
            finishContactAsk()
            return
        }
        val code = nextContactCode.getAndIncrement()
        if (code !in 0x6000..0x7fff) {
            cancelContacts()
            return
        }
        attempt.code = code
        contactCodes.add(code)
        try {
            requestPermissions(arrayOf(Manifest.permission.READ_CONTACTS), code)
        } catch (_: RuntimeException) {
            contactCodes.remove(code)
            if (contacts === attempt) cancelContacts()
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<out String>, grantResults: IntArray
    ) {
        if (callCodes.remove(requestCode)) {
            val attempt = callAttempt ?: return
            if (attempt.code != requestCode || attempt.granted != null) return
            attempt.granted = permissions.singleOrNull() == attempt.permission &&
                grantResults.singleOrNull() == PackageManager.PERMISSION_GRANTED
            finishCallAccess()
            return
        }
        if (!contactCodes.remove(requestCode)) {
            super.onRequestPermissionsResult(requestCode, permissions, grantResults)
            return
        }
        val attempt = contacts ?: return
        if (attempt.code != requestCode || attempt.ask == null) return
        attempt.granted = permissions.singleOrNull() == Manifest.permission.READ_CONTACTS &&
            grantResults.singleOrNull() == PackageManager.PERMISSION_GRANTED
        finishContactAsk()
    }

    private fun finishContactAsk() {
        val attempt = contacts ?: return
        val reply = attempt.ask ?: return
        val granted = attempt.granted ?: return
        if (!unlocked() || isFinishing || isDestroyed || channel == null) {
            cancelContacts()
            return
        }
        if (!contactsActive()) return
        if (!granted || !contactsAllowed()) {
            cancelContacts()
            return
        }
        attempt.epoch = active
        attempt.ask = null
        reply.success(true)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) finishCallAccess()
        else if (callAttempt != null && (!unlocked() || callAttempt?.granted != null)) cancelCallAccess()
        if (hasFocus) finishContactAsk()
        else if (contacts?.ask == null || !unlocked()) cancelContacts()
    }

    override fun onDetachedFromWindow() {
        cancelCallAccess()
        cancelContacts()
        super.onDetachedFromWindow()
    }

    private fun readContacts(stamp: String, reply: MethodChannel.Result) {
        val attempt = contacts
        if (attempt == null || attempt.stamp != stamp || attempt.ask != null || attempt.read != null) {
            reply.success(null)
            return
        }
        if (!contactsActive() || attempt.epoch != active || !contactsAllowed()) {
            cancelContacts()
            reply.success(null)
            return
        }
        attempt.read = reply
        try {
            contactsReader.execute {
                val numbers = runCatching { queryPhones(attempt.signal) }.getOrNull()
                runOnUiThread {
                    if (contacts !== attempt || attempt.read !== reply) return@runOnUiThread
                    val safe = attempt.stamp == stamp && !attempt.signal.isCanceled &&
                        contactsActive() && attempt.epoch == active && contactsAllowed()
                    contacts = null
                    attempt.read = null
                    reply.success(if (safe) numbers else null)
                }
            }
        } catch (_: RuntimeException) {
            if (contacts === attempt) cancelContacts()
        }
    }

    private fun internationalPhone(value: String?): String? {
        if (value == null || !value.startsWith('+')) return null
        return phoneSeparators.replace(value, "").takeIf { phoneFormat.matches(it) }
    }

    private fun queryPhones(signal: CancellationSignal): List<String>? {
        fun available() = !signal.isCanceled && !Thread.currentThread().isInterrupted &&
            unlocked() && contactsAllowed()
        if (!available()) return null
        return contentResolver.query(
            Phone.CONTENT_URI, arrayOf(Phone.NORMALIZED_NUMBER, Phone.NUMBER),
            null, null, null, signal
        )?.use { cursor ->
            val normalized = cursor.getColumnIndexOrThrow(Phone.NORMALIZED_NUMBER)
            val raw = cursor.getColumnIndexOrThrow(Phone.NUMBER)
            val count = cursor.count
            if (count !in 0..50000) return@use null
            val numbers = linkedSetOf<String>()
            var rows = 0
            while (cursor.moveToNext()) {
                if (++rows > count || !available()) return@use null
                val original = cursor.getString(raw)
                if (original != null && original.any { it !in '0'..'9' && it !in "+ ().-" }) continue
                val number = internationalPhone(cursor.getString(normalized))
                    ?: internationalPhone(original) ?: continue
                numbers.add(number)
                if (numbers.size > 5000) return@use null
            }
            if (rows == count && available()) numbers.toList() else null
        }
    }

    private fun drag(event: DragEvent): Boolean {
        if (!interactive || reading) return false
        return when (event.action) {
            DragEvent.ACTION_DRAG_STARTED -> event.clipDescription?.hasMimeType("image/*") == true
            DragEvent.ACTION_DROP -> {
                val clip = event.clipData ?: return false
                if (clip.itemCount != 1) return false
                val grant = requestDragAndDropPermissions(event) ?: return false
                val accepted = receive(clip.getItemAt(0).uri) { bytes ->
                    grant.release()
                    if (bytes != null) channel?.invokeMethod("pasteImage", bytes)
                }
                if (!accepted) grant.release()
                accepted
            }
            else -> true
        }
    }

    private fun receive(uri: Uri?, done: (ByteArray?) -> Unit): Boolean {
        val epoch = active ?: return false
        if (!interactive || reading || uri == null || uri.scheme != "content") return false
        reading = true
        reader.execute {
            val bytes = runCatching { readImage(uri) }.getOrNull()
            runOnUiThread {
                reading = false
                done(if (interactive && active == epoch && unlocked()) bytes else null)
            }
        }
        return true
    }

    private fun readImage(uri: Uri): ByteArray? {
        if (contentResolver.getType(uri) !in listOf("image/png", "image/jpeg")) return null
        return contentResolver.openInputStream(uri)?.use { stream ->
            val output = ByteArrayOutputStream()
            val block = ByteArray(32768)
            while (!Thread.currentThread().isInterrupted) {
                val n = stream.read(block)
                if (n < 0) return@use if (output.size() > 0) output.toByteArray() else null
                if (n == 0 || output.size() + n > 16 * 1024 * 1024) return@use null
                output.write(block, 0, n)
            }
            null
        }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        cancelCallAccess()
        cancelContacts()
        channel?.setMethodCallHandler(null)
        channel = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun onDestroy() {
        cancelCallAccess()
        cancelContacts()
        contactsReader.shutdownNow()
        unregisterReceiver(display)
        reader.shutdownNow()
        super.onDestroy()
    }
}
