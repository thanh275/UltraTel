package app.ultratel.lifecycle

import android.app.Activity
import android.graphics.Color
import android.os.Build
import android.os.Looper
import android.view.View
import android.view.ViewGroup

/** Activity owner invokes onPause/onStop/onResume. The overlay covers only the
 * chat surface, never an authorized system call surface. No saved chat state. */
class SessionShield(
    activity: Activity,
    private val surface: ViewGroup,
    private val suspendContent: () -> Unit
) {
    private var revision = 0L
    private var active = false
    private val curtain = View(activity).apply {
        setBackgroundColor(Color.BLACK)
        isClickable = true
        isFocusableInTouchMode = true
        isSaveEnabled = false
    }
    private val baseline = surface.importantForAccessibility
    init {
        if (Build.VERSION.SDK_INT >= 33) activity.setRecentsScreenshotEnabled(false)
        surface.isSaveFromParentEnabled = false
        conceal()
    }

    private fun conceal() {
        check(Looper.myLooper() == Looper.getMainLooper())
        surface.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        if (curtain.parent == null) surface.addView(curtain,
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
        curtain.bringToFront()
        curtain.requestFocus()
    }

    fun onPause() {
        active = false
        revision++
        conceal()
        suspendContent()
    }

    fun onStop() {
        if (active) onPause() else conceal()
    }

    fun onResume(): Long {
        conceal()
        active = true
        return ++revision
    }

    /** Only after replacing sensitive views with a non-sensitive lock frame. */
    fun lockScreenDidRender(token: Long) {
        check(Looper.myLooper() == Looper.getMainLooper())
        if (!active || token != revision || !surface.isAttachedToWindow) return
        surface.removeView(curtain)
        surface.importantForAccessibility = baseline
    }
}
