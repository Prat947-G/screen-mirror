package com.screenmirror.receiver

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.util.AttributeSet
import android.view.View
import com.screenmirror.protocol.WirePacket

/**
 * Lightweight overlay view that renders a glowing presentation laser pointer
 * and tap-ripple indicator over the TV receiver surface, auto-hiding after 2s idle.
 */
class LaserPointerView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {

    private var pointerVisible = false
    private var normX = 0
    private var normY = 0

    private var rippleActive = false
    private var rippleX = 0
    private var rippleY = 0
    private var rippleStartMs = 0L

    private val density = resources.displayMetrics.density

    private val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(95, 244, 63, 94)
        style = Paint.Style.FILL
    }

    private val midGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(180, 251, 113, 133)
        style = Paint.Style.FILL
    }

    private val corePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(255, 255, 241, 242)
        style = Paint.Style.FILL
    }

    private val ripplePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.argb(220, 56, 189, 248)
        style = Paint.Style.STROKE
        strokeWidth = 3f * density
    }

    private val hideTask = Runnable {
        pointerVisible = false
        rippleActive = false
        invalidate()
    }

    fun onPointerEvent(action: Int, xNorm: Int, yNorm: Int) {
        removeCallbacks(hideTask)
        when (action) {
            WirePacket.INPUT_ACTION_HIDE -> {
                pointerVisible = false
                rippleActive = false
                invalidate()
            }
            WirePacket.INPUT_ACTION_MOVE -> {
                normX = xNorm.coerceIn(0, 65535)
                normY = yNorm.coerceIn(0, 65535)
                pointerVisible = true
                postDelayed(hideTask, AUTO_HIDE_MS)
                invalidate()
            }
            WirePacket.INPUT_ACTION_TAP -> {
                normX = xNorm.coerceIn(0, 65535)
                normY = yNorm.coerceIn(0, 65535)
                pointerVisible = true
                rippleActive = true
                rippleX = normX
                rippleY = normY
                rippleStartMs = monotonicMs()
                postDelayed(hideTask, AUTO_HIDE_MS)
                invalidate()
            }
        }
    }

    fun clearPointer() {
        removeCallbacks(hideTask)
        pointerVisible = false
        rippleActive = false
        invalidate()
    }

    override fun onDetachedFromWindow() {
        removeCallbacks(hideTask)
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        if (pointerVisible) {
            val px = (normX / 65535f) * w
            val py = (normY / 65535f) * h
            canvas.drawCircle(px, py, 20f * density, glowPaint)
            canvas.drawCircle(px, py, 10f * density, midGlowPaint)
            canvas.drawCircle(px, py, 4.5f * density, corePaint)
        }

        if (rippleActive) {
            val elapsed = (monotonicMs() - rippleStartMs).coerceAtLeast(0L)
            if (elapsed >= RIPPLE_DURATION_MS) {
                rippleActive = false
            } else {
                val progress = elapsed.toFloat() / RIPPLE_DURATION_MS.toFloat()
                val rx = (rippleX / 65535f) * w
                val ry = (rippleY / 65535f) * h
                val radius = (12f + 44f * progress) * density
                ripplePaint.alpha = ((1f - progress) * 230f).toInt().coerceIn(0, 255)
                canvas.drawCircle(rx, ry, radius, ripplePaint)
                postInvalidateOnAnimation()
            }
        }
    }

    private fun monotonicMs(): Long = System.nanoTime() / 1_000_000L

    companion object {
        private const val AUTO_HIDE_MS = 2_000L
        private const val RIPPLE_DURATION_MS = 420L
    }
}
