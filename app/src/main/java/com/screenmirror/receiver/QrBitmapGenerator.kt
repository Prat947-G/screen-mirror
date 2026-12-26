package com.screenmirror.receiver

import android.graphics.Bitmap
import android.graphics.Color
import java.nio.charset.StandardCharsets
import kotlin.math.abs

/**
 * Tiny, zero-dependency QR Code Model 2 (Error Correction Level L, Byte mode, Versions 1..5)
 * encoder rendering crisp nearest-neighbor {@link Bitmap}s for the TV pairing card.
 */
object QrBitmapGenerator {

    private data class VersionSpec(
        val version: Int,
        val dataCodewords: Int,
        val ecCodewords: Int,
        val maxBytes: Int,
        val alignmentCenters: IntArray
    ) {
        val moduleSize: Int get() = 17 + 4 * version
    }

    // ISO/IEC 18004 Level L single-block specs (Versions 1..5, up to 106 UTF-8 bytes)
    private val VERSIONS = arrayOf(
        VersionSpec(1, 19, 7, 17, intArrayOf()),
        VersionSpec(2, 34, 10, 32, intArrayOf(6, 18)),
        VersionSpec(3, 55, 15, 53, intArrayOf(6, 22)),
        VersionSpec(4, 80, 20, 78, intArrayOf(6, 26)),
        VersionSpec(5, 108, 26, 106, intArrayOf(6, 30))
    )

    private val GF_EXP = IntArray(512)
    private val GF_LOG = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            GF_EXP[i] = x
            GF_EXP[i + 255] = x
            GF_LOG[x] = i
            x = x shl 1
            if ((x and 0x100) != 0) {
                x = x xor 0x11D
            }
        }
    }

    /**
     * Encodes {@code text} as a crisp QR Code {@link Bitmap} using {@link Bitmap.Config#RGB_565}.
     * Returns {@code null} if {@code text} is empty or exceeds 106 bytes.
     */
    fun generateBitmap(
        text: String,
        targetSizePx: Int = 360,
        quietZoneModules: Int = 4
    ): Bitmap? {
        if (text.isEmpty() || targetSizePx <= 0 || quietZoneModules < 0) return null
        val matrix = encodeMatrix(text) ?: return null
        val modules = matrix.size
        val total = modules + (quietZoneModules * 2)
        val scale = (targetSizePx / total).coerceAtLeast(1)
        val imgPx = total * scale
        val pixels = IntArray(imgPx * imgPx)
        pixels.fill(Color.WHITE)

        for (r in 0 until modules) {
            val row = matrix[r]
            val pyBase = (r + quietZoneModules) * scale
            for (c in 0 until modules) {
                if (!row[c]) continue
                val pxBase = (c + quietZoneModules) * scale
                for (dy in 0 until scale) {
                    val rowOffset = (pyBase + dy) * imgPx + pxBase
                    for (dx in 0 until scale) {
                        pixels[rowOffset + dx] = Color.BLACK
                    }
                }
            }
        }

        return Bitmap.createBitmap(imgPx, imgPx, Bitmap.Config.RGB_565).apply {
            setPixels(pixels, 0, imgPx, 0, 0, imgPx, imgPx)
        }
    }

    internal fun encodeMatrix(text: String): Array<BooleanArray>? {
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        if (payload.isEmpty()) return null
        val spec = VERSIONS.firstOrNull { payload.size <= it.maxBytes } ?: return null

        val dataCodewords = encodeDataCodewords(payload, spec.dataCodewords)
        val ecCodewords = computeReedSolomonEc(dataCodewords, spec.ecCodewords)
        val allBytes = ByteArray(dataCodewords.size + ecCodewords.size)
        System.arraycopy(dataCodewords, 0, allBytes, 0, dataCodewords.size)
        System.arraycopy(ecCodewords, 0, allBytes, dataCodewords.size, ecCodewords.size)

        val size = spec.moduleSize
        val baseModules = Array(size) { BooleanArray(size) }
        val isFunction = Array(size) { BooleanArray(size) }

        placeFunctionPatterns(spec, baseModules, isFunction)
        placeDataBits(allBytes, size, baseModules, isFunction)

        var bestMask = 0
        var bestPenalty = Int.MAX_VALUE
        var bestMatrix: Array<BooleanArray>? = null

        for (mask in 0..7) {
            val candidate = Array(size) { r -> baseModules[r].clone() }
            applyMask(candidate, isFunction, size, mask)
            writeFormatInfo(candidate, size, mask)
            val penalty = computePenalty(candidate, size)
            if (penalty < bestPenalty) {
                bestPenalty = penalty
                bestMask = mask
                bestMatrix = candidate
            }
        }
        return bestMatrix ?: run {
            applyMask(baseModules, isFunction, size, bestMask)
            writeFormatInfo(baseModules, size, bestMask)
            baseModules
        }
    }

    private fun encodeDataCodewords(payload: ByteArray, capacity: Int): ByteArray {
        val bits = ArrayList<Boolean>(capacity * 8)
        appendBits(bits, 0b0100, 4) // Byte mode
        appendBits(bits, payload.size, 8)
        for (b in payload) {
            appendBits(bits, b.toInt() and 0xFF, 8)
        }
        val maxBits = capacity * 8
        val terminator = (maxBits - bits.size).coerceIn(0, 4)
        appendBits(bits, 0, terminator)
        while (bits.size % 8 != 0) {
            bits.add(false)
        }

        val out = ByteArray(capacity)
        var byteIdx = 0
        var i = 0
        while (i < bits.size && byteIdx < capacity) {
            var v = 0
            for (b in 0 until 8) {
                v = (v shl 1) or if (bits[i + b]) 1 else 0
            }
            out[byteIdx++] = v.toByte()
            i += 8
        }
        var padIdx = 0
        while (byteIdx < capacity) {
            out[byteIdx++] = if (padIdx % 2 == 0) 0xEC.toByte() else 0x11.toByte()
            padIdx++
        }
        return out
    }

    private fun appendBits(bits: MutableList<Boolean>, value: Int, count: Int) {
        for (shift in (count - 1) downTo 0) {
            bits.add(((value ushr shift) and 1) != 0)
        }
    }

    private fun gfMul(a: Int, b: Int): Int {
        return if (a == 0 || b == 0) 0 else GF_EXP[GF_LOG[a] + GF_LOG[b]]
    }

    private fun computeReedSolomonEc(data: ByteArray, ecCount: Int): ByteArray {
        var gen = intArrayOf(1)
        for (i in 0 until ecCount) {
            val next = IntArray(gen.size + 1)
            val root = GF_EXP[i]
            for (j in gen.indices) {
                next[j] = next[j] xor gen[j]
                next[j + 1] = next[j + 1] xor gfMul(gen[j], root)
            }
            gen = next
        }

        val work = IntArray(data.size + ecCount)
        for (i in data.indices) {
            work[i] = data[i].toInt() and 0xFF
        }
        for (i in data.indices) {
            val factor = work[i]
            if (factor != 0) {
                for (j in gen.indices) {
                    work[i + j] = work[i + j] xor gfMul(gen[j], factor)
                }
            }
        }
        val ec = ByteArray(ecCount)
        for (i in 0 until ecCount) {
            ec[i] = work[data.size + i].toByte()
        }
        return ec
    }

    private fun placeFunctionPatterns(
        spec: VersionSpec,
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>
    ) {
        val size = spec.moduleSize
        placeFinderWithSeparator(0, 0, size, modules, isFunction)
        placeFinderWithSeparator(0, size - 7, size, modules, isFunction)
        placeFinderWithSeparator(size - 7, 0, size, modules, isFunction)

        for (cr in spec.alignmentCenters) {
            for (cc in spec.alignmentCenters) {
                if (!isFunction[cr][cc]) {
                    placeAlignment(cr, cc, modules, isFunction)
                }
            }
        }

        for (i in 8 until size - 8) {
            val dark = (i % 2) == 0
            modules[6][i] = dark
            isFunction[6][i] = true
            modules[i][6] = dark
            isFunction[i][6] = true
        }

        // Dark module + reserved format info slots
        modules[size - 8][8] = true
        isFunction[size - 8][8] = true

        for (i in 0..8) {
            if (i != 6) {
                isFunction[8][i] = true
                isFunction[i][8] = true
            }
        }
        for (i in 0 until 8) {
            isFunction[8][size - 1 - i] = true
        }
        for (i in 0 until 7) {
            isFunction[size - 1 - i][8] = true
        }
    }

    private fun placeFinderWithSeparator(
        top: Int,
        left: Int,
        size: Int,
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>
    ) {
        for (dr in -1..7) {
            val r = top + dr
            if (r !in 0 until size) continue
            for (dc in -1..7) {
                val c = left + dc
                if (c !in 0 until size) continue
                val dark = dr in 0..6 && dc in 0..6 && (
                    dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr in 2..4 && dc in 2..4)
                    )
                modules[r][c] = dark
                isFunction[r][c] = true
            }
        }
    }

    private fun placeAlignment(
        centerR: Int,
        centerC: Int,
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>
    ) {
        for (dr in -2..2) {
            for (dc in -2..2) {
                val dark = abs(dr) == 2 || abs(dc) == 2 || (dr == 0 && dc == 0)
                modules[centerR + dr][centerC + dc] = dark
                isFunction[centerR + dr][centerC + dc] = true
            }
        }
    }

    private fun placeDataBits(
        allBytes: ByteArray,
        size: Int,
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>
    ) {
        val totalBits = allBytes.size * 8
        var bitIdx = 0
        var col = size - 1
        var upward = true

        while (col > 0) {
            if (col == 6) col--
            for (step in 0 until size) {
                val row = if (upward) size - 1 - step else step
                for (dx in 0..1) {
                    val c = col - dx
                    if (!isFunction[row][c]) {
                        val bit = if (bitIdx < totalBits) {
                            val b = allBytes[bitIdx ushr 3].toInt() and 0xFF
                            ((b ushr (7 - (bitIdx and 7))) and 1) != 0
                        } else {
                            false
                        }
                        bitIdx++
                        modules[row][c] = bit
                    }
                }
            }
            col -= 2
            upward = !upward
        }
    }

    private fun applyMask(
        modules: Array<BooleanArray>,
        isFunction: Array<BooleanArray>,
        size: Int,
        mask: Int
    ) {
        for (r in 0 until size) {
            for (c in 0 until size) {
                if (isFunction[r][c]) continue
                val invert = when (mask) {
                    0 -> (r + c) % 2 == 0
                    1 -> r % 2 == 0
                    2 -> c % 3 == 0
                    3 -> (r + c) % 3 == 0
                    4 -> ((r / 2) + (c / 3)) % 2 == 0
                    5 -> ((r * c) % 2) + ((r * c) % 3) == 0
                    6 -> (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
                    else -> (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
                }
                if (invert) {
                    modules[r][c] = !modules[r][c]
                }
            }
        }
    }

    private fun writeFormatInfo(modules: Array<BooleanArray>, size: Int, mask: Int) {
        // Error Correction Level L = 0b01
        val data5 = (0b01 shl 3) or (mask and 0x07)
        var rem = data5 shl 10
        for (bit in 14 downTo 10) {
            if (((rem ushr bit) and 1) != 0) {
                rem = rem xor (0x537 shl (bit - 10))
            }
        }
        val format = ((data5 shl 10) or rem) xor 0x5412

        for (i in 0 until 15) {
            val dark = ((format ushr (14 - i)) and 1) != 0
            // Copy 1 around top-left finder
            when {
                i < 6 -> modules[8][i] = dark
                i == 6 -> modules[8][7] = dark
                i == 7 -> modules[8][8] = dark
                i == 8 -> modules[7][8] = dark
                else -> modules[14 - i][8] = dark
            }
            // Copy 2 split across bottom-left and top-right finders
            if (i < 7) {
                modules[size - 1 - i][8] = dark
            } else {
                modules[8][size - 15 + i] = dark
            }
        }
    }

    private fun computePenalty(m: Array<BooleanArray>, size: Int): Int {
        var penalty = 0

        // N1: 5+ consecutive same-color modules in rows and columns
        for (r in 0 until size) {
            penalty += runPenaltyRow(m[r], size)
            penalty += runPenaltyCol(m, r, size)
        }

        // N2: 2x2 same-color blocks
        for (r in 0 until size - 1) {
            for (c in 0 until size - 1) {
                val color = m[r][c]
                if (m[r][c + 1] == color && m[r + 1][c] == color && m[r + 1][c + 1] == color) {
                    penalty += 3
                }
            }
        }

        // N3: 1:1:3:1:1 finder-like patterns with 4 light modules on either side
        for (i in 0 until size) {
            penalty += finderLikePenalty(m, i, size, horizontal = true)
            penalty += finderLikePenalty(m, i, size, horizontal = false)
        }

        // N4: dark module ratio deviation from 50%
        var darkCount = 0
        for (r in 0 until size) {
            for (c in 0 until size) {
                if (m[r][c]) darkCount++
            }
        }
        val pct = (darkCount * 100) / (size * size)
        penalty += (abs(pct - 50) / 5) * 10
        return penalty
    }

    private fun runPenaltyRow(row: BooleanArray, size: Int): Int {
        var p = 0
        var run = 1
        for (c in 1 until size) {
            if (row[c] == row[c - 1]) {
                run++
            } else {
                if (run >= 5) p += 3 + (run - 5)
                run = 1
            }
        }
        if (run >= 5) p += 3 + (run - 5)
        return p
    }

    private fun runPenaltyCol(m: Array<BooleanArray>, col: Int, size: Int): Int {
        var p = 0
        var run = 1
        for (r in 1 until size) {
            if (m[r][col] == m[r - 1][col]) {
                run++
            } else {
                if (run >= 5) p += 3 + (run - 5)
                run = 1
            }
        }
        if (run >= 5) p += 3 + (run - 5)
        return p
    }

    private fun finderLikePenalty(
        m: Array<BooleanArray>,
        fixed: Int,
        size: Int,
        horizontal: Boolean
    ): Int {
        var p = 0
        for (s in 0..(size - 11)) {
            fun at(offset: Int): Boolean =
                if (horizontal) m[fixed][s + offset] else m[s + offset][fixed]
            val matchLeadingLight = !at(0) && !at(1) && !at(2) && !at(3) &&
                at(4) && !at(5) && at(6) && at(7) && at(8) && !at(9) && at(10)
            val matchTrailingLight = at(0) && !at(1) && at(2) && at(3) && at(4) && !at(5) && at(6) &&
                !at(7) && !at(8) && !at(9) && !at(10)
            if (matchLeadingLight || matchTrailingLight) {
                p += 40
            }
        }
        return p
    }
}
