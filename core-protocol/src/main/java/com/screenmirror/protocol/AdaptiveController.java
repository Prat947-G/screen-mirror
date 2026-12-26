package com.screenmirror.protocol;

/**
 * Adaptive bitrate, FPS, resolution, and FEC controller.
 *
 * <p>Degradation priority preserves crispness and low latency:
 * <ol>
 *   <li>Step down bitrate smoothly and tighten XOR-FEC group size.</li>
 *   <li>Step FPS from 60 to 30 before touching spatial resolution.</li>
 *   <li>Only scale resolution down (1080p -&gt; 720p -&gt; 540p) when severe congestion
 *       or thermal throttling persists at 30 FPS.</li>
 * </ol>
 */
public final class AdaptiveController {

    public static final int MIN_BITRATE_BPS = 800_000;
    public static final int MAX_BITRATE_BPS = 20_000_000;
    public static final int DEFAULT_BITRATE_BPS = 5_000_000;
    public static final int STEP_UP_COOLDOWN_INTERVALS = 10;

    public enum QualityPreset {
        LOW_LATENCY(800_000, 12_000_000, 6_000_000, 12, 20.0, 45.0, false),
        BALANCED(800_000, 10_000_000, 5_000_000, 8, 28.0, 60.0, false),
        HIGH_QUALITY(800_000, 20_000_000, 12_000_000, 8, 35.0, 75.0, true),
        SHARP_TEXT(MIN_BITRATE_BPS, 8_000_000, 4_500_000, 10, 30.0, 70.0, false);

        public final int minBitrateBps;
        public final int maxBitrateBps;
        public final int defaultBitrateBps;
        public final int baseFecGroupSize;
        public final double mildRttThresholdMs;
        public final double heavyRttThresholdMs;
        public final boolean preferHevc;

        QualityPreset(
                int minBitrateBps,
                int maxBitrateBps,
                int defaultBitrateBps,
                int baseFecGroupSize,
                double mildRttThresholdMs,
                double heavyRttThresholdMs,
                boolean preferHevc) {
            this.minBitrateBps = minBitrateBps;
            this.maxBitrateBps = maxBitrateBps;
            this.defaultBitrateBps = defaultBitrateBps;
            this.baseFecGroupSize = baseFecGroupSize;
            this.mildRttThresholdMs = mildRttThresholdMs;
            this.heavyRttThresholdMs = heavyRttThresholdMs;
            this.preferHevc = preferHevc;
        }
    }

    public static final class ResolutionTier {
        public final int width;
        public final int height;

        public ResolutionTier(int width, int height) {
            this.width = width;
            this.height = height;
        }
    }

    private static final ResolutionTier[] TIERS = new ResolutionTier[] {
        new ResolutionTier(960, 540),
        new ResolutionTier(1280, 720),
        new ResolutionTier(1920, 1080)
    };
    private static final int[] TIER_MAX_LONG_EDGES = new int[] { 960, 1280, 1920 };

    public static final class EncoderProfile {
        public final int bitrateBps;
        public final int targetFps;
        public final int width;
        public final int height;
        public final int fecGroupSize;
        public final boolean resolutionChanged;
        public final boolean fpsChanged;
        public final boolean preferHevc;

        public EncoderProfile(
                int bitrateBps,
                int targetFps,
                int width,
                int height,
                int fecGroupSize,
                boolean resolutionChanged) {
            this(bitrateBps, targetFps, width, height, fecGroupSize, resolutionChanged, false, false);
        }

        public EncoderProfile(
                int bitrateBps,
                int targetFps,
                int width,
                int height,
                int fecGroupSize,
                boolean resolutionChanged,
                boolean fpsChanged) {
            this(bitrateBps, targetFps, width, height, fecGroupSize, resolutionChanged, fpsChanged, false);
        }

        public EncoderProfile(
                int bitrateBps,
                int targetFps,
                int width,
                int height,
                int fecGroupSize,
                boolean resolutionChanged,
                boolean fpsChanged,
                boolean preferHevc) {
            this.bitrateBps = bitrateBps;
            this.targetFps = targetFps;
            this.width = width;
            this.height = height;
            this.fecGroupSize = fecGroupSize;
            this.resolutionChanged = resolutionChanged;
            this.fpsChanged = fpsChanged;
            this.preferHevc = preferHevc;
        }
    }

    private QualityPreset qualityPreset = QualityPreset.BALANCED;
    private int bitrateBps = DEFAULT_BITRATE_BPS;
    private int targetFps = 60;
    private int tierIndex = 2; // 1080p
    private int maxTierIndex = 2;
    private int fecGroupSize = 8;

    private int sourceWidth = 1920;
    private int sourceHeight = 1080;
    private boolean useSourceAspect = false;

    private double rttEwmaMs = 5.0;
    private int cleanIntervals = 0;
    private int congestedIntervalsAt60Fps = 0;
    private int congestedIntervalsAt30Fps = 0;
    private int stepUpCooldownRemaining = 0;

    public synchronized void setQualityPreset(QualityPreset preset) {
        if (preset == null) {
            throw new IllegalArgumentException("QualityPreset must not be null");
        }
        this.qualityPreset = preset;
        this.bitrateBps = Math.max(preset.minBitrateBps,
                Math.min(preset.maxBitrateBps, preset.defaultBitrateBps));
        this.fecGroupSize = preset.baseFecGroupSize;
        if (preset == QualityPreset.SHARP_TEXT) {
            this.targetFps = 30;
            this.tierIndex = this.maxTierIndex;
        }
        this.cleanIntervals = 0;
        this.congestedIntervalsAt60Fps = 0;
        this.congestedIntervalsAt30Fps = 0;
        this.stepUpCooldownRemaining = 0;
    }

    public synchronized QualityPreset getQualityPreset() {
        return qualityPreset;
    }

    public synchronized void setSourceDimensions(int width, int height) {
        if (width > 0 && height > 0) {
            this.sourceWidth = width;
            this.sourceHeight = height;
            this.useSourceAspect = true;
        }
    }

    public synchronized void setMaxTierIndex(int maxTier) {
        int clamped = Math.max(0, Math.min(TIERS.length - 1, maxTier));
        this.maxTierIndex = clamped;
        if (this.tierIndex > clamped) {
            this.tierIndex = clamped;
            this.cleanIntervals = 0;
        }
    }

    public static ResolutionTier computeTargetDimensions(int sourceWidth, int sourceHeight, int maxLongEdge) {
        if (sourceWidth <= 0 || sourceHeight <= 0 || maxLongEdge < 16) {
            throw new IllegalArgumentException("Invalid source dimensions or maxLongEdge");
        }
        int longEdge = Math.max(sourceWidth, sourceHeight);
        double scale = Math.min(1.0, (double) maxLongEdge / (double) longEdge);
        int maxMultiple16 = Math.max(16, (maxLongEdge / 16) * 16);
        int w = roundToMultipleOf16(sourceWidth * scale, maxMultiple16);
        int h = roundToMultipleOf16(sourceHeight * scale, maxMultiple16);
        return new ResolutionTier(w, h);
    }

    private static int roundToMultipleOf16(double raw, int maxCap) {
        int rounded = (int) (Math.round(raw / 16.0) * 16L);
        return Math.max(16, Math.min(maxCap, rounded));
    }

    private ResolutionTier resolveCurrentTier() {
        if (useSourceAspect) {
            return computeTargetDimensions(sourceWidth, sourceHeight, TIER_MAX_LONG_EDGES[tierIndex]);
        }
        return TIERS[tierIndex];
    }

    public synchronized EncoderProfile currentProfile() {
        ResolutionTier t = resolveCurrentTier();
        return new EncoderProfile(
                bitrateBps,
                targetFps,
                t.width,
                t.height,
                fecGroupSize,
                false,
                false,
                qualityPreset.preferHevc);
    }

    /**
     * Updates controller state from periodic telemetry (~500 ms interval).
     *
     * @param rttMs         measured round-trip time in milliseconds
     * @param lossRatio     unrecovered loss ratio in [0.0, 1.0]
     * @param fecRepairRate fraction of frames needing FEC repair in [0.0, 1.0]
     * @param nackCount     NACK/PLI count since last tick
     * @param thermalStatus Android PowerManager thermal status (0 = NONE, 3 = SEVERE, 4+ = CRITICAL)
     */
    public synchronized EncoderProfile update(
            double rttMs,
            double lossRatio,
            double fecRepairRate,
            int nackCount,
            int thermalStatus) {

        if (Double.isFinite(rttMs) && rttMs >= 0.0) {
            double clampedRtt = Math.min(rttMs, 10_000.0);
            rttEwmaMs = (rttEwmaMs * 0.7) + (clampedRtt * 0.3);
        }
        if (!Double.isFinite(rttEwmaMs)) {
            rttEwmaMs = 5.0;
        }
        double safeLoss = Double.isFinite(lossRatio) ? Math.max(0.0, Math.min(1.0, lossRatio)) : 0.0;
        double safeFec = Double.isFinite(fecRepairRate) ? Math.max(0.0, Math.min(1.0, fecRepairRate)) : 0.0;
        int safeNack = Math.max(0, nackCount);

        boolean severeThermal = thermalStatus >= 3;
        boolean moderateThermal = thermalStatus == 2;
        boolean heavyCongestion = safeLoss > 0.05
                || safeNack >= 4
                || rttEwmaMs > qualityPreset.heavyRttThresholdMs
                || severeThermal;
        boolean mildCongestion = !heavyCongestion
                && (safeLoss > 0.005
                || safeFec > 0.05
                || rttEwmaMs > qualityPreset.mildRttThresholdMs
                || moderateThermal);

        ResolutionTier prevTier = resolveCurrentTier();
        int prevFps = targetFps;

        if (heavyCongestion) {
            cleanIntervals = 0;
            bitrateBps = Math.max(qualityPreset.minBitrateBps, (int) (bitrateBps * 0.75));

            // Always step FPS 60 -> 30 BEFORE scaling resolution
            if (targetFps > 30) {
                congestedIntervalsAt60Fps++;
                boolean hold60ForLowLatency = qualityPreset == QualityPreset.LOW_LATENCY
                        && !severeThermal
                        && congestedIntervalsAt60Fps < 2;
                if (!hold60ForLowLatency) {
                    targetFps = 30;
                    congestedIntervalsAt60Fps = 0;
                    congestedIntervalsAt30Fps = 0;
                    stepUpCooldownRemaining = STEP_UP_COOLDOWN_INTERVALS;
                }
            } else {
                congestedIntervalsAt30Fps++;
                if ((congestedIntervalsAt30Fps >= 2 || severeThermal) && tierIndex > 0) {
                    tierIndex--;
                    congestedIntervalsAt30Fps = 0;
                    stepUpCooldownRemaining = STEP_UP_COOLDOWN_INTERVALS;
                }
            }
        } else if (mildCongestion) {
            cleanIntervals = 0;
            congestedIntervalsAt60Fps = 0;
            bitrateBps = Math.max(qualityPreset.minBitrateBps, (int) (bitrateBps * 0.90));
            if (moderateThermal && targetFps > 30) {
                targetFps = 30;
                stepUpCooldownRemaining = STEP_UP_COOLDOWN_INTERVALS;
            }
        } else {
            // Healthy link: step bitrate up first, then restore FPS, then resolution
            congestedIntervalsAt60Fps = 0;
            congestedIntervalsAt30Fps = 0;
            cleanIntervals++;

            int fpsRestoreMinBitrate = qualityPreset == QualityPreset.LOW_LATENCY ? 2_500_000 : 3_500_000;
            int fpsRestoreMinClean = qualityPreset == QualityPreset.LOW_LATENCY ? 2 : 4;
            if (cleanIntervals >= 2 && thermalStatus <= 1) {
                bitrateBps = Math.min(qualityPreset.maxBitrateBps, bitrateBps + 500_000);
                if (stepUpCooldownRemaining > 0) {
                    stepUpCooldownRemaining--;
                } else if (qualityPreset != QualityPreset.SHARP_TEXT
                        && targetFps < 60
                        && bitrateBps >= fpsRestoreMinBitrate
                        && cleanIntervals >= fpsRestoreMinClean) {
                    targetFps = 60;
                } else if (tierIndex < maxTierIndex && bitrateBps >= 5_000_000 && cleanIntervals >= 6) {
                    tierIndex++;
                    cleanIntervals = 0;
                }
            } else if (stepUpCooldownRemaining > 0 && thermalStatus <= 1) {
                stepUpCooldownRemaining--;
            }
        }

        fecGroupSize = selectFecGroupSize(safeLoss, safeFec, heavyCongestion);

        ResolutionTier tier = resolveCurrentTier();
        return new EncoderProfile(
                bitrateBps,
                targetFps,
                tier.width,
                tier.height,
                fecGroupSize,
                tier.width != prevTier.width || tier.height != prevTier.height,
                targetFps != prevFps,
                qualityPreset.preferHevc);
    }

    private int selectFecGroupSize(double safeLoss, double safeFec, boolean heavyCongestion) {
        if (qualityPreset == QualityPreset.LOW_LATENCY) {
            if (safeLoss > 0.03) {
                return 6;
            }
            if (safeFec > 0.05) {
                if (fecGroupSize > 8) {
                    return 8;
                }
                if (heavyCongestion || safeFec > 0.10) {
                    return 6;
                }
                return 8;
            }
            return 12;
        }
        if (qualityPreset == QualityPreset.HIGH_QUALITY) {
            if (safeLoss > 0.03) {
                return 6;
            }
            if (safeFec > 0.05) {
                if (fecGroupSize > 6) {
                    return 6;
                }
                if (heavyCongestion || safeFec > 0.10) {
                    return 4;
                }
                return 6;
            }
            return 8;
        }
        if (qualityPreset == QualityPreset.SHARP_TEXT) {
            if (safeLoss > 0.03) {
                return 6;
            }
            if (safeFec > 0.05) {
                if (fecGroupSize > 8) {
                    return 8;
                }
                if (heavyCongestion || safeFec > 0.10) {
                    return 6;
                }
                return 8;
            }
            return qualityPreset.baseFecGroupSize;
        }
        if (safeLoss > 0.03) {
            return 4;
        }
        if (safeFec > 0.05) {
            if (fecGroupSize > 5) {
                return 5;
            }
            if (heavyCongestion || safeFec > 0.10) {
                return 4;
            }
            return 5;
        }
        return 8;
    }

    public double getRttEwmaMs() {
        return rttEwmaMs;
    }
}
