# ScreenMirror — Ultra-Lean Low-Latency Android Screen Mirroring APK

Zero-bloat multi-module Android project implementing an end-to-end LAN/Wi-Fi Direct screen mirroring system for phones and low-RAM Smart TVs (targeting ~4–7 MB split APK, no Jetpack Compose, no WebView, no `libwebrtc`, no Flutter).

## Modules

- **`:core-protocol`** (Pure Java 17, zero external dependencies):
  - `WirePacket`: 28-byte binary header, MTU-safe <= 1280-byte outer UDP datagrams (including 24-byte AEAD overhead + 2-byte XOR-FEC length prefix).
  - `XorFec`: Single-packet XOR Forward Error Correction with exact length recovery for variable-size tail fragments.
  - `FrameReassembler`: Bounded 4-frame in-flight ring, strict P-frame boundary drop on unrecoverable loss until next IDR keyframe, 350 ms PLI/FIR cooldown.
  - `AdaptiveController`: Adjusts bitrate and steps FPS (`60 -> 30`) before scaling resolution (`1080p -> 720p -> 540p`) under congestion or thermal pressure.
  - `PairingAuth`: CSPRNG 6-digit PIN + 256-bit session key, constant-time `MessageDigest.isEqual`, 5-attempt lockout, 64-packet sliding-window anti-replay filter.

- **`:native-core`** (Rust NDK `cdylib`):
  - ChaCha20-Poly1305 AEAD UDP transport (`crypto.rs`, `transport.rs`), zero-alloc XOR-FEC (`fec.rs`), 0–1 frame cap jitter buffer (`jitter.rs`), `ANativeWindow`/`AMediaCodec` handoff, and seamless `rebind_socket` for `NetworkCallback` Wi-Fi blips.

- **`:app`** (Kotlin Android Dual-Mode Sender + TV Receiver):
  - **TV Receiver**: `TvReceiverActivity` (`FLAG_KEEP_SCREEN_ON`, `SurfaceView` HWC overlay, D-pad PIN/QR UI, auto-hiding HUD), `LowLatencyDecoder` (safe `KEY_LOW_LATENCY=1` probe + H.264 Constrained Baseline `42e01f` + 350 ms `flush()` cooldown + `onStop()` release), `AudioReceiver` (`AudioTrack` `PERFORMANCE_MODE_LOW_LATENCY`).
  - **Sender**: `ScreenCaptureService` (strict Android 14/15 `startForeground(..., MEDIA_PROJECTION)` order, `MediaProjection.Callback.onStop()`, `WIFI_MODE_FULL_LOW_LATENCY`, `OnThermalStatusChangedListener`, `AudioPlaybackCaptureConfiguration`, `MediaCodec.createInputSurface()`).
  - **Discovery**: `DiscoveryManager` (`NsdManager` mDNS, `sm://ip:port?pin=...` deep link, `WifiP2pManager` fallback, `NetworkCallback` rebind).

## Build Instructions (with Android SDK + NDK + Rust)

```bash
# 1. Build Rust NDK shared libraries into app/src/main/jniLibs/
cd native-core
cargo ndk -t armeabi-v7a -t arm64-v8a -o ../app/src/main/jniLibs build --release

# 2. Build split release APKs
cd ..
./gradlew assembleRelease
```
