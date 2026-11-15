# Changelog

All notable changes to PHANTOMROOM are documented here.

## [3.0.1] — 2026-11-15

### Fixed

- Install the rustls `CryptoProvider` before Arti bootstrap. Without this the
  GUI panicked on first network use (`Could not automatically determine the
  process-level CryptoProvider`).

### Added

- Portable **AppImage** (`PhantomRoom-3.0.1-x86_64.AppImage`) bundling the GUI,
  `phantom-mailboxd`, X11/Wayland and font libraries, plus a desktop entry and
  icon. Run `./PhantomRoom-3.0.1-x86_64.AppImage --mailboxd` to start the relay
  from the same bundle.

## [3.0.0] — 2026-11-15

### Added

- **Real peer sessions**
  - Phase A: TCP loopback session with the real X25519 + ML-KEM-768 handshake,
    six-emoji/six-digit SAS, bidirectional encrypted chat, file transfer and
    `PANIC_WIPE` over the isochronous 4096-byte tunnel.
  - Phase B: Arti onion service for the tunnel, quorum rendezvous over three
    blind mailboxes, `TcpTransportProvider`/`RoutingTransportProvider`, and a
    compact `PHANTOM1|...` join bundle.
- **GUI**
  - CPU-only `iced`/`tiny-skia` UI, scrambled keypad and word picker, blocking
    SAS gate, focus-locked preview, panic button/shortcut, CBR gear controls.
  - USB tripwire now spawns `UsbGuard` and triggers the wipe/abort path.
  - `--help` usage text and CLI modes for local and Tor sessions.
- **Security**
  - Zero-disk application code, Landlock/Seccomp cage, `RamVault` and
    `SecretVec` zeroization, CDR sanitisation in `wasmi`, EXIF/ANSI/bidi
    stripping, BLAKE3 file verification, AGPL-3.0 license and legal notice.

### Changed

- CDR guest build is isolated from the host `cargo clippy` wrapper and no
  longer inherits `RUSTFLAGS`/`CARGO_TARGET_DIR`.
- CI release build targets `phantom-app`; artifact upload is tag-only and
  best-effort so storage quota cannot fail the security gate.

### Known limitations

- Live Tor is not exercised by CI; the ignored `tor_onion_service_roundtrip`
  test requires Linux, `/dev/shm` and network access.
- On Windows/macOS the real Arti provider fails closed because there is no
  guaranteed RAM-backed `/dev/shm`; local Phase A sessions still work.
- The USB tripwire depends on `nusb` permissions; unavailable buses are
  reported in the UI instead of silently failing.
- This is security research software, not a replacement for a hardened OS.
