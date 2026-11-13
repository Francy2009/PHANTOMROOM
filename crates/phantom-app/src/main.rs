//! PHANTOMROOM GUI entry point.
//!
//! The secure boot sequence and the `iced` application land in Step 7. Keeping
//! the binary tiny until then guarantees the workspace is buildable without a
//! windowing session.

fn main() {
    // The GUI is implemented in Step 7; this entry point intentionally does
    // not open a window or touch the filesystem yet.
    let _ = phantom_app::APP_NAME;
}
