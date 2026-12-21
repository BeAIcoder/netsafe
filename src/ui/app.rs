//! NetSafe graphical interface (egui/eframe).
//!
//! The UI is split into included source fragments to keep each file focused:
//! theme + reusable widgets, persisted app state/engine glue, Scan/Fix pages, Undo/History pages
//! and modals, and the `eframe::App` entry point.
include!("app_theme.rs");
include!("app_state.rs");
include!("app_pages_a.rs");
include!("app_pages_b.rs");
include!("app_entry.rs");
