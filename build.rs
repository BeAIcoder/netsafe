// Embeds the application manifest directly into the executable (works with the GNU and MSVC toolchains,
// no rc.exe / windres needed): require administrator, UTF-8 code page, per-monitor DPI, long paths.
use embed_manifest::manifest::{ExecutionLevel, SupportedOS};
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    embed_manifest(
        new_manifest("NetSafe.NetSafe")
            .version(0, 4, 0, 0)
            .supported_os(SupportedOS::Windows10..)
            .requested_execution_level(ExecutionLevel::RequireAdministrator),
    )
    .expect("unable to embed the Windows application manifest");
}
