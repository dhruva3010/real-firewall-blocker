//! Embeds the icon and version details (assets/appwall.rc) into the Windows
//! programs. Does nothing when building for other platforms.

fn main() {
    println!("cargo:rerun-if-changed=assets/appwall.rc");
    println!("cargo:rerun-if-changed=assets/appwall.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = env!("CARGO_PKG_VERSION");
    let mut parts: Vec<String> = version
        .split(['.', '-', '+'])
        .take(3)
        .map(|p| p.parse::<u16>().unwrap_or(0).to_string())
        .collect();
    parts.resize(4, "0".into());
    // The version goes in a generated header rather than in -D options,
    // because rc.exe and windres quote string macros differently.
    // embed-resource adds OUT_DIR to the resource compiler's include path.
    let header = format!(
        "#define APPWALL_VERSION_NUM {}\n#define APPWALL_VERSION_STR \"{version}\"\n",
        parts.join(",")
    );
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR is set by cargo");
    std::fs::write(
        std::path::Path::new(&out_dir).join("appwall_version.h"),
        header,
    )
    .expect("writing appwall_version.h");
    embed_resource::compile("assets/appwall.rc", embed_resource::NONE)
        .manifest_required()
        .expect("embedding the icon failed; on Windows this needs the Windows SDK's rc.exe (installed with Visual Studio Build Tools)");
}
