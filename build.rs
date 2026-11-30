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
    let num = format!("APPWALL_VERSION_NUM={}", parts.join(","));
    let text = format!("APPWALL_VERSION_STR=\\\"{version}\\\"");
    embed_resource::compile("assets/appwall.rc", [num, text])
        .manifest_required()
        .expect("embedding the icon failed; on Windows this needs the Windows SDK's rc.exe (installed with Visual Studio Build Tools)");
}
