//! `appwall.exe`: the command line, and the logging service when Windows
//! starts it as `appwall.exe service`.

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(appwall::cli::run(&args));
}

#[cfg(not(windows))]
fn main() {
    eprintln!("appwall only runs on Windows.");
    std::process::exit(1);
}
