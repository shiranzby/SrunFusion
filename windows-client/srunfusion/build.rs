fn main() {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=icon.ico");
    let version = env!("CARGO_PKG_VERSION");
    let file_version = format!(
        "SRUN_FILE_VERSION={},{},{},0",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH"),
    );
    let version_text = format!("SRUN_VERSION_TEXT=\"{version}\"");
    match embed_resource::compile("app.rc", [file_version, version_text]) {
        embed_resource::CompilationResult::Ok => {}
        embed_resource::CompilationResult::NotWindows => {
            println!("cargo:warning=非 Windows 目标，跳过资源");
        }
        other => panic!("资源编译失败: {other:?}"),
    }
}
