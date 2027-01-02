use std::path::{Path, PathBuf};

fn vendor_platform() -> &'static str {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    match (os.as_str(), arch.as_str()) {
        ("macos", "aarch64") => "mac-arm64",
        ("linux", "x86_64") => "linux-x64",
        ("linux", "aarch64") => "linux-arm64",
        _ => panic!("Unsupported platform for vendored libvips: {os}-{arch}"),
    }
}

fn find_vips_cpp_lib(lib_dir: &Path) -> String {
    let entries = std::fs::read_dir(lib_dir).unwrap_or_else(|e| {
        panic!(
            "Failed to read vendored libvips dir {} (run ./tools/fetch-native.sh {}): {e}",
            lib_dir.display(),
            vendor_platform()
        )
    });
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        // macOS: libvips-cpp.8.18.8.dylib -> vips-cpp.8.18.8
        if let Some(stem) = s
            .strip_prefix("lib")
            .and_then(|rest| rest.strip_suffix(".dylib"))
        {
            if stem.starts_with("vips-cpp") {
                return stem.to_string();
            }
        }
        // Linux: the file has its version after ".so", so the linker needs the whole name.
        if s.starts_with("libvips-cpp.so") {
            return s.into_owned();
        }
    }
    panic!(
        "No libvips-cpp shared library found in {} (run ./tools/fetch-native.sh {})",
        lib_dir.display(),
        vendor_platform()
    );
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ws_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let platform = vendor_platform();
    let vips_dev = ws_root.join("vendor").join("libvips").join("dev");
    let vips_plat = ws_root.join("vendor").join("libvips").join(platform);
    let lib_dir = vips_plat.join("lib");

    let dev_inc = vips_dev.join("include");
    let glib_inc = dev_inc.join("glib-2.0");
    let glib_cfg_inc = lib_dir.join("glib-2.0").join("include");

    for required in [&dev_inc, &glib_inc, &glib_cfg_inc, &lib_dir] {
        assert!(
            required.is_dir(),
            "Missing vendored libvips path {} — run ./tools/fetch-native.sh {}",
            required.display(),
            platform
        );
    }

    println!("cargo:rerun-if-changed=src/vips_resize.cc");
    println!("cargo:rerun-if-changed=build.rs");

    cc::Build::new()
        .cpp(true)
        .std("c++17")
        .file("src/vips_resize.cc")
        .include(&dev_inc)
        .include(&glib_inc)
        .include(&glib_cfg_inc)
        .flag_if_supported("-Wno-deprecated-declarations")
        .flag_if_supported("-Wno-unused-parameter")
        .compile("kf_vips_resize");

    let lib_name = find_vips_cpp_lib(&lib_dir);
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    // An installed program finds libvips in `lib` beside its `bin`, where its user can replace
    // it; that place comes first. A program in `target` finds it in `vendor`.
    let (kind, installed) = match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("macos") => ("dylib", "@executable_path/../lib"),
        _ => ("dylib:+verbatim", "$ORIGIN/../lib"),
    };
    println!("cargo:rustc-link-lib={kind}={lib_name}");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{installed}");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}", lib_dir.display());
}
