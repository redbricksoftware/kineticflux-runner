//! Compiles the JavaScript sandbox for the target processor, which would take half a second at every start of a worker.

use std::path::Path;

#[path = "src/js_engine_config.rs"]
mod js_engine_config;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=assets/qjs-wasi.wasm");
    println!("cargo:rerun-if-changed=src/js_engine_config.rs");
    println!("cargo:rerun-if-changed=build.rs");
    let mut config = js_engine_config::compile_config();
    // With a named target, wasmtime counts on nothing that only the processor of this computer has.
    config.target(&std::env::var("TARGET")?)?;
    let engine = wasmtime::Engine::new(&config)?;
    let module = engine.precompile_module(&std::fs::read("assets/qjs-wasi.wasm")?)?;
    std::fs::write(Path::new(&std::env::var("OUT_DIR")?).join("qjs-wasi.cwasm"), module)?;
    Ok(())
}
