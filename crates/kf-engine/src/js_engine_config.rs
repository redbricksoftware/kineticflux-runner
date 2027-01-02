//! The settings that `qjs-wasi.wasm` is compiled with. `build.rs` includes this file, so that both use the same.

pub fn compile_config() -> wasmtime::Config {
    let mut config = wasmtime::Config::new();
    config.epoch_interruption(true);
    config
}
