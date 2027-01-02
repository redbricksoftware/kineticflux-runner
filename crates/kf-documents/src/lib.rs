//! Plain text from documents, as the Node runner gives it. `kf-native-helper` runs this in a process of its own, with a
//! limit for time and memory: a document of a customer can be anything.

mod docx;
mod entities;
mod html;
mod html_text;

pub use docx::docx_to_text;
pub use html_text::html_to_text;

/// Both readers go down one level of the call stack for each level of the document, up to a limit of their own.
const STACK_BYTES: usize = 64 * 1024 * 1024;

fn with_stack<T: Send>(read: impl FnOnce() -> Result<T, String> + Send) -> Result<T, String> {
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new().name("kf-document".into()).stack_size(STACK_BYTES).spawn_scoped(scope, read);
        match thread.map(|thread| thread.join()) {
            Ok(Ok(result)) => result,
            _ => Err("The document could not be read".into()),
        }
    })
}

fn too_long(max_bytes: usize) -> String {
    format!("Extracted text exceeds {} MB cap", max_bytes / 1024 / 1024)
}
