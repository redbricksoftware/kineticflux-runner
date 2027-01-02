//! The bodies of messages: as the text that svc gets, with what parsing it costs there, and the memory that they take here.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::hash::format_js_string;
use crate::memory_budget::MemoryBudget;
use crate::raw_json::{RawJson, RawJsonError, DEFAULT_MAX_DEPTH};

const MB: usize = 1024 * 1024;

/// The JSON of a body, written like `JSON.stringify` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    pub text: String,
    /// What the objects of the body take in svc, with two texts as large as it. svc reserves that much before it asks for the body.
    pub cost: u64,
}

impl Body {
    /// Of a text that is JSON, or else any text. `Err` says why no run can have it.
    pub fn of(raw: String) -> Result<Self, String> {
        let raw: Arc<str> = raw.into();
        match RawJson::parse(Arc::clone(&raw), DEFAULT_MAX_DEPTH).and_then(|json| json.to_js_canonical_string()) {
            Ok(text) => Ok(Self::new(text)),
            Err(RawJsonError::MaxDepthExceeded(levels)) => {
                Err(format!("The message is too deep to start a run: its JSON has more than {levels} levels. Send it with fewer levels."))
            }
            Err(_) => Ok(Self::new(format_js_string(&raw))),
        }
    }

    pub fn null() -> Self {
        Self::new("null".to_string())
    }

    fn new(text: String) -> Self {
        // V8 needs two bytes for each character as soon as one is above U+00FF, also as an escape.
        let is_wide = text.bytes().any(|byte| byte >= 0xc4) || text.contains("\\u");
        let texts = if is_wide { 4 } else { 2 };
        let cost = cost_of_objects(text.as_bytes()) + texts * text.len() as u64;
        Self { text, cost }
    }
}

/// The memory of Node for what parsing a JSON text makes, at most. Numbers of `JsonValueCounter` in the Node runner, with which svc
/// counts as well. A text that does not begin with `{` or `[` in any of its lines costs nothing.
fn cost_of_objects(text: &[u8]) -> u64 {
    const CONTAINER: u64 = 64;
    const MEMBER: u64 = 150;
    /// A number as key makes an object much larger.
    const NUMBERED_MEMBER: u64 = 310;
    const ELEMENT: u64 = 25;
    // The text comes from our own writer: it is one line, and every string in it ends.
    if !matches!(text.first(), Some(b'{' | b'[')) {
        return 0;
    }
    let mut cost = 0;
    let mut first_of_string = 0;
    let mut at = 0;
    while at < text.len() {
        match text[at] {
            b'"' => {
                at += 1;
                first_of_string = text[at];
                while text[at] != b'"' {
                    at += if text[at] == b'\\' { 2 } else { 1 };
                }
            }
            b',' => cost += ELEMENT,
            // An escape can stand for a digit.
            b':' if first_of_string.is_ascii_digit() || first_of_string == b'\\' => cost += NUMBERED_MEMBER,
            b':' => cost += MEMBER,
            b'{' | b'[' => cost += CONTAINER,
            _ => {}
        }
        at += 1;
    }
    cost
}

/// A body is there as it came, while it is read, and as the text for svc.
const COPIES: usize = 3;
const UNIT: usize = 16 * 1024;

/// Limits what the bodies of all triggers in this process take together. They belong to many organizations, and svc may take long to
/// answer, so one organization gets half of it at most. A message that is larger than that waits until it is alone.
pub struct BodyMemory {
    units: usize,
    all: Arc<Semaphore>,
    of_organization: Mutex<HashMap<String, Weak<Semaphore>>>,
}

/// Given back when it is dropped.
pub struct Room {
    parts: Vec<OwnedSemaphorePermit>,
}

impl BodyMemory {
    pub fn new(bytes: usize) -> Arc<Self> {
        let units = (bytes / UNIT).clamp(2, Semaphore::MAX_PERMITS.min(u32::MAX as usize));
        Arc::new(Self { units, all: Arc::new(Semaphore::new(units)), of_organization: Mutex::default() })
    }

    /// Half of the memory budget of the process. What the messages of the sources take before their turn is not in it.
    pub fn of_process() -> Arc<Self> {
        Self::new((MemoryBudget::from_cgroup_or_mb(None).limit_bytes() / 2).clamp(32 * MB, 512 * MB))
    }

    /// Room for a body of `bytes`, as soon as it is there. Who waits gets it in the order of arrival.
    pub async fn room_for(&self, organization: Option<&str>, bytes: usize) -> Room {
        let mut parts = Vec::new();
        for (semaphore, most) in self.semaphores(organization) {
            let wanted = units_for(bytes).min(most) as u32;
            parts.push(semaphore.acquire_many_owned(wanted).await.expect("nobody closes it"));
        }
        Room { parts }
    }

    /// Room for an answer of up to `wanted` messages with `bytes` each, before it is asked for: for as many as there is room for now.
    /// Nobody waits for it, and for a single message nothing is reserved.
    pub fn room_for_batch(&self, organization: Option<&str>, wanted: usize, bytes: impl Fn(usize) -> usize) -> Option<(usize, Room)> {
        let semaphores = self.semaphores(organization);
        // More than half would leave nothing to the other organizations while the source answers.
        let most = self.units / 2;
        (2..=wanted).rev().find_map(|count| {
            let units = units_for(bytes(count));
            let take = |(semaphore, _): &(Arc<Semaphore>, usize)| semaphore.clone().try_acquire_many_owned(units as u32).ok();
            let parts = (units <= most).then(|| semaphores.iter().map(take).collect::<Option<Vec<_>>>())??;
            Some((count, Room { parts }))
        })
    }

    /// Always in this order: first the one of the organization, then the one of all.
    fn semaphores(&self, organization: Option<&str>) -> Vec<(Arc<Semaphore>, usize)> {
        let mut out = Vec::new();
        if let Some(organization) = organization {
            let share = self.units / 2;
            let mut known = self.of_organization.lock().unwrap_or_else(|e| e.into_inner());
            let own = known.get(organization).and_then(Weak::upgrade).unwrap_or_else(|| {
                let new = Arc::new(Semaphore::new(share));
                known.retain(|_, semaphore| semaphore.strong_count() > 0);
                known.insert(organization.to_string(), Arc::downgrade(&new));
                new
            });
            out.push((own, share));
        }
        out.push((Arc::clone(&self.all), self.units));
        out
    }
}

impl Room {
    /// Gives back what bodies of `bytes` do not need.
    pub fn shrink_to(&mut self, bytes: usize) {
        for part in &mut self.parts {
            let rest = part.num_permits().saturating_sub(units_for(bytes));
            drop(part.split(rest));
        }
    }
}

fn units_for(bytes: usize) -> usize {
    (bytes.saturating_mul(COPIES) / UNIT + 1).min(u32::MAX as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn text_of(raw: &str) -> String {
        Body::of(raw.to_string()).unwrap().text
    }

    #[test]
    fn a_body_is_written_as_node_writes_it() {
        for (raw, text) in [
            (r#" {"b":1.50,"a":[1e400,-0],"2":"é\u0041","b":2} "#, r#"{"2":"éA","b":2,"a":[null,0]}"#),
            ("not json", r#""not json""#),
            ("", r#""""#),
            ("\u{feff}{}", "\"\u{feff}{}\""),
            ("null", "null"),
            (r#""\ud800""#, r#""\ud800""#),
        ] {
            assert_eq!(text_of(raw), text, "{raw}");
        }
    }

    #[test]
    fn a_body_that_is_too_deep_for_a_run_is_refused() {
        let deep = |levels: usize| "[".repeat(levels) + &"]".repeat(levels);
        assert_eq!(text_of(&deep(512)), deep(512));
        assert!(Body::of(deep(513)).unwrap_err().contains("more than 512 levels"));
    }

    #[test]
    fn hard_json_takes_no_long_time() {
        let levels = 500;
        for raw in [
            "[".repeat(levels) + &"0,".repeat(MB) + "0" + &"]".repeat(levels),
            // Every level has to be put in order.
            "{\"b\":1,\"1\":".repeat(levels) + "\"" + &"x".repeat(2 * MB) + "\"" + &"}".repeat(levels),
        ] {
            let start = std::time::Instant::now();
            assert_eq!(text_of(&raw).len(), raw.len());
            println!("{} bytes in {:?}", raw.len(), start.elapsed());
            assert!(start.elapsed() < Duration::from_secs(20));
        }
    }

    #[tokio::test]
    async fn one_organization_leaves_room_for_the_others() {
        let memory = BodyMemory::new(64 * MB);
        let first = memory.room_for(Some("a"), 10 * MB).await;
        let soon = |org, bytes| tokio::time::timeout(Duration::from_millis(50), memory.room_for(Some(org), bytes));
        assert!(soon("a", 10 * MB).await.is_err(), "it has its share");
        let other = soon("b", 10 * MB).await.expect("the others have theirs");
        drop((first, other));
        // Larger than everything: it goes on alone.
        let huge = soon("a", 1000 * MB).await.expect("one can always go on");
        assert!(soon("a", 1).await.is_err());
        drop(huge);
        assert_eq!(memory.all.available_permits(), memory.units);
    }

    #[tokio::test]
    async fn a_batch_is_as_large_as_there_is_room() {
        let memory = BodyMemory::new(64 * MB);
        let (count, mut room) = memory.room_for_batch(Some("a"), 9, |count| count * 4 * MB).unwrap();
        assert_eq!(count, 2);
        assert!(memory.room_for_batch(Some("a"), 9, |count| count * 4 * MB).is_none());
        room.shrink_to(0);
        assert!(memory.room_for_batch(Some("a"), 9, |count| count * 4 * MB).is_some());
    }
}
