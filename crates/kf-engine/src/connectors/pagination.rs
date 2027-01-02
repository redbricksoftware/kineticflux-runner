//! Shared pagination helpers ported from:
//! - `runner/src/connectors/_linkHeader.ts`
//! - `runner/src/connectors/_nextLink.ts`
//! - `runner/src/connectors/_paging.ts`

use std::collections::HashSet;
use std::future::Future;

use crate::connectors::helpers::ConnectorError;

pub const MAX_PAGES: usize = 200;
const ANY_HOST: &str = "https://next.invalid";
const SAME_PAGE_AGAIN_MSG: &str =
    "The answer names a page that was already read as the next page. Reading on would never end, so the step stopped.";

/// Extract the URI of `Link: <https://...>; rel="next"` (RFC 8288), scanning left-to-right
/// once so odd headers cannot make a regex slow.
pub fn next_link(link: Option<&str>) -> Option<String> {
    let raw = link?;
    for part in raw.split('<').skip(1) {
        if let Some(end) = part.find('>') {
            let params = &part[end + 1..];
            if params.split(';').skip(1).any(is_rel_next) {
                return Some(part[..end].to_string());
            }
        }
    }
    None
}

fn is_rel_next(param: &str) -> bool {
    let Some((name, value)) = param.split_once('=') else {
        return false;
    };
    if !name.trim().eq_ignore_ascii_case("rel") {
        return false;
    }
    let first = value.split(',').next().unwrap_or("");
    let unquoted = first.replace('"', "").to_ascii_lowercase();
    unquoted.split_whitespace().any(|tok| tok == "next")
}

fn same_page_again(vendor: &str) -> ConnectorError {
    ConnectorError::plain("CONNECTOR_API_ERROR", vendor, SAME_PAGE_AGAIN_MSG)
}

fn sorted_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.sort();
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(&k, &v);
    }
    ser.finish()
}

/// Extract the query string of a vendor's `next` link while keeping our host and path fixed.
pub fn cursor_of_link(vendor: &str, link: Option<&str>, asked: Option<&str>) -> Result<String, ConnectorError> {
    let cursor = match link {
        Some(l) => url::Url::parse(l)
            .or_else(|_| url::Url::parse(ANY_HOST).and_then(|base| base.join(l)))
            .ok()
            .and_then(|u| u.query().map(str::to_string))
            .unwrap_or_default(),
        None => String::new(),
    };
    if !cursor.is_empty() {
        if let Some(a) = asked.filter(|s| !s.is_empty()) {
            if sorted_query(&cursor) == sorted_query(a) {
                return Err(same_page_again(vendor));
            }
        }
    }
    Ok(cursor)
}

/// Guard against a vendor repeating the same cursor verbatim.
pub fn new_cursor<'a>(vendor: &str, next: Option<&'a str>, asked: Option<&str>) -> Result<Option<&'a str>, ConnectorError> {
    if let (Some(n), Some(a)) = (next, asked) {
        if !n.is_empty() && n == a {
            return Err(same_page_again(vendor));
        }
    }
    Ok(next)
}

/// Extract the query-string cursor from an RFC 8288 `Link` response header.
pub fn cursor_of_header(vendor: &str, header: Option<&str>, asked: Option<&str>) -> Result<String, ConnectorError> {
    let link = next_link(header);
    cursor_of_link(vendor, link.as_deref(), asked)
}

/// Encode the query string for a page: the cursor query when non-empty, else `first`.
pub fn page_query(cursor: Option<&str>, first: &[(&str, &str)]) -> String {
    if let Some(c) = cursor.filter(|s| !s.is_empty()) {
        return c.to_string();
    }
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for &(k, v) in first {
        ser.append_pair(k, v);
    }
    ser.finish()
}

/// Tracks every cursor seen during a multi-page read and refuses repeats.
pub struct CursorTracker<'a> {
    vendor: &'a str,
    seen: HashSet<String>,
}

impl<'a> CursorTracker<'a> {
    pub fn new(vendor: &'a str) -> Self {
        Self {
            vendor,
            seen: HashSet::new(),
        }
    }

    pub fn record(&mut self, cursor: &str) -> Result<(), ConnectorError> {
        if !self.seen.insert(cursor.to_string()) {
            return Err(same_page_again(self.vendor));
        }
        Ok(())
    }
}

pub struct Page<T, C> {
    pub items: Vec<T>,
    pub next: Option<C>,
}

/// Collect paginated items up to `max_items` across at most `MAX_PAGES` pages.
/// Returns `(items, truncated)`.
pub async fn collect_pages<T, C, F, Fut>(
    max_items: usize,
    mut get_page: F,
) -> Result<(Vec<T>, bool), ConnectorError>
where
    C: Eq + std::hash::Hash + ToString + Clone,
    F: FnMut(Option<C>) -> Fut,
    Fut: Future<Output = Result<Page<T, C>, ConnectorError>>,
{
    let mut items = Vec::new();
    let mut seen: HashSet<C> = HashSet::new();
    let mut cursor: Option<C> = None;
    for _ in 0..MAX_PAGES {
        let page = get_page(cursor.clone()).await?;
        for item in page.items {
            if items.len() == max_items {
                return Ok((items, true));
            }
            items.push(item);
        }
        let Some(next) = page.next else {
            return Ok((items, false));
        };
        if next.to_string().is_empty() {
            return Ok((items, false));
        }
        if items.len() == max_items || !seen.insert(next.clone()) {
            break;
        }
        cursor = Some(next);
    }
    Ok((items, true))
}
