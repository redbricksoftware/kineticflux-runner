//! The text of a DOCX file: `extractRawText` of mammoth 1.13.1. Each paragraph ends with an empty line, deleted text is
//! left out, and line breaks give nothing.

use std::collections::HashMap;
use std::io::{Cursor, Read};

use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::NsReader;
use zip::ZipArchive;

use crate::{too_long, with_stack};

/// Tables inside tables need about ten levels each.
const MAX_DEPTH: usize = 1_000;
/// A part of the file, unpacked.
const MAX_PART_BYTES: u64 = 256 * 1024 * 1024;
const DOCUMENT_TYPE: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";

pub fn docx_to_text(bytes: &[u8], max_bytes: usize) -> Result<String, String> {
    with_stack(|| {
        let mut file = DocxFile::open(bytes)?;
        let path = file.document_path()?;
        let xml = file.read(&path)?.ok_or("Could not find main document part. Are you sure this is a valid .docx file?")?;
        drop(file);
        let tree = Tree::read(&xml)?;
        drop(xml);
        let body = tree.first(0, Tag::Body).ok_or("Could not find the body element: are you sure this is a docx file?")?;
        let mut reader = Reader { tree: &tree, deleted: Vec::new() };
        let content = reader.read_all(tree.children(body)).items;
        let mut text = String::new();
        write_text(&content, &mut text, max_bytes)?;
        Ok(text)
    })
}

struct DocxFile<'a> {
    zip: ZipArchive<Cursor<&'a [u8]>>,
    /// The last of several with the same name counts.
    parts: HashMap<String, usize>,
}

impl<'a> DocxFile<'a> {
    fn open(bytes: &'a [u8]) -> Result<Self, String> {
        let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(|error| match error {
            zip::result::ZipError::InvalidArchive(_) if !bytes.starts_with(b"PK") => "Can't find end of central directory : is this a zip file ?".to_string(),
            error => format!("Corrupted zip: {error}"),
        })?;
        let mut parts = HashMap::new();
        for index in 0..zip.len() {
            let entry = zip.by_index_raw(index).map_err(|error| format!("Corrupted zip: {error}"))?;
            if entry.encrypted() {
                return Err("Encrypted zip are not supported".into());
            }
            if !entry.is_dir() {
                parts.insert(resolved(&String::from_utf8_lossy(entry.name_raw())), index);
            }
        }
        Ok(Self { zip, parts })
    }

    fn read(&mut self, path: &str) -> Result<Option<String>, String> {
        let Some(index) = self.parts.get(path) else { return Ok(None) };
        let mut bytes = Vec::new();
        let entry = self.zip.by_index(*index).map_err(|error| format!("Corrupted zip: {error}"))?;
        entry.take(MAX_PART_BYTES + 1).read_to_end(&mut bytes).map_err(|error| format!("Corrupted zip: {error}"))?;
        if bytes.len() as u64 > MAX_PART_BYTES {
            return Err(format!("{path} is larger than {} MB", MAX_PART_BYTES / 1024 / 1024));
        }
        let text = String::from_utf8(bytes).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
        Ok(Some(match text.strip_prefix('\u{FEFF}') {
            Some(rest) => rest.to_string(),
            None => text,
        }))
    }

    /// The main part has another name in files of some programs: `_rels/.rels` says it.
    fn document_path(&mut self) -> Result<String, String> {
        let targets = match self.read("_rels/.rels")? {
            Some(xml) => document_targets(&xml)?,
            None => Vec::new(),
        };
        let target = targets.iter().map(|target| target.strip_prefix('/').unwrap_or(target)).find(|target| self.parts.contains_key(*target));
        Ok(target.unwrap_or("word/document.xml").to_string())
    }
}

/// `utils.resolve` of JSZip: a name without `.` and `..`.
fn resolved(name: &str) -> String {
    let parts: Vec<&str> = name.split('/').collect();
    let mut kept = Vec::new();
    for (at, part) in parts.iter().enumerate() {
        match *part {
            "." => {}
            "" if at != 0 && at != parts.len() - 1 => {}
            ".." => drop(kept.pop()),
            part => kept.push(part),
        }
    }
    kept.join("/")
}

fn xml_error(error: impl std::fmt::Display) -> String {
    format!("The XML of the document could not be read: {error}")
}

fn attribute(start: &BytesStart<'_>, name: &[u8]) -> Result<Option<String>, String> {
    for attribute in start.attributes() {
        let attribute = attribute.map_err(xml_error)?;
        if attribute.key.local_name().as_ref() == name {
            return unescaped(&String::from_utf8_lossy(&attribute.value)).map(Some);
        }
    }
    Ok(None)
}

fn document_targets(xml: &str) -> Result<Vec<String>, String> {
    let mut reader = NsReader::from_str(xml);
    let mut targets = Vec::new();
    let mut depth = 0;
    loop {
        let (namespace, event) = reader.read_resolved_event().map_err(xml_error)?;
        match &event {
            Event::Start(start) | Event::Empty(start) => {
                let is_relationship = namespace == ResolveResult::Bound(Namespace(b"http://schemas.openxmlformats.org/package/2006/relationships"))
                    && start.local_name().as_ref() == b"Relationship";
                if depth == 1 && is_relationship && attribute(start, b"Type")?.as_deref() == Some(DOCUMENT_TYPE) {
                    targets.extend(attribute(start, b"Target")?);
                }
                depth += usize::from(matches!(event, Event::Start(_)));
            }
            Event::End(_) => depth -= 1,
            Event::Eof => return Ok(targets),
            _ => {}
        }
    }
}

/// `&amp;` and the numbers. A `&` alone stays.
fn unescaped(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let length = rest[1..].find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '#')).unwrap_or(rest.len() - 1);
        let name = &rest[1..1 + length];
        if length == 0 || !rest[1 + length..].starts_with(';') {
            out.push('&');
            rest = &rest[1..];
            continue;
        }
        let number = name.strip_prefix('#').map(|number| match number.strip_prefix(['x', 'X']) {
            Some(number) => u32::from_str_radix(number, 16),
            None => number.parse(),
        });
        out.push(match (name, number) {
            (_, Some(Ok(code))) => char::from_u32(code).unwrap_or('\u{FFFD}'),
            ("amp", _) => '&',
            ("lt", _) => '<',
            ("gt", _) => '>',
            ("quot", _) => '"',
            ("apos", _) => '\'',
            _ => return Err(xml_error(format!("entity not found: &{name};"))),
        });
        rest = &rest[length + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// `normalizeLineEndings` of xmldom
fn with_line_feeds(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                chars.next_if(|next| matches!(next, '\n' | '\u{85}'));
                out.push('\n');
            }
            '\u{85}' | '\u{2028}' => out.push('\n'),
            c => out.push(c),
        }
    }
    out
}

/// The elements that matter for the text. All others are left out with what is in them, as in mammoth.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tag {
    Root,
    Body,
    Paragraph,
    Run,
    Text,
    Tab,
    NoBreakHyphen,
    SoftHyphen,
    Symbol,
    Bookmark,
    Table,
    Row,
    Cell,
    /// Only what is in it counts.
    Group,
    Picture,
    Alternate,
    Fallback,
    ContentControl,
    ContentControlProperties,
    ContentControlContent,
    Checkbox,
    ParagraphProperties,
    RunProperties,
    RowProperties,
    CellProperties,
    Deleted,
    GridSpan,
    VerticalMerge,
    /// The characters in a `Text`.
    Characters,
}

fn tag_of(namespace: &ResolveResult<'_>, name: &[u8]) -> Option<Tag> {
    let ResolveResult::Bound(Namespace(namespace)) = namespace else { return None };
    Some(match *namespace {
        b"http://schemas.openxmlformats.org/wordprocessingml/2006/main" | b"http://purl.oclc.org/ooxml/wordprocessingml/main" => match name {
            b"body" => Tag::Body,
            b"p" => Tag::Paragraph,
            b"r" => Tag::Run,
            b"t" => Tag::Text,
            b"tab" => Tag::Tab,
            b"noBreakHyphen" => Tag::NoBreakHyphen,
            b"softHyphen" => Tag::SoftHyphen,
            b"sym" => Tag::Symbol,
            b"bookmarkStart" => Tag::Bookmark,
            b"tbl" => Tag::Table,
            b"tr" => Tag::Row,
            b"tc" => Tag::Cell,
            b"pict" => Tag::Picture,
            b"sdt" => Tag::ContentControl,
            b"sdtPr" => Tag::ContentControlProperties,
            b"sdtContent" => Tag::ContentControlContent,
            b"pPr" => Tag::ParagraphProperties,
            b"rPr" => Tag::RunProperties,
            b"trPr" => Tag::RowProperties,
            b"tcPr" => Tag::CellProperties,
            b"del" => Tag::Deleted,
            b"gridSpan" => Tag::GridSpan,
            b"vMerge" => Tag::VerticalMerge,
            b"hyperlink" | b"customXml" | b"ins" | b"moveFromRangeEnd" | b"moveFromRangeStart" | b"moveTo" | b"moveToRangeEnd" | b"moveToRangeStart"
            | b"object" | b"smartTag" | b"drawing" | b"txbxContent" => Tag::Group,
            _ => return None,
        },
        b"http://schemas.openxmlformats.org/markup-compatibility/2006" => match name {
            b"AlternateContent" => Tag::Alternate,
            b"Fallback" => Tag::Fallback,
            _ => return None,
        },
        b"urn:schemas-microsoft-com:vml" => match name {
            b"roundrect" | b"shape" | b"textbox" | b"group" | b"rect" => Tag::Group,
            _ => return None,
        },
        b"http://schemas.microsoft.com/office/word/2010/wordml" if name == b"checkbox" => Tag::Checkbox,
        _ => return None,
    })
}

const NONE: u32 = u32::MAX;

struct Node {
    tag: Tag,
    first_child: u32,
    last_child: u32,
    next: u32,
    /// Of `Characters`: where they are in `Tree::text`.
    start: u32,
    end: u32,
}

struct Tree {
    nodes: Vec<Node>,
    text: String,
    /// The one attribute that counts, or the font and the character of a symbol.
    values: HashMap<u32, (Option<String>, Option<String>)>,
}

impl Tree {
    fn read(xml: &str) -> Result<Self, String> {
        let mut tree = Tree { nodes: Vec::new(), text: String::new(), values: HashMap::new() };
        let mut reader = NsReader::from_str(xml);
        let mut open: Vec<u32> = Vec::new();
        // Levels inside an element that is left out.
        let mut hidden = 0;
        let mut depth = 0;
        loop {
            let (namespace, event) = reader.read_resolved_event().map_err(xml_error)?;
            match &event {
                Event::Start(start) | Event::Empty(start) => {
                    let stays_open = matches!(event, Event::Start(_));
                    if depth == 0 && !tree.nodes.is_empty() {
                        return Err(xml_error("there is more than one root element"));
                    }
                    depth += usize::from(stays_open);
                    if depth > MAX_DEPTH {
                        return Err(format!("The document has more than {MAX_DEPTH} elements inside each other"));
                    }
                    let tag = if tree.nodes.is_empty() { Some(Tag::Root) } else { tag_of(&namespace, start.local_name().as_ref()) };
                    let Some(tag) = tag.filter(|_| hidden == 0) else {
                        hidden += usize::from(stays_open);
                        continue;
                    };
                    let id = tree.add(tag, open.last().copied())?;
                    match tag {
                        Tag::Symbol => drop(tree.values.insert(id, (attribute(start, b"font")?, attribute(start, b"char")?))),
                        Tag::GridSpan | Tag::VerticalMerge => drop(tree.values.insert(id, (attribute(start, b"val")?, None))),
                        Tag::Bookmark => drop(tree.values.insert(id, (attribute(start, b"name")?, None))),
                        _ => {}
                    }
                    if stays_open {
                        open.push(id);
                    }
                }
                Event::End(_) => {
                    depth -= 1;
                    if hidden > 0 {
                        hidden -= 1;
                    } else {
                        open.pop();
                    }
                }
                Event::Text(text) => tree.characters(hidden, &open, &unescaped(&with_line_feeds(&String::from_utf8_lossy(text)))?)?,
                Event::CData(text) => tree.characters(hidden, &open, &with_line_feeds(&String::from_utf8_lossy(text)))?,
                Event::Eof if depth > 0 => return Err(xml_error("an element is not closed")),
                Event::Eof if tree.nodes.is_empty() => return Err("XML document is missing root element".into()),
                Event::Eof => return Ok(tree),
                _ => {}
            }
        }
    }

    fn add(&mut self, tag: Tag, parent: Option<u32>) -> Result<u32, String> {
        let id = u32::try_from(self.nodes.len()).map_err(|_| "The document has too many elements")?;
        let at = self.text.len() as u32;
        self.nodes.push(Node { tag, first_child: NONE, last_child: NONE, next: NONE, start: at, end: at });
        if let Some(parent) = parent {
            let before = self.nodes[parent as usize].last_child;
            if before == NONE {
                self.nodes[parent as usize].first_child = id;
            } else {
                self.nodes[before as usize].next = id;
            }
            self.nodes[parent as usize].last_child = id;
        }
        Ok(id)
    }

    fn characters(&mut self, hidden: usize, open: &[u32], text: &str) -> Result<(), String> {
        let Some(parent) = open.last().copied().filter(|parent| hidden == 0 && self.nodes[*parent as usize].tag == Tag::Text) else { return Ok(()) };
        let id = self.add(Tag::Characters, Some(parent))?;
        self.text.push_str(text);
        self.nodes[id as usize].end = self.text.len() as u32;
        Ok(())
    }

    /// The elements in this one. In the place of alternatives are those for programs that know none of them.
    fn children(&self, node: u32) -> Vec<u32> {
        let mut found = Vec::new();
        let mut child = self.nodes[node as usize].first_child;
        while child != NONE {
            if self.nodes[child as usize].tag == Tag::Alternate {
                if let Some(fallback) = self.first(child, Tag::Fallback) {
                    found.extend(self.children(fallback));
                }
            } else {
                found.push(child);
            }
            child = self.nodes[child as usize].next;
        }
        found
    }

    fn first(&self, node: u32, tag: Tag) -> Option<u32> {
        self.children(node).into_iter().find(|child| self.nodes[*child as usize].tag == tag)
    }

    fn value(&self, node: u32) -> Option<&str> {
        self.values.get(&node).and_then(|values| values.0.as_deref())
    }

    fn text_of(&self, node: u32) -> String {
        self.children(node).iter().map(|child| &self.nodes[*child as usize]).map(|node| &self.text[node.start as usize..node.end as usize]).collect()
    }
}

enum Item {
    Text(String),
    Tab,
    Paragraph(Vec<Item>),
    Group(Vec<Item>),
    Row(Vec<Item>),
    Cell { items: Vec<Item>, columns: f64, goes_on: bool },
    /// Something without text.
    Other,
}

/// `extra`: text boxes, which come after the paragraph that they are in.
#[derive(Default)]
struct Found {
    items: Vec<Item>,
    extra: Vec<Item>,
}

impl Found {
    fn one(item: Item) -> Self {
        Self { items: vec![item], extra: Vec::new() }
    }

    fn map(self, change: impl FnOnce(Vec<Item>) -> Vec<Item>) -> Self {
        Self { items: change(self.items), extra: self.extra }
    }
}

struct Reader<'t> {
    tree: &'t Tree,
    /// What is in a deleted paragraph goes into the next one.
    deleted: Vec<u32>,
}

impl Reader<'_> {
    fn read_all(&mut self, nodes: Vec<u32>) -> Found {
        let mut all = Found::default();
        for node in nodes {
            let mut found = self.read(node);
            all.items.append(&mut found.items);
            all.extra.append(&mut found.extra);
        }
        all
    }

    fn read_children(&mut self, node: u32) -> Found {
        self.read_all(self.tree.children(node))
    }

    fn read(&mut self, node: u32) -> Found {
        let tree = self.tree;
        match tree.nodes[node as usize].tag {
            Tag::Paragraph => {
                let properties = tree.first(node, Tag::ParagraphProperties).and_then(|properties| tree.first(properties, Tag::RunProperties));
                if properties.is_some_and(|properties| tree.first(properties, Tag::Deleted).is_some()) {
                    self.deleted.extend(tree.children(node));
                    return Found::default();
                }
                let mut children = std::mem::take(&mut self.deleted);
                children.extend(tree.children(node));
                let Found { items, extra } = self.read_all(children);
                let mut found = Found::one(Item::Paragraph(items));
                found.items.extend(extra);
                found
            }
            Tag::Text => Found::one(Item::Text(tree.text_of(node))),
            Tag::Tab => Found::one(Item::Tab),
            Tag::NoBreakHyphen => Found::one(Item::Text("\u{2011}".into())),
            Tag::SoftHyphen => Found::one(Item::Text("\u{AD}".into())),
            Tag::Symbol => symbol(tree.values.get(&node)).map_or_else(Found::default, |text| Found::one(Item::Text(text.to_string()))),
            Tag::Bookmark if tree.value(node) != Some("_GoBack") => Found::one(Item::Other),
            Tag::Run => self.read_children(node).map(|items| vec![Item::Group(items)]),
            Tag::Group => self.read_children(node),
            Tag::Picture => {
                let mut found = self.read_children(node);
                found.extra.append(&mut found.items);
                found
            }
            Tag::ContentControl => self.read_content_control(node),
            Tag::Table => self.read_children(node).map(|rows| vec![Item::Group(without_merged_cells(rows))]),
            Tag::Row => {
                if tree.first(node, Tag::RowProperties).is_some_and(|properties| tree.first(properties, Tag::Deleted).is_some()) {
                    return Found::default();
                }
                self.read_children(node).map(|cells| vec![Item::Row(cells)])
            }
            Tag::Cell => {
                let properties = tree.first(node, Tag::CellProperties);
                let property = |tag| properties.and_then(|properties| tree.first(properties, tag));
                let columns = property(Tag::GridSpan).and_then(|span| tree.value(span)).filter(|span| !span.is_empty()).map_or(1.0, js_parse_int);
                let goes_on = property(Tag::VerticalMerge).is_some_and(|merge| matches!(tree.value(merge), None | Some("" | "continue")));
                self.read_children(node).map(|items| vec![Item::Cell { items, columns, goes_on }])
            }
            _ => Found::default(),
        }
    }

    /// The character of a check box is no text.
    fn read_content_control(&mut self, node: u32) -> Found {
        let tree = self.tree;
        let content = tree.first(node, Tag::ContentControlContent).map_or_else(Found::default, |content| self.read_children(content));
        if tree.first(node, Tag::ContentControlProperties).is_none_or(|properties| tree.first(properties, Tag::Checkbox).is_none()) {
            return content;
        }
        content.map(|mut items| if remove_first_text(&mut items) { items } else { vec![Item::Other] })
    }
}

fn remove_first_text(items: &mut [Item]) -> bool {
    items.iter_mut().any(|item| match item {
        Item::Text(text) if !text.is_empty() => {
            *item = Item::Other;
            true
        }
        Item::Paragraph(items) | Item::Group(items) | Item::Row(items) | Item::Cell { items, .. } => remove_first_text(items),
        _ => false,
    })
}

/// `calculateRowSpans`: a cell that goes on with the one above is left out, unless the table holds anything besides
/// rows and cells.
fn without_merged_cells(mut rows: Vec<Item>) -> Vec<Item> {
    let is_plain = |row: &Item| matches!(row, Item::Row(cells) if cells.iter().all(|cell| matches!(cell, Item::Cell { .. })));
    if !rows.iter().all(is_plain) {
        return rows;
    }
    let mut started = std::collections::HashSet::new();
    for row in &mut rows {
        let Item::Row(cells) = row else { continue };
        let mut column = 0.0_f64;
        cells.retain(|cell| {
            let Item::Cell { columns, goes_on, .. } = cell else { return true };
            let key = if column.is_nan() { None } else { Some(column as i64) };
            column += columns;
            // The first cell of a column stays in any case.
            started.insert(key) || !goes_on
        });
    }
    rows
}

fn js_parse_int(text: &str) -> f64 {
    let text = text.trim_start();
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let count = digits.bytes().take_while(u8::is_ascii_digit).count();
    let number = digits[..count].parse::<f64>().unwrap_or(f64::NAN);
    if text.starts_with('-') { -number } else { number }
}

/// A character of a font for symbols, such as Wingdings.
fn symbol(values: Option<&(Option<String>, Option<String>)>) -> Option<char> {
    static FONTS: std::sync::OnceLock<HashMap<String, HashMap<String, u32>>> = std::sync::OnceLock::new();
    let (Some(font), Some(code)) = values? else { return None };
    let fonts = FONTS.get_or_init(|| serde_json::from_str(include_str!("../assets/symbol_fonts.json")).expect("the table of symbols"));
    let characters = fonts.get(&font.to_uppercase())?;
    let find = |code: &str| {
        let code = code.trim_start();
        let digits = code.strip_prefix("0x").or(code.strip_prefix("0X")).unwrap_or(code);
        let count = digits.bytes().take_while(u8::is_ascii_hexdigit).count();
        let code = u32::from_str_radix(&digits[..count], 16).ok()?;
        characters.get(&code.to_string()).and_then(|code| char::from_u32(*code))
    };
    find(code).or_else(|| code.strip_prefix("F0").filter(|rest| rest.chars().count() == 2).and_then(find))
}

fn write_text(items: &[Item], out: &mut String, max_bytes: usize) -> Result<(), String> {
    for item in items {
        match item {
            Item::Text(text) => out.push_str(text),
            Item::Tab => out.push('\t'),
            Item::Paragraph(items) => {
                write_text(items, out, max_bytes)?;
                out.push_str("\n\n");
            }
            Item::Group(items) | Item::Row(items) | Item::Cell { items, .. } => write_text(items, out, max_bytes)?,
            Item::Other => {}
        }
        if out.len() > max_bytes {
            return Err(too_long(max_bytes));
        }
    }
    Ok(())
}
