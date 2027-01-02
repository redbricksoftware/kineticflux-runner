//! The elements and texts of a page: `Tokenizer.ts`, `Parser.ts` of htmlparser2 10.1.0 and the tree of domhandler 5.0.3.
//!
//! No browser reads pages like this, and the text depends on it (which tags close others, what an unfinished tag
//! becomes), so the states and their order are those of the originals.

use crate::entities::read_entity;

/// Pages have less than 100 levels, browsers stop at 512. See `extract.ts` of the Node runner.
pub const MAX_DEPTH: usize = 1_000;
const MAX_NODES: usize = 20_000_000;
pub const NONE: u32 = u32::MAX;

/// What the element means for the text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Text,
    /// Comments, instructions, and the elements `script` and `style` with all that is in them.
    Hidden,
    Inline,
    Body,
    Image,
    LineBreak,
    Rule,
    /// Blocks, by the empty lines before and after them: (1, 1), (2, 2)
    Block,
    Paragraph,
    /// (3, 2) and (2, 2)
    BigHeading,
    Heading,
    Pre,
    Quote,
    BulletList,
    NumberedList,
    ListItem,
}

fn kind_of(name: &str) -> Kind {
    match name {
        "script" | "style" => Kind::Hidden,
        "body" => Kind::Body,
        "img" => Kind::Image,
        "br" => Kind::LineBreak,
        "hr" => Kind::Rule,
        "article" | "aside" | "div" | "footer" | "form" | "header" | "main" | "nav" | "section" => Kind::Block,
        "p" | "table" => Kind::Paragraph,
        "h1" | "h2" | "h3" => Kind::BigHeading,
        "h4" | "h5" | "h6" => Kind::Heading,
        "pre" => Kind::Pre,
        "blockquote" => Kind::Quote,
        "ul" => Kind::BulletList,
        "ol" => Kind::NumberedList,
        "li" => Kind::ListItem,
        _ => Kind::Inline,
    }
}

pub struct Node {
    pub kind: Kind,
    /// Of a text: where it is in `Page::text`. Of a numbered list: `start` is its place in `Page::numbered`.
    start: u32,
    end: u32,
    pub first_child: u32,
    last_child: u32,
    pub next: u32,
}

#[derive(Default)]
pub struct Numbering {
    pub start: Option<String>,
    pub style: Option<String>,
}

/// Node 0 is the page itself.
pub struct Page {
    pub nodes: Vec<Node>,
    text: String,
    numbered: Vec<Numbering>,
}

impl Page {
    pub fn text(&self, node: &Node) -> &str {
        &self.text[node.start as usize..node.end as usize]
    }

    pub fn numbering(&self, node: &Node) -> &Numbering {
        &self.numbered[node.start as usize]
    }

    pub fn children(&self, node: u32) -> impl Iterator<Item = u32> + '_ {
        let first = self.nodes[node as usize].first_child;
        std::iter::successors((first != NONE).then_some(first), |at| {
            let next = self.nodes[*at as usize].next;
            (next != NONE).then_some(next)
        })
    }
}

/// The open elements that end when this one starts.
fn closes(name: &str) -> &'static [&'static str] {
    const FORM: &[&str] = &["input", "option", "optgroup", "select", "button", "datalist", "textarea"];
    match name {
        "tr" => &["tr", "th", "td"],
        "th" => &["th"],
        "td" => &["thead", "th", "td"],
        "body" => &["head", "link", "script"],
        "li" => &["li"],
        "select" | "input" | "output" | "button" | "datalist" | "textarea" => FORM,
        "option" => &["option"],
        "optgroup" => &["optgroup", "option"],
        "dd" | "dt" => &["dd", "dt"],
        "rt" | "rp" => &["rt", "rp"],
        "tbody" | "tfoot" => &["thead", "tbody"],
        "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "address" | "article" | "aside" | "blockquote" | "details" | "div" | "dl" | "fieldset"
        | "figcaption" | "figure" | "footer" | "form" | "header" | "hr" | "main" | "nav" | "ol" | "pre" | "section" | "table" | "ul" => &["p"],
        _ => &[],
    }
}

fn is_void(name: &str) -> bool {
    matches!(
        name,
        "area" | "base" | "basefont" | "br" | "col" | "command" | "embed" | "frame" | "hr" | "img" | "input" | "isindex" | "keygen" | "link" | "meta"
            | "param" | "source" | "track" | "wbr"
    )
}

fn is_foreign(name: &str) -> bool {
    matches!(name, "math" | "svg")
}

fn is_html_inside_foreign(name: &str) -> bool {
    matches!(name, "mi" | "mo" | "mn" | "ms" | "mtext" | "annotation-xml" | "foreignobject" | "desc" | "title")
}

/// Builds the tree: `Parser.ts` with the handler of domhandler.
struct Builder<'a> {
    html: &'a str,
    page: Page,
    /// The names of the open elements, and their nodes. The page is the first node and has no name.
    names: Vec<String>,
    open: Vec<u32>,
    /// A text that goes on when more text comes.
    last_text: bool,
    tag: String,
    /// The attributes of a numbered list. The others are not needed.
    attributes: Option<Numbering>,
    attribute: String,
    value: String,
    /// Whether `<a/>` ends the element at once.
    foreign: Vec<bool>,
}

impl<'a> Builder<'a> {
    fn add(&mut self, kind: Kind, start: u32) -> Result<u32, String> {
        let id = self.page.nodes.len();
        if id >= MAX_NODES {
            return Err(format!("The HTML has more than {MAX_NODES} elements and texts"));
        }
        let id = id as u32;
        self.page.nodes.push(Node { kind, start, end: start, first_child: NONE, last_child: NONE, next: NONE });
        let parent = *self.open.last().expect("the page is always open") as usize;
        let before = self.page.nodes[parent].last_child;
        if before == NONE {
            self.page.nodes[parent].first_child = id;
        } else {
            self.page.nodes[before as usize].next = id;
        }
        self.page.nodes[parent].last_child = id;
        self.last_text = false;
        Ok(id)
    }

    fn text(&mut self, text: &str) -> Result<(), String> {
        let parent = *self.open.last().expect("the page is always open") as usize;
        if self.page.nodes[parent].kind == Kind::Hidden {
            return Ok(());
        }
        if !self.last_text {
            self.add(Kind::Text, self.page.text.len() as u32)?;
            self.last_text = true;
        }
        self.page.text.push_str(text);
        // Nothing else has been added since this text began.
        self.page.nodes.last_mut().expect("the text").end = self.page.text.len() as u32;
        Ok(())
    }

    /// `slice(start, end)`, where a start of -1 (None) is the last character: what the original does with a tag that
    /// the page breaks off.
    fn text_between(&mut self, start: Option<usize>, end: usize) -> Result<(), String> {
        let html = self.html;
        match start {
            Some(start) => self.text(&html[start..end]),
            None => match html.chars().next_back() {
                Some(last) if last.len_utf16() == 1 => self.text(&html[html.len() - last.len_utf8()..]),
                _ => self.text("\u{FFFD}"),
            },
        }
    }

    fn hidden(&mut self) -> Result<(), String> {
        self.add(Kind::Hidden, 0).map(|_| ())
    }

    fn close_element(&mut self) {
        self.last_text = false;
        if self.open.len() > 1 {
            self.open.pop();
        }
    }

    fn open_element(&mut self, name: &str, attributes: Option<Numbering>) -> Result<(), String> {
        if self.open.len() > MAX_DEPTH {
            return Err(format!("The HTML has more than {MAX_DEPTH} elements inside each other"));
        }
        let kind = kind_of(name);
        let start = self.page.numbered.len() as u32;
        if kind == Kind::NumberedList {
            self.page.numbered.push(attributes.unwrap_or_default());
        }
        let id = self.add(kind, start)?;
        self.open.push(id);
        Ok(())
    }

    fn start_tag(&mut self, name: String) {
        let closed = closes(&name);
        while self.names.last().is_some_and(|open| closed.contains(&open.as_str())) {
            self.names.pop();
            self.close_element();
        }
        if !is_void(&name) {
            self.names.push(name.clone());
            if is_foreign(&name) {
                self.foreign.push(true);
            } else if is_html_inside_foreign(&name) {
                self.foreign.push(false);
            }
        }
        self.attributes = (name == "ol").then(Numbering::default);
        self.tag = name;
    }

    fn end_start_tag(&mut self) -> Result<(), String> {
        let name = std::mem::take(&mut self.tag);
        let attributes = self.attributes.take();
        self.open_element(&name, attributes)?;
        if is_void(&name) {
            self.close_element();
        }
        Ok(())
    }

    fn close_current(&mut self) -> Result<(), String> {
        let name = self.tag.clone();
        self.end_start_tag()?;
        if self.names.last() == Some(&name) {
            self.close_element();
            self.names.pop();
        }
        Ok(())
    }

    fn self_closing(&mut self) -> Result<(), String> {
        if self.foreign.last() == Some(&true) { self.close_current() } else { self.end_start_tag() }
    }

    fn end_tag(&mut self, name: &str) -> Result<(), String> {
        let name = name.to_lowercase();
        if is_foreign(&name) || is_html_inside_foreign(&name) {
            self.foreign.pop();
        }
        if !is_void(&name) {
            if let Some(at) = self.names.iter().rposition(|open| *open == name) {
                for _ in at..self.names.len() {
                    self.close_element();
                }
                self.names.truncate(at);
            } else if name == "p" {
                self.start_tag(name);
                self.close_current()?;
            }
        } else if name == "br" {
            self.open_element("br", None)?;
            self.close_element();
        }
        Ok(())
    }

    fn attribute_name(&mut self, name: &str) {
        if self.attributes.is_some() {
            self.attribute = name.to_lowercase();
        }
    }

    fn attribute_text(&mut self, text: &str) {
        if self.attributes.is_some() {
            self.value.push_str(text);
        }
    }

    fn attribute_end(&mut self) {
        if let Some(attributes) = &mut self.attributes {
            let value = std::mem::take(&mut self.value);
            match self.attribute.as_str() {
                "start" => drop(attributes.start.get_or_insert(value)),
                "type" => drop(attributes.style.get_or_insert(value)),
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Text,
    BeforeTagName,
    InTagName,
    InSelfClosingTag,
    BeforeClosingTagName,
    InClosingTagName,
    AfterClosingTagName,
    BeforeAttributeName,
    InAttributeName,
    AfterAttributeName,
    BeforeAttributeValue,
    /// With the quotation mark, or 0.
    InAttributeValue(u8),
    BeforeDeclaration,
    InDeclaration,
    InProcessingInstruction,
    BeforeComment,
    CdataSequence,
    InSpecialComment,
    InCommentLike,
    BeforeSpecialS,
    BeforeSpecialT,
    SpecialStartSequence,
    InSpecialTag,
}

const CDATA: &[u8] = b"CDATA[";
const CDATA_END: &[u8] = b"]]>";
const COMMENT_END: &[u8] = b"-->";
const SCRIPT_END: &[u8] = b"</script";
const STYLE_END: &[u8] = b"</style";
const TITLE_END: &[u8] = b"</title";
const TEXTAREA_END: &[u8] = b"</textarea";
const XMP_END: &[u8] = b"</xmp";

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\n' | b'\t' | 0x0C | b'\r')
}

fn ends_tag_section(c: u8) -> bool {
    c == b'/' || c == b'>' || is_space(c)
}

struct Tokenizer<'a> {
    bytes: &'a [u8],
    state: State,
    /// None: -1
    section: Option<usize>,
    index: usize,
    is_special: bool,
    sequence: &'static [u8],
    sequence_index: usize,
    out: Builder<'a>,
}

pub fn read_html(html: &str) -> Result<Page, String> {
    let root = Node { kind: Kind::Inline, start: 0, end: 0, first_child: NONE, last_child: NONE, next: NONE };
    if html.len() >= NONE as usize {
        return Err("The HTML is too long".into());
    }
    let out = Builder {
        html,
        page: Page { nodes: vec![root], text: String::new(), numbered: Vec::new() },
        names: Vec::new(),
        open: vec![0],
        last_text: false,
        tag: String::new(),
        attributes: None,
        attribute: String::new(),
        value: String::new(),
        foreign: vec![false],
    };
    let mut tokenizer =
        Tokenizer { bytes: html.as_bytes(), state: State::Text, section: Some(0), index: 0, is_special: false, sequence: CDATA, sequence_index: 0, out };
    while tokenizer.index < tokenizer.bytes.len() {
        tokenizer.step(tokenizer.bytes[tokenizer.index])?;
        tokenizer.index += 1;
    }
    tokenizer.finish()?;
    Ok(tokenizer.out.page)
}

impl<'a> Tokenizer<'a> {
    /// The text from the start of the section to here.
    fn here(&self) -> &'a str {
        &self.out.html[self.section.unwrap_or(self.index)..self.index]
    }

    /// Goes to the next `c`, or to the last byte when there is none.
    fn forward_to(&mut self, c: u8) -> bool {
        match self.bytes.get(self.index + 1..).and_then(|rest| rest.iter().position(|byte| *byte == c)) {
            Some(at) => {
                self.index += 1 + at;
                true
            }
            None => {
                self.index = self.bytes.len() - 1;
                false
            }
        }
    }

    fn step(&mut self, c: u8) -> Result<(), String> {
        match self.state {
            State::Text => self.text(c)?,
            State::BeforeTagName => self.before_tag_name(c)?,
            State::InTagName => self.in_tag_name(c)?,
            State::InSelfClosingTag => {
                if c == b'>' {
                    self.out.self_closing()?;
                    self.state = State::Text;
                    self.section = Some(self.index + 1);
                    self.is_special = false;
                } else if !is_space(c) {
                    self.state = State::BeforeAttributeName;
                    self.before_attribute_name(c)?;
                }
            }
            State::BeforeClosingTagName => {
                if c == b'>' {
                    self.state = State::Text;
                } else if !is_space(c) {
                    self.state = if c.is_ascii_alphabetic() { State::InClosingTagName } else { State::InSpecialComment };
                    self.section = Some(self.index);
                }
            }
            State::InClosingTagName => self.in_closing_tag_name(c)?,
            State::AfterClosingTagName => self.after_closing_tag_name(c),
            State::BeforeAttributeName => self.before_attribute_name(c)?,
            State::InAttributeName => {
                if c == b'=' || ends_tag_section(c) {
                    self.out.attribute_name(self.here());
                    self.section = Some(self.index);
                    self.state = State::AfterAttributeName;
                    self.after_attribute_name(c)?;
                }
            }
            State::AfterAttributeName => self.after_attribute_name(c)?,
            State::BeforeAttributeValue => {
                if c == b'"' || c == b'\'' {
                    self.state = State::InAttributeValue(c);
                    self.section = Some(self.index + 1);
                } else if !is_space(c) {
                    self.section = Some(self.index);
                    self.state = State::InAttributeValue(0);
                    self.in_attribute_value(c, 0)?;
                }
            }
            State::InAttributeValue(quote) => self.in_attribute_value(c, quote)?,
            State::BeforeDeclaration => {
                self.state = match c {
                    b'[' => {
                        self.sequence_index = 0;
                        State::CdataSequence
                    }
                    b'-' => State::BeforeComment,
                    _ => State::InDeclaration,
                };
            }
            State::InDeclaration | State::InProcessingInstruction | State::InSpecialComment => self.until_end(c)?,
            State::BeforeComment => {
                if c == b'-' {
                    self.state = State::InCommentLike;
                    self.sequence = COMMENT_END;
                    // `<!-->` is a whole comment.
                    self.sequence_index = 2;
                    self.section = Some(self.index + 1);
                } else {
                    self.state = State::InDeclaration;
                }
            }
            State::CdataSequence => {
                if c == CDATA[self.sequence_index] {
                    self.sequence_index += 1;
                    if self.sequence_index == CDATA.len() {
                        self.state = State::InCommentLike;
                        self.sequence = CDATA_END;
                        self.sequence_index = 0;
                        self.section = Some(self.index + 1);
                    }
                } else {
                    self.sequence_index = 0;
                    self.state = State::InDeclaration;
                    self.until_end(c)?;
                }
            }
            State::InCommentLike => {
                if c == self.sequence[self.sequence_index] {
                    self.sequence_index += 1;
                    if self.sequence_index == self.sequence.len() {
                        self.out.hidden()?;
                        self.sequence_index = 0;
                        self.section = Some(self.index + 1);
                        self.state = State::Text;
                    }
                } else if self.sequence_index == 0 {
                    if self.forward_to(self.sequence[0]) {
                        self.sequence_index = 1;
                    }
                } else if c != self.sequence[self.sequence_index - 1] {
                    self.sequence_index = 0;
                }
            }
            State::BeforeSpecialS => match c | 0x20 {
                b'c' => self.start_special(SCRIPT_END),
                b't' => self.start_special(STYLE_END),
                _ => {
                    self.state = State::InTagName;
                    self.in_tag_name(c)?;
                }
            },
            State::BeforeSpecialT => match c | 0x20 {
                b'i' => self.start_special(TITLE_END),
                b'e' => self.start_special(TEXTAREA_END),
                b'm' => self.start_special(XMP_END),
                _ => {
                    self.state = State::InTagName;
                    self.in_tag_name(c)?;
                }
            },
            State::SpecialStartSequence => {
                let at_end = self.sequence_index == self.sequence.len();
                let matches = if at_end { ends_tag_section(c) } else { c | 0x20 == self.sequence[self.sequence_index] };
                if matches && !at_end {
                    self.sequence_index += 1;
                    return Ok(());
                }
                if !matches {
                    self.is_special = false;
                }
                self.sequence_index = 0;
                self.state = State::InTagName;
                self.in_tag_name(c)?;
            }
            State::InSpecialTag => self.in_special_tag(c)?,
        }
        Ok(())
    }

    fn text(&mut self, c: u8) -> Result<(), String> {
        if c == b'<' {
            if self.section.is_none_or(|section| self.index > section) {
                self.out.text_between(self.section, self.index)?;
            }
            self.state = State::BeforeTagName;
            self.section = Some(self.index);
        } else if c == b'&' {
            self.entity()?;
        }
        Ok(())
    }

    /// An entity that starts here. In the original a state of its own, because its input comes in pieces.
    fn entity(&mut self) -> Result<(), String> {
        let in_attribute = matches!(self.state, State::InAttributeValue(_));
        let Some(entity) = read_entity(&self.bytes[self.index + 1..], in_attribute) else { return Ok(()) };
        let html = self.out.html;
        let before = self.section.filter(|section| *section < self.index).map_or("", |section| &html[section..self.index]);
        if in_attribute {
            self.out.attribute_text(before);
            self.out.attribute_text(&entity.text);
        } else {
            if !before.is_empty() {
                self.out.text(before)?;
            }
            self.out.text(&entity.text)?;
        }
        self.section = Some(self.index + entity.length);
        self.index += entity.length - 1;
        Ok(())
    }

    fn in_special_tag(&mut self, c: u8) -> Result<(), String> {
        if self.sequence_index == self.sequence.len() {
            if c == b'>' || is_space(c) {
                let end = self.index - self.sequence.len();
                if self.section.is_none_or(|section| section < end) {
                    self.out.text_between(self.section, end)?;
                }
                self.is_special = false;
                self.section = Some(end + 2);
                return self.in_closing_tag_name(c);
            }
            self.sequence_index = 0;
        }
        if c | 0x20 == self.sequence[self.sequence_index] {
            self.sequence_index += 1;
        } else if self.sequence_index == 0 {
            if self.sequence == TITLE_END {
                if c == b'&' {
                    self.entity()?;
                }
            } else if self.forward_to(b'<') {
                self.sequence_index = 1;
            }
        } else {
            self.sequence_index = usize::from(c == b'<');
        }
        Ok(())
    }

    fn start_special(&mut self, sequence: &'static [u8]) {
        self.is_special = true;
        self.sequence = sequence;
        self.sequence_index = 4;
        self.state = State::SpecialStartSequence;
    }

    fn before_tag_name(&mut self, c: u8) -> Result<(), String> {
        match c {
            b'!' | b'?' => {
                self.state = if c == b'!' { State::BeforeDeclaration } else { State::InProcessingInstruction };
                self.section = Some(self.index + 1);
            }
            b'/' => self.state = State::BeforeClosingTagName,
            _ if c.is_ascii_alphabetic() => {
                self.section = Some(self.index);
                self.state = match c | 0x20 {
                    b's' => State::BeforeSpecialS,
                    b't' | b'x' => State::BeforeSpecialT,
                    _ => State::InTagName,
                };
            }
            _ => {
                self.state = State::Text;
                self.text(c)?;
            }
        }
        Ok(())
    }

    fn in_tag_name(&mut self, c: u8) -> Result<(), String> {
        if ends_tag_section(c) {
            self.out.start_tag(self.here().to_lowercase());
            self.section = None;
            self.state = State::BeforeAttributeName;
            self.before_attribute_name(c)?;
        }
        Ok(())
    }

    fn in_closing_tag_name(&mut self, c: u8) -> Result<(), String> {
        if c == b'>' || is_space(c) {
            self.out.end_tag(self.here())?;
            self.section = None;
            self.state = State::AfterClosingTagName;
            self.after_closing_tag_name(c);
        }
        Ok(())
    }

    fn after_closing_tag_name(&mut self, c: u8) {
        if c == b'>' || self.forward_to(b'>') {
            self.state = State::Text;
            self.section = Some(self.index + 1);
        }
    }

    fn before_attribute_name(&mut self, c: u8) -> Result<(), String> {
        if c == b'>' {
            self.out.end_start_tag()?;
            if self.is_special {
                self.state = State::InSpecialTag;
                self.sequence_index = 0;
            } else {
                self.state = State::Text;
            }
            self.section = Some(self.index + 1);
        } else if c == b'/' {
            self.state = State::InSelfClosingTag;
        } else if !is_space(c) {
            self.state = State::InAttributeName;
            self.section = Some(self.index);
        }
        Ok(())
    }

    fn after_attribute_name(&mut self, c: u8) -> Result<(), String> {
        if c == b'=' {
            self.state = State::BeforeAttributeValue;
        } else if c == b'/' || c == b'>' {
            self.out.attribute_end();
            self.section = None;
            self.state = State::BeforeAttributeName;
            self.before_attribute_name(c)?;
        } else if !is_space(c) {
            self.out.attribute_end();
            self.state = State::InAttributeName;
            self.section = Some(self.index);
        }
        Ok(())
    }

    fn in_attribute_value(&mut self, c: u8, quote: u8) -> Result<(), String> {
        let ends = if quote == 0 { is_space(c) || c == b'>' } else { c == quote };
        if ends {
            self.out.attribute_text(self.here());
            self.section = None;
            self.out.attribute_end();
            self.state = State::BeforeAttributeName;
            if quote == 0 {
                self.before_attribute_name(c)?;
            }
        } else if c == b'&' {
            self.entity()?;
        }
        Ok(())
    }

    fn until_end(&mut self, c: u8) -> Result<(), String> {
        if c == b'>' || self.forward_to(b'>') {
            self.out.hidden()?;
            self.state = State::Text;
            self.section = Some(self.index + 1);
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), String> {
        let end = self.bytes.len();
        if self.section.is_some_and(|section| section >= end) {
            return Ok(());
        }
        match self.state {
            State::InCommentLike => self.out.hidden(),
            State::InTagName
            | State::BeforeAttributeName
            | State::BeforeAttributeValue
            | State::AfterAttributeName
            | State::InAttributeName
            | State::InAttributeValue(_)
            | State::InClosingTagName => Ok(()),
            _ => self.out.text_between(self.section, end),
        }
    }
}
