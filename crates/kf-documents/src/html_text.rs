//! The text of a page: html-to-text 10.0.1 with the options of the Node runner. Lines are not wrapped, links lose their
//! address, images are left out, and tables are read cell by cell.

use crate::html::{read_html, Kind, Numbering, Page};
use crate::{too_long, with_stack};

pub fn html_to_text(html: &str, max_bytes: usize) -> Result<String, String> {
    with_stack(|| {
        let page = read_html(html)?;
        let mut bodies = Vec::new();
        find_bodies(&page, 0, &mut bodies);
        let mut writer = Writer { page: &page, blocks: vec![Block::default()], headings: 0, max_bytes };
        if bodies.is_empty() {
            writer.write_children(0, false)?;
        }
        for body in bodies {
            writer.write_children(body, false)?;
        }
        let text = writer.blocks.pop().expect("the page").into_text();
        if text.len() > max_bytes { Err(too_long(max_bytes)) } else { Ok(text) }
    })
}

/// With a `body` in the page, only what is in it counts.
fn find_bodies(page: &Page, node: u32, found: &mut Vec<u32>) {
    for child in page.children(node) {
        match page.nodes[child as usize].kind {
            Kind::Body => found.push(child),
            Kind::Hidden | Kind::Text => {}
            _ => find_bodies(page, child, found),
        }
    }
}

/// `whitespaceCharacters`
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0C' | '\u{200B}')
}

/// `\s` of JavaScript
fn is_js_space(c: char) -> bool {
    c == '\u{FEFF}' || (c.is_whitespace() && c != '\u{85}')
}

#[derive(Default)]
struct Block {
    /// Finished text, and the lines that are being written after it.
    text: String,
    lines: String,
    line_has_words: bool,
    space_before_next: bool,
    breaks_before_next: usize,
    leading_breaks: usize,
    keeps_spaces: bool,
    prefix: String,
}

impl Block {
    fn into_text(mut self) -> String {
        if self.text.is_empty() {
            return self.lines;
        }
        self.text.push_str(&self.lines);
        self.text
    }

    fn new_lines(&mut self, count: usize) {
        self.lines.extend(std::iter::repeat_n('\n', count));
        self.line_has_words = false;
    }

    fn add_inline(&mut self, text: &str, upper_case: bool) {
        if self.keeps_spaces {
            self.text.push_str(text);
            return;
        }
        let has_words = !text.chars().all(is_space);
        if text.is_empty() || (self.breaks_before_next > 0 && !has_words) {
            return;
        }
        self.new_lines_before_text();
        let mut new_word = self.space_before_next || text.starts_with(is_space);
        for word in text.split(is_space).filter(|word| !word.is_empty()) {
            if new_word && self.line_has_words {
                self.lines.push(' ');
            }
            if upper_case {
                self.lines.push_str(&word.to_uppercase());
            } else {
                self.lines.push_str(word);
            }
            self.line_has_words = true;
            new_word = true;
        }
        self.space_before_next = (self.space_before_next && !has_words) || text.ends_with(is_space);
    }

    fn new_lines_before_text(&mut self) {
        if self.breaks_before_next > 0 {
            self.new_lines(self.breaks_before_next);
            self.breaks_before_next = 0;
        }
    }
}

struct Writer<'p> {
    page: &'p Page,
    blocks: Vec<Block>,
    headings: usize,
    max_bytes: usize,
}

impl Writer<'_> {
    fn top(&mut self) -> &mut Block {
        self.blocks.last_mut().expect("the page is never closed")
    }

    fn open(&mut self, leading_breaks: usize, keeps_spaces: bool) {
        let keeps_spaces = keeps_spaces || self.top().keeps_spaces;
        self.blocks.push(Block { leading_breaks, keeps_spaces, ..Block::default() });
    }

    /// `addText`: a finished block goes into the one around it.
    fn add_block(&mut self, text: String, leading_breaks: usize, trailing_breaks: usize) -> Result<(), String> {
        let max_bytes = self.max_bytes;
        let parent = self.top();
        let breaks = parent.breaks_before_next.max(leading_breaks);
        let lines = std::mem::take(&mut parent.lines);
        parent.line_has_words = false;
        parent.text.push_str(&lines);
        if parent.text.is_empty() {
            parent.text = text;
            parent.leading_breaks = breaks;
        } else {
            parent.text.extend(std::iter::repeat_n('\n', breaks));
            parent.text.push_str(&text);
        }
        parent.breaks_before_next = trailing_breaks;
        if parent.text.len() > max_bytes { Err(too_long(max_bytes)) } else { Ok(()) }
    }

    fn close(&mut self, trailing_breaks: usize, change: impl FnOnce(String) -> String) -> Result<(), String> {
        let block = self.blocks.pop().expect("an open block");
        let (leading, trailing) = (block.leading_breaks, block.breaks_before_next.max(trailing_breaks));
        self.add_block(change(block.into_text()), leading, trailing)
    }

    fn write_children(&mut self, node: u32, in_item: bool) -> Result<(), String> {
        let page = self.page;
        page.children(node).try_for_each(|child| self.write(child, in_item))
    }

    fn write_block(&mut self, node: u32, leading_breaks: usize, trailing_breaks: usize) -> Result<(), String> {
        self.open(leading_breaks, false);
        self.write_children(node, false)?;
        self.close(trailing_breaks, |text| text)
    }

    /// `in_item`: whether the element is right inside an `li`.
    fn write(&mut self, node: u32, in_item: bool) -> Result<(), String> {
        let page = self.page;
        let element = &page.nodes[node as usize];
        match element.kind {
            Kind::Hidden | Kind::Image => Ok(()),
            Kind::Text => {
                let upper_case = self.headings > 0;
                self.top().add_inline(page.text(element), upper_case);
                Ok(())
            }
            Kind::Inline | Kind::Body => self.write_children(node, false),
            Kind::ListItem => self.write_children(node, true),
            Kind::LineBreak => {
                let block = self.top();
                if block.keeps_spaces { block.text.push('\n') } else { block.new_lines(1) }
                Ok(())
            }
            Kind::Rule => {
                self.open(2, false);
                self.top().add_inline(&"-".repeat(40), false);
                self.close(2, |text| text)
            }
            Kind::Block => self.write_block(node, 1, 1),
            Kind::Paragraph => self.write_block(node, 2, 2),
            Kind::BigHeading | Kind::Heading => {
                self.headings += 1;
                self.write_block(node, if element.kind == Kind::BigHeading { 3 } else { 2 }, 2)?;
                self.headings -= 1;
                Ok(())
            }
            Kind::Pre => {
                self.open(2, true);
                self.write_children(node, false)?;
                self.close(2, |text| text)
            }
            Kind::Quote => {
                self.open(2, false);
                self.write_children(node, false)?;
                self.close(2, |text| format!("> {}", text.trim_matches('\n').replace('\n', "\n> ")))
            }
            Kind::BulletList => self.write_list(node, in_item, None),
            Kind::NumberedList => self.write_list(node, in_item, Some(page.numbering(element))),
        }
    }

    fn write_list(&mut self, node: u32, in_item: bool, numbering: Option<&Numbering>) -> Result<(), String> {
        let page = self.page;
        let mut number = numbering.map_or(1.0, |numbering| js_number(numbering.start.as_deref().filter(|start| !start.is_empty()).unwrap_or("1")));
        let style = numbering.and_then(|numbering| numbering.style.as_deref()).unwrap_or("1");
        let mut items = Vec::new();
        for child in page.children(node) {
            let element = &page.nodes[child as usize];
            // A comment is an item too, an empty one.
            let prefix = match element.kind {
                Kind::Text if page.text(element).chars().all(is_js_space) => continue,
                Kind::ListItem => {
                    let prefix = if numbering.is_some() { format!(" {}. ", numbered(number, style)) } else { " * ".to_string() };
                    number += 1.0;
                    if in_item { prefix.trim_start().to_string() } else { prefix }
                }
                _ => String::new(),
            };
            items.push((child, prefix));
        }
        if items.is_empty() {
            return Ok(());
        }
        let breaks = if in_item { 1 } else { 2 };
        let width = items.iter().map(|(_, prefix)| prefix.len()).max().unwrap_or(0);
        self.open(breaks, false);
        for (child, prefix) in items {
            self.open(1, false);
            self.top().prefix = prefix;
            self.write(child, false)?;
            let prefix = std::mem::take(&mut self.top().prefix);
            self.close(1, |text| format!("{prefix:width$}{}", text.replace('\n', &format!("\n{:width$}", ""))))?;
        }
        let list = self.blocks.pop().expect("the list");
        let leading = list.leading_breaks;
        let text = list.into_text();
        if text.is_empty() { Ok(()) } else { self.add_block(text, leading, breaks) }
    }
}

/// `Number(text)`
fn js_number(text: &str) -> f64 {
    let text = text.trim_matches(is_js_space);
    let digits = |base: u32| text.get(2..).filter(|digits| !digits.is_empty()).map_or(f64::NAN, |digits| {
        digits.chars().try_fold(0.0, |number, c| c.to_digit(base).map(|digit| number * f64::from(base) + f64::from(digit))).unwrap_or(f64::NAN)
    });
    match text.get(..2) {
        Some("0x" | "0X") => digits(16),
        Some("0o" | "0O") => digits(8),
        Some("0b" | "0B") => digits(2),
        _ if text.is_empty() => 0.0,
        _ => match text {
            "Infinity" | "+Infinity" => f64::INFINITY,
            "-Infinity" => f64::NEG_INFINITY,
            _ if text.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | 'e' | 'E')) => text.parse().unwrap_or(f64::NAN),
            _ => f64::NAN,
        },
    }
}

/// `String(number)`
fn js_text(number: f64) -> String {
    if number == 0.0 {
        return "0".into();
    }
    if number.is_infinite() {
        return if number > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if number.is_nan() || (1e-6..1e21).contains(&number.abs()) {
        return number.to_string();
    }
    let text = format!("{number:e}");
    if text.contains("e-") { text } else { text.replace('e', "e+") }
}

/// Numbers that letters or Roman numbers cannot show are written with digits. The Node runner writes characters without
/// a meaning for them, such as `` ` `` for 0, or fails.
fn numbered(number: f64, style: &str) -> String {
    let whole = |most: f64| (number.fract() == 0.0 && (1.0..=most).contains(&number)).then_some(number as u32);
    let text = match style {
        "a" | "A" => whole(f64::from(i32::MAX)).map(letters),
        "i" | "I" => whole(3999.0).map(roman),
        _ => None,
    };
    match (text, style) {
        (Some(text), "a" | "i") => text.to_lowercase(),
        (Some(text), _) => text,
        (None, _) => js_text(number),
    }
}

fn letters(mut number: u32) -> String {
    let mut letters = Vec::new();
    while number > 0 {
        number -= 1;
        letters.push(char::from(b'A' + (number % 26) as u8));
        number /= 26;
    }
    letters.iter().rev().collect()
}

fn roman(mut number: u32) -> String {
    const VALUES: [(u32, &str); 13] = [
        (1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"), (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I"),
    ];
    let mut text = String::new();
    for (value, sign) in VALUES {
        while number >= value {
            text.push_str(sign);
            number -= value;
        }
    }
    text
}
