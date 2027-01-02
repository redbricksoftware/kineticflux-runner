//! The decoder for `&amp;` and the 2,230 others: `EntityDecoder` of the package entities 7.0.1, in the mode of HTML.
//! `assets/html_entities.bin` is its `htmlDecodeTree` (numbers of 16 bits, little endian).

use std::sync::OnceLock;

const VALUE_LENGTH: u16 = 0xC000;
const FLAG13: u16 = 0x2000;
const BRANCH_LENGTH: u16 = 0x1F80;
const JUMP_TABLE: u16 = 0x7F;

fn tree() -> &'static [u16] {
    static TREE: OnceLock<Vec<u16>> = OnceLock::new();
    TREE.get_or_init(|| include_bytes!("../assets/html_entities.bin").chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect())
}

/// What stands for an entity, and how many bytes of the text it takes, with the `&`.
pub struct Entity {
    pub text: String,
    pub length: usize,
}

/// Reads the entity whose `&` is right before `input`. In an attribute, `&copy=1` is none.
pub fn read_entity(input: &[u8], in_attribute: bool) -> Option<Entity> {
    if input.first() == Some(&b'#') { read_number(&input[1..]) } else { read_name(input, in_attribute) }
}

fn read_number(input: &[u8]) -> Option<Entity> {
    let hexadecimal = input.first().is_some_and(|c| c | 0x20 == b'x');
    let (base, before) = if hexadecimal { (16, 3) } else { (10, 2) };
    let digits = &input[before - 2..];
    let count = digits.iter().take_while(|c| (**c as char).is_digit(base)).count();
    if count == 0 {
        return None;
    }
    let code = digits[..count].iter().fold(0u32, |code, c| code.saturating_mul(base).saturating_add((*c as char).to_digit(base).unwrap_or(0)));
    Some(Entity { text: replaced(code).to_string(), length: before + count + usize::from(digits.get(count) == Some(&b';')) })
}

/// Numbers that old pages use for the characters of Windows.
fn replaced(code: u32) -> char {
    const WINDOWS: [u32; 32] = [
        8364, 129, 8218, 402, 8222, 8230, 8224, 8225, 710, 8240, 352, 8249, 338, 141, 381, 143, 144, 8216, 8217, 8220, 8221, 8226, 8211, 8212, 732,
        8482, 353, 8250, 339, 157, 382, 376,
    ];
    let code = match code {
        0 => 0xFFFD,
        128..=159 => WINDOWS[code as usize - 128],
        other => other,
    };
    char::from_u32(code).unwrap_or('\u{FFFD}')
}

/// The text of the value at a place in the tree.
fn value_at(place: usize) -> String {
    let tree = tree();
    match tree[place] >> 14 {
        1 => char::from_u32(u32::from(tree[place] & !(VALUE_LENGTH | FLAG13))).unwrap_or('\u{FFFD}').to_string(),
        2 => String::from_utf16_lossy(&tree[place + 1..place + 2]),
        _ => String::from_utf16_lossy(&tree[place + 1..place + 3]),
    }
}

fn read_name(input: &[u8], in_attribute: bool) -> Option<Entity> {
    let tree = tree();
    let mut place = 0;
    // The longest name so far that needs no `;`.
    let (mut found, mut consumed) = (0, 1);
    let mut excess = 1;
    let mut at = 0;
    let mut current = tree[0];
    let mut value_length = usize::from(current >> 14);
    let without_semicolon = |found: usize, consumed: usize| (found != 0).then(|| Entity { text: value_at(found), length: consumed });
    while at < input.len() {
        // Several characters in a row with only one way to go on.
        if value_length == 0 && current & FLAG13 != 0 {
            let run = usize::from((current & BRANCH_LENGTH) >> 7);
            for step in 0..run {
                let expected = if step == 0 { current & JUMP_TABLE } else { (tree[place + 1 + ((step - 1) >> 1)] >> (((step - 1) & 1) * 8)) & 0xFF };
                match input.get(at) {
                    Some(c) if u16::from(*c) == expected => {}
                    Some(_) => return without_semicolon(found, consumed),
                    None => return at_the_end(found, consumed, place, in_attribute),
                }
                at += 1;
                excess += 1;
            }
            place += 1 + (run >> 1);
            current = tree[place];
            value_length = usize::from(current >> 14);
        }
        let Some(&c) = input.get(at) else { break };
        if c == b';' && value_length != 0 && current & FLAG13 != 0 {
            return Some(Entity { text: value_at(place), length: consumed + excess });
        }
        let Some(next) = branch(tree, current, place + value_length.max(1), u16::from(c)) else {
            if in_attribute && (value_length == 0 || c == b'=' || c.is_ascii_alphanumeric()) {
                return None;
            }
            return without_semicolon(found, consumed);
        };
        place = next;
        current = tree[place];
        value_length = usize::from(current >> 14);
        if value_length != 0 {
            if c == b';' {
                return Some(Entity { text: value_at(place), length: consumed + excess });
            }
            if current & FLAG13 == 0 {
                found = place;
                consumed += excess;
                excess = 0;
            }
        }
        at += 1;
        excess += 1;
    }
    at_the_end(found, consumed, place, in_attribute)
}

fn at_the_end(found: usize, consumed: usize, place: usize, in_attribute: bool) -> Option<Entity> {
    (found != 0 && (!in_attribute || found == place)).then(|| Entity { text: value_at(found), length: consumed })
}

/// `determineBranch`
fn branch(tree: &[u16], current: u16, place: usize, c: u16) -> Option<usize> {
    let count = usize::from((current & BRANCH_LENGTH) >> 7);
    let jump = current & JUMP_TABLE;
    if count == 0 {
        return (jump != 0 && c == jump).then_some(place);
    }
    if jump != 0 {
        let value = usize::from(c.checked_sub(jump)?);
        return if value >= count { None } else { usize::from(tree[place + value]).checked_sub(1) };
    }
    (0..count)
        .find(|at| (tree[place + (at >> 1)] >> ((at & 1) * 8)) & 0xFF == c)
        .map(|at| usize::from(tree[place + count.div_ceil(2) + at]))
}
