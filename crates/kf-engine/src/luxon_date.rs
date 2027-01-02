//! The `date` filter of a variable, as the Node runner has it: text is read like Luxon's
//! `DateTime.fromISO(text, { setZone: true, zone: 'utc' })` and written like its `toFormat` and `toISO`.
//!
//! Luxon works with whole numbers of milliseconds and the offset of a zone, and so does this. The dates reach
//! to the year 275760, further than the types of the date libraries.

use std::collections::HashMap;
use std::sync::OnceLock;

use jiff::tz::{TimeZone, TimeZoneDatabase};
use regex::{Captures, Regex};
use serde::Deserialize;

const DAY_MS: i64 = 86_400_000;
/// The last moment that a `Date` of JavaScript can hold.
const LAST_MS: f64 = 8.64e15;
/// The calendar repeats after 400 years, days of the week included.
const CYCLE_MS: i64 = 146_097 * DAY_MS;

// --- Time zones

/// The names that one zone has for its time: from when on, and for each offset ("-05:00") the short and the
/// long name. Made by `crates/kf-proof/tools/export-time-zones.mjs`.
type Called = Vec<(Option<i64>, HashMap<String, (Option<String>, Option<String>)>)>;

#[derive(Deserialize)]
struct ZoneTable {
    /// Lower case name: the name in the tz database, and which entry of `called`.
    names: HashMap<String, (String, usize)>,
    called: Vec<Called>,
}

fn zone_table() -> &'static ZoneTable {
    static TABLE: OnceLock<ZoneTable> = OnceLock::new();
    TABLE.get_or_init(|| serde_json::from_str(include_str!("../assets/time_zones.json")).expect("time_zones.json"))
}

pub(crate) fn rules_of(name: &str) -> Option<TimeZone> {
    static RULES: OnceLock<TimeZoneDatabase> = OnceLock::new();
    RULES.get_or_init(TimeZoneDatabase::bundled).get(name).ok()
}

enum Rules {
    /// UTC as Luxon's own zone: it is written `Z`.
    Utc,
    /// Seconds.
    Fixed(i64),
    Named(TimeZone, &'static Called),
}

pub struct Zone {
    name: String,
    rules: Rules,
}

impl Zone {
    /// The names that `Intl` takes: in any case, and also `+05:30`. None for all others.
    pub fn of(name: &str) -> Option<Zone> {
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "utc" | "gmt") {
            return Some(Zone { name: "UTC".into(), rules: Rules::Utc });
        }
        Self::iana(name)
    }

    fn iana(name: &str) -> Option<Zone> {
        static OFFSET: OnceLock<Regex> = OnceLock::new();
        let offset = OFFSET.get_or_init(|| Regex::new("^([+-])([01][0-9]|2[0-3])(?::?([0-5][0-9]))?$").unwrap());
        let rules = if let Some(parts) = offset.captures(name) {
            let seconds = number(&parts, 2).unwrap_or(0) * 3600 + number(&parts, 3).unwrap_or(0) * 60;
            Rules::Fixed(if &parts[1] == "-" { -seconds } else { seconds })
        } else {
            let table = zone_table();
            let (rules, called) = table.names.get(&name.to_ascii_lowercase())?;
            Rules::Named(rules_of(rules)?, &table.called[*called])
        };
        Some(Zone { name: name.to_string(), rules })
    }

    /// Seconds to add to UTC.
    fn offset(&self, ms: i64) -> i64 {
        match &self.rules {
            Rules::Utc => 0,
            Rules::Fixed(seconds) => *seconds,
            Rules::Named(rules, _) => {
                let after = ms - 13_569_465_600_000; // the year 2400
                let ms = if after >= 0 { after % CYCLE_MS + 13_569_465_600_000 } else { ms };
                // Before the first change of a zone its offset is always the same.
                let at = jiff::Timestamp::from_second(ms.div_euclid(1000).max(-300_000_000_000)).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
                i64::from(rules.to_offset(at).seconds())
            }
        }
    }

    /// `EDT` or `Eastern Daylight Time`. Without a name: `GMT-4` or `GMT-04:00`.
    fn name_of_time(&self, ms: i64, long: bool) -> String {
        let offset = self.offset(ms);
        match &self.rules {
            Rules::Utc => return "UTC".into(),
            Rules::Fixed(0) if (0..253_402_300_740_000).contains(&ms) => return if long { "Greenwich Mean Time" } else { "GMT" }.into(),
            Rules::Fixed(_) => {}
            Rules::Named(_, called) => {
                let period = called.iter().rev().find(|(from, _)| from.is_none_or(|from| from <= ms));
                let names = period.and_then(|(_, names)| names.get(&offset_text(offset, true)));
                if let Some(name) = names.and_then(|(short, full)| if long { full.clone() } else { short.clone() }) {
                    return name;
                }
            }
        }
        format!("GMT{}", offset_text(offset, long))
    }
}

/// `-04:00` or `-4`, with the minutes and seconds that are not zero.
fn offset_text(seconds: i64, long: bool) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let (h, m, s) = (seconds.abs() / 3600, seconds.abs() / 60 % 60, seconds.abs() % 60);
    let mut text = if long { format!("{sign}{h:02}:{m:02}") } else { format!("{sign}{h}") };
    if !long && (m, s) != (0, 0) {
        text += &format!(":{m:02}");
    }
    if s != 0 {
        text += &format!(":{s:02}");
    }
    text
}

// --- Calendar

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_year(year: i64) -> i64 {
    if is_leap(year) { 366 } else { 365 }
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 => 28 + i64::from(is_leap(year)),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to this date.
pub(crate) fn day_number(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let in_cycle = y.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    y.div_euclid(400) * 146_097 + in_cycle * 365 + in_cycle / 4 - in_cycle / 100 + of_year - 719_468
}

pub(crate) fn date_of_day(day: i64) -> (i64, i64, i64) {
    let z = day + 719_468;
    let of_cycle = z.rem_euclid(146_097);
    let y = (of_cycle - of_cycle / 1460 + of_cycle / 36_524 - of_cycle / 146_096) / 365;
    let of_year = of_cycle - (365 * y + y / 4 - y / 100);
    let m = (5 * of_year + 2) / 153;
    let month = if m < 10 { m + 3 } else { m - 9 };
    (z.div_euclid(146_097) * 400 + y + i64::from(month <= 2), month, of_year - (153 * m + 2) / 5 + 1)
}

/// 1 for Monday to 7 for Sunday.
fn weekday_of(day: i64) -> i64 {
    (day + 3).rem_euclid(7) + 1
}

/// How weeks are counted: the first day, and how many days of the year its first week has at least.
#[derive(Clone, Copy)]
struct Weeks {
    starts: i64,
    least_days: i64,
}

const ISO_WEEKS: Weeks = Weeks { starts: 1, least_days: 4 };
/// `Intl.Locale('en-US').getWeekInfo()` of Node 24, which the image of the Node runner has. Later versions
/// leave the least number of days out, and Luxon then takes 4.
const US_WEEKS: Weeks = Weeks { starts: 7, least_days: 1 };

impl Weeks {
    fn first_week_offset(self, year: i64) -> i64 {
        let weekday = (weekday_of(day_number(year, 1, self.least_days)) - self.starts).rem_euclid(7) + 1;
        self.least_days - 1 - weekday
    }

    fn in_year(self, year: i64) -> i64 {
        (days_in_year(year) - self.first_week_offset(year) + self.first_week_offset(year + 1)) / 7
    }

    /// The year and the number of the week of a day.
    fn week_of(self, day: i64) -> (i64, i64) {
        let (year, ..) = date_of_day(day);
        let ordinal = day - day_number(year, 1, 1) + 1;
        let weekday = (weekday_of(day) - self.starts).rem_euclid(7) + 1;
        let week = (ordinal - weekday + 14 - self.least_days).div_euclid(7);
        if week < 1 {
            (year - 1, self.in_year(year - 1))
        } else if week > self.in_year(year) {
            (year + 1, 1)
        } else {
            (year, week)
        }
    }
}

// --- Reading

fn number(parts: &Captures<'_>, at: usize) -> Option<i64> {
    parts.get(at).and_then(|m| m.as_str().trim_start_matches('+').parse().ok())
}

struct IsoForms {
    date: Regex,
    week: Regex,
    ordinal: Regex,
    time: Regex,
}

fn iso_forms() -> &'static IsoForms {
    static FORMS: OnceLock<IsoForms> = OnceLock::new();
    FORMS.get_or_init(|| {
        let zone = r"[A-Za-z_+-]{1,256}(?::?/[A-Za-z0-9_+-]{1,256}(?:/[A-Za-z0-9_+-]{1,256})?)?";
        let time = format!(
            r"([0-9]{{2}})(?::?([0-9]{{2}})(?::?([0-9]{{2}})(?:[.,]([0-9]{{1,30}}))?)?)?(?:(?:([Zz])|([+-][0-9]{{2}})(?::?([0-9]{{2}}))?)?(?:\[({zone})\])?)?"
        );
        let with_time = |date: &str| Regex::new(&format!("^{date}(?:[Tt]{time})?$")).unwrap();
        IsoForms {
            date: with_time("([+-][0-9]{6}|[0-9]{4})(?:-?([0-9]{2})(?:-?([0-9]{2}))?)?"),
            week: with_time("([0-9]{4})-?W([0-9]{2})(?:-?([0-9]))?"),
            ordinal: with_time("([0-9]{4})-?([0-9]{3})"),
            time: Regex::new(&format!("^{time}$")).unwrap(),
        }
    })
}

/// Milliseconds since 1970 of a text in one of the ISO 8601 forms. Without an offset it is UTC. `now` is for
/// a text that is only a time.
pub fn read_iso(text: &str, now: i64) -> Option<f64> {
    let forms = iso_forms();
    // The day that the parts name, and where the parts of the time begin.
    let (parts, day, time_at) = if let Some(parts) = forms.date.captures(text) {
        let (year, month, day) = (number(&parts, 1)?, number(&parts, 2).unwrap_or(1), number(&parts, 3).unwrap_or(1));
        if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
            return None;
        }
        (parts, Some(day_number(year, month, day)), 4)
    } else if let Some(parts) = forms.week.captures(text) {
        let (year, week, weekday) = (number(&parts, 1)?, number(&parts, 2)?, number(&parts, 3).unwrap_or(1));
        if !(1..=ISO_WEEKS.in_year(year)).contains(&week) || !(1..=7).contains(&weekday) {
            return None;
        }
        let fourth = day_number(year, 1, 4);
        (parts, Some(fourth - weekday_of(fourth) + (week - 1) * 7 + weekday), 4)
    } else if let Some(parts) = forms.ordinal.captures(text) {
        let (year, ordinal) = (number(&parts, 1)?, number(&parts, 2)?);
        if !(1..=days_in_year(year)).contains(&ordinal) {
            return None;
        }
        (parts, Some(day_number(year, 1, ordinal)), 3)
    } else {
        (forms.time.captures(text)?, None, 1)
    };

    let part = |at: usize| number(&parts, time_at + at).unwrap_or(0);
    let (hour, minute, second) = (part(0), part(1), part(2));
    let ms = parts.get(time_at + 3).map_or(0, |m| (format!("0.{}", m.as_str()).parse::<f64>().unwrap_or(0.0) * 1000.0).floor() as i64);
    let is_end_of_day = (hour, minute, second, ms) == (24, 0, 0, 0);
    if !(hour < 24 || is_end_of_day) || minute > 59 || second > 59 {
        return None;
    }

    // A name in brackets counts more than the offset before it.
    let zone = if let Some(name) = parts.get(time_at + 7) {
        Zone::iana(name.as_str())?
    } else if let Some(hours) = parts.get(time_at + 5) {
        let seconds = hours.as_str()[1..].parse::<i64>().ok()? * 3600 + part(6) * 60;
        Zone { name: String::new(), rules: Rules::Fixed(if hours.as_str().starts_with('-') { -seconds } else { seconds }) }
    } else {
        Zone { name: String::new(), rules: Rules::Utc }
    };
    let offset_now = zone.offset(now);
    let day = day.unwrap_or_else(|| (now + offset_now * 1000).div_euclid(DAY_MS));
    let local = day * DAY_MS + ((hour * 60 + minute) * 60 + second) * 1000 + ms;
    if local.abs() as f64 > LAST_MS {
        return None;
    }
    let at = at_local_time(local, offset_now, &zone) as f64;
    (at.abs() <= LAST_MS).then_some(at)
}

/// `fixOffset`: of a time that a clock shows twice, the one with the offset of the guess. A time that it skips
/// is moved on.
fn at_local_time(local: i64, guess: i64, zone: &Zone) -> i64 {
    let first = local - guess * 1000;
    let second_offset = zone.offset(first);
    if guess == second_offset {
        return first;
    }
    let second = local - second_offset * 1000;
    let third_offset = zone.offset(second);
    if second_offset == third_offset {
        return second;
    }
    local - second_offset.min(third_offset) * 1000
}

// --- Writing

const MONTHS: [&str; 12] =
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const WEEKDAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

fn pad(n: i64, width: usize) -> String {
    format!("{}{:0width$}", if n < 0 { "-" } else { "" }, n.abs())
}

/// A number of milliseconds need not be whole.
fn number_text(n: f64) -> String {
    if n.fract() == 0.0 { (n as i64).to_string() } else { n.to_string() }
}

struct Moment<'a> {
    at: f64,
    /// Without the part of a millisecond, as in a `Date`.
    ms: i64,
    zone: &'a Zone,
    offset: i64,
    day: i64,
    date: (i64, i64, i64),
    hour: i64,
    minute: i64,
    second: i64,
    milli: i64,
}

impl<'a> Moment<'a> {
    fn new(at: f64, zone: &'a Zone) -> Self {
        let ms = at.trunc() as i64;
        let offset = zone.offset(ms);
        let local = (at + (offset * 1000) as f64).trunc() as i64;
        let (day, rest) = (local.div_euclid(DAY_MS), local.rem_euclid(DAY_MS));
        Moment {
            at,
            ms,
            zone,
            offset,
            day,
            date: date_of_day(day),
            hour: rest / 3_600_000,
            minute: rest / 60_000 % 60,
            second: rest / 1000 % 60,
            milli: rest % 1000,
        }
    }

    fn offset_minutes(&self, width: usize, separator: &str) -> String {
        format!("{}{:0width$}{separator}{:02}", if self.offset < 0 { '-' } else { '+' }, self.offset.abs() / 3600, self.offset.abs() / 60 % 60)
    }

    fn iso(&self) -> String {
        let (year, month, day) = self.date;
        let year = if (0..=9999).contains(&year) { pad(year, 4) } else { format!("{}{}", if year > 0 { "+" } else { "" }, pad(year, 6)) };
        let zone = if matches!(self.zone.rules, Rules::Utc) { "Z".to_string() } else { self.offset_minutes(2, ":") };
        format!("{year}-{month:02}-{day:02}T{:02}:{:02}:{:02}{zone}", self.hour, self.minute, self.second)
    }

    fn token(&self, token: &str) -> String {
        let (year, month, day) = self.date;
        let hour_12 = (self.hour + 11) % 12 + 1;
        let month_name = MONTHS[month as usize - 1];
        let weekday = weekday_of(self.day);
        let weekday_name = WEEKDAYS[weekday as usize - 1];
        match token {
            "S" => self.milli.to_string(),
            "u" | "SSS" => pad(self.milli, 3),
            "uu" => pad(self.milli / 10, 2),
            "uuu" => (self.milli / 100).to_string(),
            "s" => self.second.to_string(),
            "ss" => pad(self.second, 2),
            "m" => self.minute.to_string(),
            "mm" => pad(self.minute, 2),
            "h" => hour_12.to_string(),
            "hh" => pad(hour_12, 2),
            "H" => self.hour.to_string(),
            "HH" => pad(self.hour, 2),
            "Z" => {
                let (hours, minutes) = (self.offset.abs() / 3600, self.offset.abs() / 60 % 60);
                let sign = if self.offset < 0 { '-' } else { '+' };
                if minutes > 0 { format!("{sign}{hours}:{minutes}") } else { format!("{sign}{hours}") }
            }
            "ZZ" => self.offset_minutes(2, ":"),
            "ZZZ" => self.offset_minutes(2, ""),
            "ZZZZ" => self.zone.name_of_time(self.ms, false),
            "ZZZZZ" => self.zone.name_of_time(self.ms, true),
            "z" => self.zone.name.clone(),
            "a" => if self.hour < 12 { "AM" } else { "PM" }.to_string(),
            "d" => day.to_string(),
            "dd" => pad(day, 2),
            "c" | "E" => weekday.to_string(),
            "ccc" | "EEE" => weekday_name[..3].to_string(),
            "cccc" | "EEEE" => weekday_name.to_string(),
            "ccccc" | "EEEEE" => weekday_name[..1].to_string(),
            "L" | "M" => month.to_string(),
            "LL" | "MM" => pad(month, 2),
            "LLL" | "MMM" => month_name[..3].to_string(),
            "LLLL" | "MMMM" => month_name.to_string(),
            "LLLLL" | "MMMMM" => month_name[..1].to_string(),
            "y" => year.to_string(),
            "yy" => short_year(year),
            "yyyy" => pad(year, 4),
            "yyyyyy" => pad(year, 6),
            "G" => if year < 0 { "BC" } else { "AD" }.to_string(),
            "GG" => if year < 0 { "Before Christ" } else { "Anno Domini" }.to_string(),
            "GGGGG" => if year < 0 { "B" } else { "A" }.to_string(),
            "kk" => short_year(ISO_WEEKS.week_of(self.day).0),
            "kkkk" => pad(ISO_WEEKS.week_of(self.day).0, 4),
            "W" => ISO_WEEKS.week_of(self.day).1.to_string(),
            "WW" => pad(ISO_WEEKS.week_of(self.day).1, 2),
            "n" => US_WEEKS.week_of(self.day).1.to_string(),
            "nn" => pad(US_WEEKS.week_of(self.day).1, 2),
            "ii" => short_year(US_WEEKS.week_of(self.day).0),
            "iiii" => pad(US_WEEKS.week_of(self.day).0, 4),
            "o" => (self.day - day_number(year, 1, 1) + 1).to_string(),
            "ooo" => pad(self.day - day_number(year, 1, 1) + 1, 3),
            "q" => ((month + 2) / 3).to_string(),
            "qq" => pad((month + 2) / 3, 2),
            "X" => number_text((self.at / 1000.0).floor()),
            "x" if self.at.fract() == 0.0 => number_text(self.at),
            "x" => number_text((self.at * 1000.0 + 0.5).floor() / 1000.0),
            // `Intl` writes the rest, and it knows only whole milliseconds.
            _ if self.at.fract() != 0.0 => Moment::new(self.ms as f64, self.zone).token(token),
            "D" | "DD" | "DDD" | "DDDD" => {
                // `Intl` counts the years before year 1 backwards.
                let year = if year > 0 { year } else { 1 - year };
                match token.len() {
                    1 => format!("{month}/{day}/{year}"),
                    2 => format!("{} {day}, {year}", &month_name[..3]),
                    3 => format!("{month_name} {day}, {year}"),
                    _ => format!("{weekday_name}, {month_name} {day}, {year}"),
                }
            }
            "t" => format!("{hour_12}:{:02} {}", self.minute, self.token("a")),
            "tt" => format!("{hour_12}:{:02}:{:02} {}", self.minute, self.second, self.token("a")),
            "ttt" => format!("{} {}", self.token("tt"), self.token("ZZZZ")),
            "tttt" => format!("{} {}", self.token("tt"), self.token("ZZZZZ")),
            "T" => format!("{:02}:{:02}", self.hour, self.minute),
            "TT" => format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second),
            "TTT" => format!("{} {}", self.token("TT"), self.token("ZZZZ")),
            "TTTT" => format!("{} {}", self.token("TT"), self.token("ZZZZZ")),
            "f" => format!("{}, {}", self.token("D"), self.token("t")),
            "ff" => format!("{}, {}", self.token("DD"), self.token("t")),
            "fff" => format!("{} at {} {}", self.token("DDD"), self.token("t"), self.token("ZZZZ")),
            "ffff" => format!("{} at {} {}", self.token("DDDD"), self.token("t"), self.token("ZZZZZ")),
            "F" => format!("{}, {}", self.token("D"), self.token("tt")),
            "FF" => format!("{}, {}", self.token("DD"), self.token("tt")),
            "FFF" => format!("{} at {}", self.token("DDD"), self.token("ttt")),
            "FFFF" => format!("{} at {}", self.token("DDDD"), self.token("tttt")),
            _ => token.to_string(),
        }
    }

    fn pattern(&self, pattern: &str) -> String {
        let mut out = String::new();
        let mut is_quoted = false;
        let mut rest = pattern;
        while let Some(c) = rest.chars().next() {
            if c == '\'' {
                is_quoted = !is_quoted;
                rest = &rest[1..];
                // Two quotes are one.
                if is_quoted && rest.starts_with('\'') {
                    out.push('\'');
                }
                continue;
            }
            let end = if is_quoted { rest.find('\'') } else { rest.find(|other| other != c) }.unwrap_or(rest.len());
            out += &if is_quoted { rest[..end].to_string() } else { self.token(&rest[..end]) };
            rest = &rest[end..];
        }
        out
    }
}

/// The last two characters of the year, as a number.
fn short_year(year: i64) -> String {
    let text = year.to_string();
    let last = &text[text.len().saturating_sub(2)..];
    pad(last.parse().unwrap_or(0), 2)
}

/// Writes a moment in one of the named formats or in a pattern. None: a `Date` cannot hold it.
pub fn write(at: f64, format: &str, zone: &Zone) -> Option<String> {
    if at.is_nan() || at.abs() > LAST_MS {
        return None;
    }
    let moment = Moment::new(at, zone);
    Some(match format {
        "unix" => number_text((at / 1000.0).floor()),
        "unixms" => number_text(at),
        "iso" => moment.iso(),
        "date" => moment.pattern("yyyy-MM-dd"),
        "datestamp" => moment.pattern("yyyyMMdd"),
        "datetime" => moment.pattern("yyyy-MM-dd HH:mm:ss"),
        "timestamp" => moment.pattern("yyyyMMdd_HHmmss"),
        "time" => moment.pattern("HH:mm:ss"),
        pattern => moment.pattern(pattern),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_zone_has_rules() {
        for (name, (rules, called)) in &zone_table().names {
            assert!(rules_of(rules).is_some() && *called < zone_table().called.len(), "{name}");
        }
    }

    /// 2026 begins on a Thursday, so its first week in the United States began on 28 December.
    #[test]
    fn weeks_of_the_united_states() {
        let utc = Zone::of("UTC").unwrap();
        for (day, expected) in [("2025-12-27", "52 52 25 2025"), ("2025-12-28", "1 01 26 2026"), ("2026-01-04", "2 02 26 2026"), ("2026-07-04", "27 27 26 2026")] {
            assert_eq!(write(read_iso(day, 0).unwrap(), "n nn ii iiii", &utc).unwrap(), expected, "{day}");
        }
    }
}
