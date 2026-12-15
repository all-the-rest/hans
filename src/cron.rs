//! Minimal five-field cron expressions and fixed-offset timezones for
//! automations. No external date crate: all arithmetic uses whole UTC seconds
//! and the proleptic Gregorian calendar.
//!
//! Supported: `*`, lists (`1,3`), ranges (`1-5`) and steps (`*/5`, `1-10/2`).
//! There is no IANA timezone database and no DST: v1 offers `UTC` and
//! `±HH:MM` offsets only.

use serde_json::Value;

#[derive(Clone, Debug)]
pub struct Cron {
    minute: [bool; 60],
    hour: [bool; 24],
    dom: [bool; 32],
    month: [bool; 13],
    dow: [bool; 8],
    dom_any: bool,
    dow_any: bool,
}

/// A fixed offset from UTC, in seconds. `UTC` is `Fixed(0)` in arithmetic but
/// stays distinct for display and validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tz {
    Utc,
    Fixed(i32),
}

impl Tz {
    pub fn offset_secs(self) -> i32 {
        match self {
            Tz::Utc => 0,
            Tz::Fixed(offset) => offset,
        }
    }

    pub fn as_str(self) -> String {
        match self {
            Tz::Utc => "UTC".to_string(),
            Tz::Fixed(0) => "+00:00".to_string(),
            Tz::Fixed(offset) => {
                let sign = if offset < 0 { '-' } else { '+' };
                let abs = offset.unsigned_abs();
                format!("{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60)
            }
        }
    }
}

/// Value of a byte slice that must consist entirely of ASCII digits.
/// Byte-based so non-ASCII input can never cause a slicing panic and signs
/// (`+`/`-`) are rejected, unlike `str::parse`.
fn parse_ascii_digits(bytes: &[u8]) -> Option<i64> {
    let mut value: i64 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i64::from(byte - b'0');
    }
    Some(value)
}

/// Parse a field number that must consist entirely of ASCII digits. Unlike
/// `usize::from_str`, a leading `+` (or any sign) and empty/overflowing text
/// are rejected.
fn parse_field_usize(text: &str) -> Option<usize> {
    if text.is_empty() {
        return None;
    }
    let mut value: usize = 0;
    for &byte in text.as_bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(usize::from(byte - b'0'))?;
    }
    Some(value)
}

/// Fail closed on anything but `UTC`/`Z` and `±HH:MM`. A typo must never fall
/// back to the server's local timezone.
pub fn parse_tz(text: &str) -> Result<Tz, String> {
    let value = text.trim();
    if matches!(value, "UTC" | "utc" | "Z" | "z" | "+00:00" | "-00:00") {
        return Ok(Tz::Utc);
    }
    let bytes = value.as_bytes();
    if bytes.len() != 6 || !matches!(bytes[0], b'+' | b'-') || bytes[3] != b':' {
        return Err("tz must be \"UTC\" or a fixed offset like \"+02:00\" (IANA timezones are not supported)".to_string());
    }
    let hours =
        parse_ascii_digits(&bytes[1..3]).ok_or_else(|| "tz offset must be ±HH:MM".to_string())?;
    let minutes =
        parse_ascii_digits(&bytes[4..6]).ok_or_else(|| "tz offset must be ±HH:MM".to_string())?;
    if hours > 23 || minutes > 59 {
        return Err("tz offset must be between -23:59 and +23:59".to_string());
    }
    let offset = (hours * 3600 + minutes * 60) as i32;
    Ok(Tz::Fixed(if bytes[0] == b'-' { -offset } else { offset }))
}

fn parse_field(input: &str, min: usize, max: usize) -> Result<(Vec<bool>, bool), String> {
    if input.is_empty() || input.len() > 512 {
        return Err("cron field is empty or too long".to_string());
    }
    let mut set = vec![false; max + 1];
    let mut any = false;
    for item in input.split(',') {
        if item.is_empty() {
            return Err("cron field has an empty list entry".to_string());
        }
        let (range, step) = match item.split_once('/') {
            Some((range, step)) => {
                let step =
                    parse_field_usize(step).ok_or_else(|| format!("invalid cron step: {step}"))?;
                if step == 0 {
                    return Err("cron step must be >= 1".to_string());
                }
                (range, step)
            }
            None => (item, 1),
        };
        let (start, end) = if range == "*" {
            // Only a bare "*" (step 1) is unrestricted; "*/2" is restricted.
            if step == 1 {
                any = true;
            }
            (min, max)
        } else if let Some((start, end)) = range.split_once('-') {
            let start =
                parse_field_usize(start).ok_or_else(|| format!("invalid cron range: {range}"))?;
            let end =
                parse_field_usize(end).ok_or_else(|| format!("invalid cron range: {range}"))?;
            if start < min || end > max || start > end {
                return Err(format!("cron range out of bounds: {range}"));
            }
            (start, end)
        } else {
            let start =
                parse_field_usize(range).ok_or_else(|| format!("invalid cron value: {range}"))?;
            if start < min || start > max {
                return Err(format!("cron value out of bounds: {range}"));
            }
            (start, if item.contains('/') { max } else { start })
        };
        for value in (start..=end).step_by(step) {
            set[value] = true;
        }
    }
    Ok((set, any))
}

/// Parse five whitespace-separated fields (minute, hour, day of month, month,
/// day of week with Sunday = 0 or 7).
pub fn parse(expr: &str) -> Result<Cron, String> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(
            "cron expression needs exactly 5 fields: minute hour day month weekday".to_string(),
        );
    }
    let (minute, _) = parse_field(fields[0], 0, 59)?;
    let (hour, _) = parse_field(fields[1], 0, 23)?;
    let (dom, dom_any) = parse_field(fields[2], 1, 31)?;
    let (month, _) = parse_field(fields[3], 1, 12)?;
    let minute: [bool; 60] = minute
        .try_into()
        .map_err(|_| "invalid cron minute field".to_string())?;
    let hour: [bool; 24] = hour
        .try_into()
        .map_err(|_| "invalid cron hour field".to_string())?;
    let dom: [bool; 32] = dom
        .try_into()
        .map_err(|_| "invalid cron day field".to_string())?;
    let month: [bool; 13] = month
        .try_into()
        .map_err(|_| "invalid cron month field".to_string())?;
    let (dow_raw, dow_any) = parse_field(fields[4], 0, 7)?;
    let mut dow = [false; 8];
    for (index, value) in dow_raw.iter().enumerate() {
        dow[index] = *value;
    }
    if dow[7] {
        dow[0] = true;
    }
    Ok(Cron {
        minute,
        hour,
        dom,
        month,
        dow,
        dom_any,
        dow_any,
    })
}

/// Days since 1970-01-01 -> (year, month, day, weekday with Sunday = 0).
fn civil_from_days(days: i64) -> (i64, u32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = if month <= 2 { year + 1 } else { year };
    let weekday = ((days.rem_euclid(7) + 4) % 7) as u32;
    (year, month as u32, day as u32, weekday)
}

/// (year, month, day) -> days since 1970-01-01, or `None` for an invalid date.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let month = month as i64;
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let (back_year, back_month, back_day, _) = civil_from_days(days);
    let original_year = year + if month <= 2 { 1 } else { 0 };
    (back_year == original_year && back_month == month as u32 && back_day == day).then_some(days)
}

/// Parse an RFC3339 timestamp (`2026-12-07T12:30:00Z` or `+02:00`) or an
/// integer epoch-millisecond value. Returns UTC epoch milliseconds.
pub fn parse_at(text: &str) -> Result<i64, String> {
    let value = text.trim();
    if let Ok(millis) = value.parse::<i64>() {
        return Ok(millis);
    }
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return Err("at must be an RFC3339 timestamp or epoch milliseconds".to_string());
    }
    // Byte-based digit checks: signed fields such as "-1" are rejected and a
    // multi-byte char straddling a field boundary errors instead of panicking
    // on a non-char-boundary slice.
    let invalid = || "invalid at timestamp".to_string();
    let year = parse_ascii_digits(&bytes[0..4]).ok_or_else(invalid)?;
    let month = parse_ascii_digits(&bytes[5..7]).ok_or_else(invalid)?;
    let day = parse_ascii_digits(&bytes[8..10]).ok_or_else(invalid)?;
    let hour = parse_ascii_digits(&bytes[11..13]).ok_or_else(invalid)?;
    let minute = parse_ascii_digits(&bytes[14..16]).ok_or_else(invalid)?;
    let second = parse_ascii_digits(&bytes[17..19]).ok_or_else(invalid)?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err("invalid at timestamp".to_string());
    }
    let days = days_from_civil(year, month as u32, day as u32)
        .ok_or_else(|| "invalid at timestamp: no such date".to_string())?;
    let mut rest = value
        .get(19..)
        .ok_or_else(|| "invalid at timestamp".to_string())?;
    let mut millis: i64 = 0;
    if let Some(stripped) = rest.strip_prefix('.') {
        let fraction = stripped.as_bytes();
        let digit_count = fraction
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digit_count == 0 {
            return Err("invalid at timestamp".to_string());
        }
        // Milliseconds: first 3 fractional digits, right-padded with zeros
        // (".5" -> 500, ".05" -> 50, ".1234" -> 123).
        let taken = digit_count.min(3);
        for &digit in &fraction[..taken] {
            millis = millis * 10 + i64::from(digit - b'0');
        }
        for _ in taken..3 {
            millis *= 10;
        }
        rest = stripped
            .get(digit_count..)
            .ok_or_else(|| "invalid at timestamp".to_string())?;
    }
    let offset = if matches!(rest, "Z" | "z") {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let rest_bytes = rest.as_bytes();
        let hours = parse_ascii_digits(&rest_bytes[1..3])
            .ok_or_else(|| "invalid at timezone offset".to_string())?;
        let minutes = parse_ascii_digits(&rest_bytes[4..6])
            .ok_or_else(|| "invalid at timezone offset".to_string())?;
        if hours > 23 || minutes > 59 {
            return Err("invalid at timezone offset".to_string());
        }
        let total = hours * 3600 + minutes * 60;
        if rest.starts_with('-') {
            -total
        } else {
            total
        }
    } else {
        return Err("at timestamp must end in Z or ±HH:MM".to_string());
    };
    Ok((days * 86_400 + hour * 3600 + minute * 60 + second - offset) * 1000 + millis)
}

impl Cron {
    /// First matching minute strictly after `local_secs`, expressed in the
    /// same shifted epoch domain. Looks at most four years ahead so an
    /// impossible expression fails instead of spinning forever.
    pub fn next_after(&self, local_secs: i64) -> Option<i64> {
        let first = local_secs.div_euclid(60) + 1;
        let last = first + 4 * 366 * 24 * 60;
        for index in first..last {
            let minutes = index.rem_euclid(1440);
            let (hour, minute) = ((minutes / 60) as usize, (minutes % 60) as usize);
            if !self.minute[minute] || !self.hour[hour] {
                continue;
            }
            let days = index.div_euclid(1440);
            let (_, month, day, weekday) = civil_from_days(days);
            let month = month as usize;
            let day = day as usize;
            if !self.month[month] {
                continue;
            }
            let day_ok = self.dom[day];
            let weekday_ok = self.dow[weekday as usize];
            let calendar_ok = if self.dom_any {
                weekday_ok
            } else if self.dow_any {
                day_ok
            } else {
                day_ok || weekday_ok
            };
            if calendar_ok {
                return Some(index * 60);
            }
        }
        None
    }
}

/// Trigger shape accepted by the API and the slash command. `Event` subscribes
/// to one push event type on one HTTP MCP server; it is never time-due.
#[derive(Clone, Debug)]
pub enum Trigger {
    At(i64),
    Every(i64),
    Cron(Cron),
    Event {
        server: String,
        event: String,
        args: Value,
    },
}

pub fn parse_trigger(value: &Value) -> Result<Trigger, String> {
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| "trigger.type must be a string".to_string())?;
    match kind {
        "at" => {
            let text = value
                .get("at")
                .and_then(Value::as_str)
                .ok_or_else(|| "trigger.at must be a timestamp string".to_string())?;
            Ok(Trigger::At(parse_at(text)?))
        }
        "every" => {
            let seconds = value
                .get("seconds")
                .and_then(Value::as_i64)
                .ok_or_else(|| "trigger.seconds must be an integer".to_string())?;
            if seconds <= 0 {
                return Err("trigger.seconds must be > 0".to_string());
            }
            Ok(Trigger::Every(seconds))
        }
        "cron" => {
            let expr = value
                .get("expr")
                .and_then(Value::as_str)
                .ok_or_else(|| "trigger.expr must be a string".to_string())?;
            Ok(Trigger::Cron(parse(expr)?))
        }
        "event" => {
            let server = value
                .get("server")
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty() && text.len() <= 128)
                .ok_or_else(|| "trigger.server must be a non-empty string".to_string())?;
            let event = value
                .get("event")
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty() && text.len() <= 256)
                .ok_or_else(|| "trigger.event must be a non-empty string".to_string())?;
            let args = match value.get("args") {
                None | Some(Value::Null) => Value::Object(Default::default()),
                Some(args @ Value::Object(_)) => args.clone(),
                Some(_) => return Err("trigger.args must be an object".to_string()),
            };
            if args.to_string().len() > 16 * 1024 {
                return Err("trigger.args must be <= 16 KiB".to_string());
            }
            Ok(Trigger::Event {
                server: server.to_string(),
                event: event.to_string(),
                args,
            })
        }
        other => Err(format!("unknown trigger type: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_ranges_and_steps() {
        let cron = parse("5,10 1-3 * * 1-5").unwrap();
        assert!(cron.minute[5] && cron.minute[10] && !cron.minute[6]);
        assert!(cron.hour[1] && cron.hour[2] && cron.hour[3] && !cron.hour[4]);
        assert!(cron.dow[1] && cron.dow[5] && !cron.dow[0]);
        let stepped = parse("*/15 * * * *").unwrap();
        assert!(
            stepped.minute[0] && stepped.minute[15] && stepped.minute[30] && stepped.minute[45]
        );
        let ranged = parse("1-10/2 * * * *").unwrap();
        assert!(ranged.minute[1] && ranged.minute[3] && !ranged.minute[2]);
    }

    #[test]
    fn invalid_fields_are_rejected() {
        for expr in [
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "*/0 * * * *",
            "* * 0 * *",
            "5-1 * * * *",
            "1,,2 * * * *",
        ] {
            assert!(parse(expr).is_err(), "{expr}");
        }
        assert!(parse("+5 * * * *").is_err());
        assert!(parse("*/+2 * * * *").is_err());
        assert!(parse("5-+10 * * * *").is_err());
        assert!(parse("+5/+2 * * * *").is_err());
        assert!(parse("5 * * * *").is_ok());
    }

    #[test]
    fn next_after_skips_to_the_next_match() {
        let cron = parse("30 2 * * *").unwrap();
        // 2026-12-07 01:00:00 UTC -> 2026-12-07 02:30:00 UTC.
        let from = parse_at("2026-12-07T01:00:00Z").unwrap() / 1000;
        let due = cron.next_after(from).unwrap();
        assert_eq!(due, parse_at("2026-12-07T02:30:00Z").unwrap() / 1000);
        assert_eq!(cron.next_after(due).unwrap() - due, 86_400);
    }

    #[test]
    fn timezone_offset_is_applied_to_cron_due_times() {
        let cron = parse("0 9 * * *").unwrap();
        let tz = parse_tz("+02:00").unwrap();
        let from = parse_at("2026-12-07T06:59:00Z").unwrap() / 1000;
        let local_due = cron.next_after(from + tz.offset_secs() as i64).unwrap();
        assert_eq!(
            local_due - tz.offset_secs() as i64,
            parse_at("2026-12-07T07:00:00Z").unwrap() / 1000
        );
    }

    #[test]
    fn at_and_tz_parsing_are_strict() {
        assert_eq!(parse_at("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_at("1970-01-01T02:00:00+02:00").unwrap(), 0);
        assert!(parse_at("2026-02-30T00:00:00Z").is_err());
        assert!(parse_at("tomorrow").is_err());
        assert_eq!(parse_at("1970-01-01T00:00:00.500Z").unwrap(), 500);
        assert!(parse_at("2026-12-07T00:-1:00Z").is_err());
        assert!(parse_at("2026-12-07T01:00:0éZ").is_err());
        assert_eq!(parse_tz("UTC").unwrap(), Tz::Utc);
        assert_eq!(parse_tz("-05:30").unwrap(), Tz::Fixed(-19_800));
        assert!(parse_tz("Europe/Berlin").is_err());
        assert!(parse_tz("+24:00").is_err());
        assert!(parse_tz("+-1:00").is_err());
    }

    #[test]
    fn event_trigger_parsing_is_strict() {
        let parsed = parse_trigger(&serde_json::json!({
            "type": "event", "server": "web", "event": "ping", "args": {"topic": "x"}
        }))
        .unwrap();
        match parsed {
            Trigger::Event {
                server,
                event,
                args,
            } => {
                assert_eq!(server, "web");
                assert_eq!(event, "ping");
                assert_eq!(args["topic"], "x");
            }
            _ => panic!("expected event trigger"),
        }
        // Missing fields default args to {} but server/event are required.
        assert!(parse_trigger(&serde_json::json!({"type": "event"})).is_err());
        assert!(parse_trigger(&serde_json::json!({"type": "event", "server": "web"})).is_err());
        assert!(parse_trigger(&serde_json::json!({
            "type": "event", "server": "web", "event": "ping", "args": [1]
        }))
        .is_err());
    }
}
