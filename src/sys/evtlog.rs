//! Windows event log through `wevtapi.dll` (`EvtQuery`, `EvtNext`, `EvtRender`).
//!
//! Events are rendered as XML and the few needed fields are read out of it, so the logic does not
//! depend on the display language or on message files.
use anyhow::{anyhow, Result};
use chrono::{DateTime, NaiveDateTime};
use windows::core::PCWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml, GetNumberOfEventLogRecords, OpenEventLogW, EVT_HANDLE,
};

#[derive(Clone, Debug)]
pub struct EventRecord {
    pub id: u32,
    /// `2026-12-19T08:40:13.810Z` (UTC) when the event has a time stamp
    pub time_utc: Option<String>,
    pub xml: String,
}

impl EventRecord {
    fn render(handle: EVT_HANDLE) -> Option<EventRecord> {
        let xml = render_xml(handle)?;
        let id = element_text(&xml, "EventID")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let time_utc = element_attrs(&xml, "TimeCreated").and_then(|a| attr(&a, "SystemTime"));
        Some(EventRecord { id, time_utc, xml })
    }

    /// Value of `<Data Name="…">` in the event payload.
    pub fn data(&self, name: &str) -> Option<String> {
        data_value(&self.xml, Some(name))
    }

    /// The first `<Data>` element without a name (classic events such as 104).
    pub fn first_data(&self) -> Option<String> {
        data_value(&self.xml, None)
    }

    pub fn time_local(&self) -> Option<NaiveDateTime> {
        let s = self.time_utc.as_deref()?;
        DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|t| t.with_timezone(&chrono::Local).naive_local())
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn render_xml(handle: EVT_HANDLE) -> Option<String> {
    unsafe {
        let mut needed = 0u32;
        let _ = EvtRender(
            None,
            handle,
            EvtRenderEventXml.0,
            0,
            None,
            &mut needed,
            std::ptr::null_mut(),
        );
        if needed < 2 {
            return None;
        }
        let mut buf = vec![0u16; needed as usize / 2 + 1];
        let mut used = 0u32;
        EvtRender(
            None,
            handle,
            EvtRenderEventXml.0,
            buf.len() as u32 * 2,
            Some(buf.as_mut_ptr() as *mut _),
            &mut used,
            std::ptr::null_mut(),
        )
        .ok()?;
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Some(String::from_utf16_lossy(&buf))
    }
}

/// Events of a channel matching an XPath filter, newest first, at most `max`.
pub fn query(channel: &str, xpath: &str, max: usize) -> Result<Vec<EventRecord>> {
    let ch = wide(channel);
    let q = wide(xpath);
    let t0 = std::time::Instant::now();
    let results = unsafe {
        EvtQuery(
            None,
            PCWSTR(ch.as_ptr()),
            PCWSTR(q.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    };
    let results = match results {
        Ok(r) => r,
        // No matching event is not an error for the caller.
        Err(e) => {
            tracing::debug!(
                channel,
                xpath,
                error = format!("{e}"),
                "event query returned nothing"
            );
            return Ok(vec![]);
        }
    };
    let mut out = Vec::new();
    unsafe {
        loop {
            let mut batch: Vec<isize> = vec![0; 64];
            let mut got = 0u32;
            if EvtNext(results, &mut batch, 2000, 0, &mut got).is_err() || got == 0 {
                break;
            }
            for h in batch.iter().take(got as usize) {
                let h = EVT_HANDLE(*h);
                if let Some(e) = EventRecord::render(h) {
                    out.push(e);
                }
                let _ = EvtClose(h);
            }
            if out.len() >= max {
                out.truncate(max);
                break;
            }
        }
        let _ = EvtClose(results);
    }
    tracing::debug!(
        channel,
        xpath,
        n = out.len(),
        ms = t0.elapsed().as_millis() as u64,
        "event query"
    );
    Ok(out)
}

/// Time stamp of the oldest event in a channel (how far back the log reaches).
pub fn oldest_event_time(channel: &str) -> Result<Option<String>> {
    let ch = wide(channel);
    let results = unsafe {
        EvtQuery(
            None,
            PCWSTR(ch.as_ptr()),
            PCWSTR(wide("*").as_ptr()),
            EvtQueryChannelPath.0,
        )
    }
    .map_err(|e| anyhow!("EvtQuery {channel}: {e}"))?;
    let mut out = None;
    unsafe {
        let mut batch: Vec<isize> = vec![0; 1];
        let mut got = 0u32;
        if EvtNext(results, &mut batch, 3000, 0, &mut got).is_ok() && got == 1 {
            let h = EVT_HANDLE(batch[0]);
            if let Some(xml) = render_xml(h) {
                out = element_attrs(&xml, "TimeCreated").and_then(|a| attr(&a, "SystemTime"));
            }
            let _ = EvtClose(h);
        }
        let _ = EvtClose(results);
    }
    Ok(out)
}

/// Number of records in a classic log such as `Security`.
pub fn record_count(channel: &str) -> Result<u32> {
    unsafe {
        let h = OpenEventLogW(PCWSTR::null(), PCWSTR(wide(channel).as_ptr()))
            .map_err(|e| anyhow!("OpenEventLog {channel}: {e}"))?;
        let mut n = 0u32;
        let r = GetNumberOfEventLogRecords(h, &mut n);
        let _ = CloseHandle(h);
        r?;
        Ok(n)
    }
}

// ---------------------------------------------------------------------------------------------
// Minimal XML reading: elements are found by local name whatever their namespace.
// ---------------------------------------------------------------------------------------------

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i..];
        let known = [
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
            ("&amp;", '&'),
        ];
        if let Some((ent, c)) = known.iter().find(|(e, _)| after.starts_with(e)) {
            out.push(*c);
            rest = &after[ent.len()..];
        } else if let Some(end) = after.find(';') {
            let body = &after[1..end];
            let c = if let Some(hex) = body.strip_prefix("#x") {
                u32::from_str_radix(hex, 16).ok()
            } else {
                body.parse::<u32>().ok()
            };
            match c.and_then(char::from_u32) {
                Some(c) => out.push(c),
                None => out.push_str(&after[..=end]),
            }
            rest = &after[end + 1..];
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Attributes of the first element with this local name (`Name="IpAddress" Count="2"`).
fn element_attrs(xml: &str, local: &str) -> Option<String> {
    let mut i = 0;
    while let Some(rel) = xml[i..].find('<') {
        let lt = i + rel;
        if xml[lt..].starts_with("<!--") {
            i = xml[lt..].find("-->")? + lt + 3;
            continue;
        }
        let gt = xml[lt..].find('>')? + lt;
        let tag = &xml[lt + 1..gt];
        if !tag.starts_with(['/', '!', '?']) && local_name(tag) == local {
            // the attribute list starts after the (possibly prefixed) element name
            return Some(
                tag.split_once(char::is_whitespace)
                    .map(|(_, b)| b.to_string())
                    .unwrap_or_default(),
            );
        }
        i = gt + 1;
    }
    None
}

fn local_name(tag: &str) -> &str {
    let first = tag.split_whitespace().next().unwrap_or("");
    first.rsplit(':').next().unwrap_or(first)
}

/// Attribute value of a tag body.
pub fn attr(tag_body: &str, name: &str) -> Option<String> {
    let mut rest = tag_body;
    while let Some(i) = rest.find('=') {
        let (key, after) = rest.split_at(i);
        let key = key.split_whitespace().last()?;
        let after = after[1..].trim_start();
        let quote = after.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let end = after[1..].find(quote)? + 1;
        if key == name {
            return Some(xml_unescape(&after[1..end]));
        }
        rest = &after[end + 1..];
    }
    None
}

/// Text content of the first element with this local name.
pub fn element_text(xml: &str, local: &str) -> Option<String> {
    let mut i = 0;
    while let Some(rel) = xml[i..].find('<') {
        let lt = i + rel;
        let gt = xml[lt..].find('>')? + lt;
        let tag = &xml[lt + 1..gt];
        if !tag.starts_with(['/', '!', '?']) && local_name(tag) == local {
            if tag.ends_with('/') {
                return Some(String::new());
            }
            let end = xml[gt + 1..].find('<')? + gt + 1;
            return Some(xml_unescape(xml[gt + 1..end].trim()));
        }
        i = gt + 1;
    }
    None
}

fn data_value(xml: &str, name: Option<&str>) -> Option<String> {
    let mut i = 0;
    while let Some(rel) = xml[i..].find('<') {
        let lt = i + rel;
        let gt = xml[lt..].find('>')? + lt;
        let tag = &xml[lt + 1..gt];
        if !tag.starts_with(['/', '!', '?']) && local_name(tag) == "Data" {
            let body = tag
                .split_once(char::is_whitespace)
                .map(|(_, b)| b)
                .unwrap_or("");
            let n = attr(body, "Name");
            let matches = match name {
                Some(want) => n.as_deref() == Some(want),
                None => n.is_none(),
            };
            if matches {
                if tag.ends_with('/') {
                    return Some(String::new());
                }
                let end = xml[gt + 1..].find('<')? + gt + 1;
                return Some(xml_unescape(xml[gt + 1..end].trim()));
            }
        }
        i = gt + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><Provider Name=\"Microsoft-Windows-Security-Auditing\" Guid=\"{54849625-5478-4994-A5BA-3E3B0328C30D}\"/><EventID>4625</EventID><Version>2</Version><TimeCreated SystemTime=\"2026-12-19T08:40:13.810Z\"/><Correlation ActivityID=\"{1}\"/><Execution ProcessID=\"4\" ThreadID=\"8\"/><Channel>Security</Channel><Computer>PC</Computer><Security UserID=\"S-1-5-18\"/></System><EventData><Data Name=\"SubjectUserSid\">S-1-5-18</Data><Data Name=\"IpAddress\">10.3.2.9</Data><Data Name=\"LogonType\">3</Data><Data Name=\"WorkstationName\">-</Data></EventData></Event>";

    #[test]
    fn reads_fields_from_event_xml() {
        assert_eq!(element_text(XML, "EventID").as_deref(), Some("4625"));
        assert_eq!(
            attr(&element_attrs(XML, "TimeCreated").unwrap(), "SystemTime").as_deref(),
            Some("2026-12-19T08:40:13.810Z")
        );
        assert_eq!(
            data_value(XML, Some("IpAddress")).as_deref(),
            Some("10.3.2.9")
        );
        assert_eq!(data_value(XML, Some("LogonType")).as_deref(), Some("3"));
        assert!(data_value(XML, Some("Missing")).is_none());
        assert!(data_value(XML, None).is_none());
        assert_eq!(
            xml_unescape("a &amp; b &lt;c&gt; &quot;d&quot; &#xD;"),
            "a & b <c> \"d\" \r"
        );
    }

    #[test]
    fn queries_the_security_log() {
        let ev = query("Security", "*[System[(EventID=4624 or EventID=4625)]]", 5)
            .expect("security log");
        if let Some(e) = ev.first() {
            assert!(matches!(e.id, 4624 | 4625));
            assert!(e.time_utc.is_some());
        }
        assert!(oldest_event_time("Security").unwrap().is_some());
    }
}
