//! DASH (ISO/IEC 23009-1) MPD parser, URL template expander, writer, and packager.

use std::fmt::Write as _;

use crate::error::{Error, ErrorKind, Result};
use crate::iso8601::{format_iso8601_duration, parse_iso8601_duration};
use crate::xml::{parse_xml, xml_escape_attr, xml_escape_text, XmlElement, XmlLimits};

/// Maximum number of segments produced by `expand_timeline`.
pub const DEFAULT_MAX_TIMELINE_SEGMENTS: usize = 100_000;

/// MPD presentation type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MpdType {
    Static,
    Dynamic,
}

impl MpdType {
    /// Returns the MPD wire attribute value (`static` or `dynamic`).
    pub fn as_str(&self) -> &'static str {
        match self {
            MpdType::Static => "static",
            MpdType::Dynamic => "dynamic",
        }
    }
}

/// Top-level DASH MPD manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct Mpd {
    pub mpd_type: MpdType,
    pub profiles: Option<String>,
    pub media_presentation_duration: Option<f64>,
    pub min_buffer_time: Option<f64>,
    pub minimum_update_period: Option<f64>,
    pub availability_start_time: Option<String>,
    pub publish_time: Option<String>,
    pub base_urls: Vec<String>,
    pub periods: Vec<Period>,
}

/// `<Period>` element.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Period {
    pub id: Option<String>,
    pub start: Option<f64>,
    pub duration: Option<f64>,
    pub base_urls: Vec<String>,
    pub adaptation_sets: Vec<AdaptationSet>,
}

/// `<AdaptationSet>` element.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AdaptationSet {
    pub id: Option<String>,
    pub content_type: Option<String>,
    pub mime_type: Option<String>,
    pub codecs: Option<String>,
    pub lang: Option<String>,
    pub segment_alignment: Option<bool>,
    pub start_with_sap: Option<u32>,
    pub max_width: Option<u32>,
    pub max_height: Option<u32>,
    pub frame_rate: Option<String>,
    pub base_urls: Vec<String>,
    pub content_protections: Vec<ContentProtection>,
    pub segment_template: Option<SegmentTemplate>,
    pub segment_list: Option<SegmentList>,
    pub representations: Vec<Representation>,
}

/// `<Representation>` element.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Representation {
    pub id: String,
    pub bandwidth: u64,
    pub mime_type: Option<String>,
    pub codecs: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub frame_rate: Option<String>,
    pub audio_sampling_rate: Option<u32>,
    pub base_urls: Vec<String>,
    pub content_protections: Vec<ContentProtection>,
    pub segment_template: Option<SegmentTemplate>,
    pub segment_list: Option<SegmentList>,
}

/// `<ContentProtection>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentProtection {
    pub scheme_id_uri: String,
    pub value: Option<String>,
    pub default_kid: Option<String>,
}

/// `<SegmentTemplate>` element.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SegmentTemplate {
    pub timescale: Option<u64>,
    pub duration: Option<u64>,
    pub start_number: Option<u64>,
    pub initialization: Option<String>,
    pub media: Option<String>,
    pub segment_timeline: Option<SegmentTimeline>,
}

/// `<SegmentTimeline>` element.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SegmentTimeline {
    pub entries: Vec<SegmentTimelineEntry>,
}

/// `<S t="" d="" r=""/>` timeline entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentTimelineEntry {
    pub t: Option<u64>,
    pub d: u64,
    pub r: i64,
}

/// `<SegmentList>` element.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SegmentList {
    pub timescale: Option<u64>,
    pub duration: Option<u64>,
    pub start_number: Option<u64>,
    pub initialization: Option<String>,
    pub segment_urls: Vec<SegmentUrl>,
}

/// `<SegmentURL>` entry inside `<SegmentList>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentUrl {
    pub media: Option<String>,
    pub media_range: Option<String>,
    pub index: Option<String>,
    pub index_range: Option<String>,
}

/// Context values for expanding DASH segment URL templates.
#[derive(Debug, Clone, Copy, Default)]
pub struct SegmentUrlVars<'a> {
    pub representation_id: &'a str,
    pub number: u64,
    pub time: u64,
    pub bandwidth: u64,
    pub sub_number: u64,
}

/// Expands a DASH segment template URL such as
/// `chunk-stream$RepresentationID$-$Number%05d$.m4s`.
pub fn expand_segment_url(template: &str, vars: SegmentUrlVars<'_>) -> Result<String> {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;

    while let Some(dollar) = rest.find('$') {
        out.push_str(&rest[..dollar]);
        let after = &rest[dollar + 1..];
        let close = after.find('$').ok_or_else(|| {
            Error::new(
                ErrorKind::Syntax,
                format!("unterminated '$' identifier in segment URL template: {template}"),
            )
        })?;
        let token = &after[..close];
        if token.is_empty() {
            out.push('$');
        } else if token == "RepresentationID" {
            out.push_str(vars.representation_id);
        } else if let Some(fmt) = token.strip_prefix("Number") {
            push_formatted_u64(&mut out, vars.number, fmt, "Number")?;
        } else if let Some(fmt) = token.strip_prefix("Time") {
            push_formatted_u64(&mut out, vars.time, fmt, "Time")?;
        } else if let Some(fmt) = token.strip_prefix("Bandwidth") {
            push_formatted_u64(&mut out, vars.bandwidth, fmt, "Bandwidth")?;
        } else if let Some(fmt) = token.strip_prefix("SubNumber") {
            push_formatted_u64(&mut out, vars.sub_number, fmt, "SubNumber")?;
        } else {
            return Err(Error::new(
                ErrorKind::InvalidValue,
                format!("unknown DASH URL template token '${token}$'"),
            ));
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn push_formatted_u64(out: &mut String, val: u64, fmt: &str, name: &str) -> Result<()> {
    if fmt.is_empty() {
        let _ = write!(out, "{val}");
        return Ok(());
    }
    let Some(spec) = fmt.strip_prefix('%') else {
        return Err(Error::new(
            ErrorKind::InvalidValue,
            format!("invalid format specifier '{fmt}' for ${name}$"),
        ));
    };
    let Some(width_part) = spec.strip_suffix('d') else {
        return Err(Error::new(
            ErrorKind::InvalidValue,
            format!("unsupported format specifier '{fmt}' for ${name}$"),
        ));
    };
    let (zero_pad, digits) = match width_part.strip_prefix('0') {
        Some(rest) => (true, rest),
        None => (false, width_part),
    };
    let width = if digits.is_empty() {
        0usize
    } else {
        digits.parse::<usize>().map_err(|_| {
            Error::new(
                ErrorKind::InvalidValue,
                format!("invalid width in '{fmt}' for ${name}$"),
            )
        })?
    };
    if width > 32 {
        return Err(Error::new(
            ErrorKind::LimitExceeded,
            format!("format width {width} exceeds safety limit 32 for ${name}$"),
        ));
    }
    if zero_pad && width > 0 {
        let _ = write!(out, "{val:0width$}");
    } else if width > 0 {
        let _ = write!(out, "{val:width$}");
    } else {
        let _ = write!(out, "{val}");
    }
    Ok(())
}

/// Expands a `<SegmentTimeline>` into `(start_time, duration)` pairs, enforcing `max_segments`.
pub fn expand_timeline(timeline: &SegmentTimeline, max_segments: usize) -> Result<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let mut cursor = 0u64;
    for entry in &timeline.entries {
        if let Some(t) = entry.t {
            cursor = t;
        }
        if entry.r < 0 {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "negative SegmentTimeline repeat count requires period duration",
            ));
        }
        let count = (entry.r as u64).checked_add(1).ok_or_else(|| {
            Error::new(ErrorKind::LimitExceeded, "SegmentTimeline repeat overflow")
        })?;
        for _ in 0..count {
            if out.len() >= max_segments {
                return Err(Error::new(
                    ErrorKind::LimitExceeded,
                    format!("SegmentTimeline expansion exceeds max_segments ({max_segments})"),
                ));
            }
            out.push((cursor, entry.d));
            cursor = cursor.saturating_add(entry.d);
        }
    }
    Ok(out)
}

impl SegmentTimeline {
    /// Counts the total number of segments represented by explicit entries (returns `None` if `r < 0`).
    pub fn explicit_segment_count(&self) -> Option<u64> {
        let mut total = 0u64;
        for e in &self.entries {
            if e.r < 0 {
                return None;
            }
            total = total.checked_add((e.r as u64).checked_add(1)?)?;
        }
        Some(total)
    }
}

impl Mpd {
    /// Returns true if this is a live (`dynamic`) MPD.
    pub fn is_live(&self) -> bool {
        self.mpd_type == MpdType::Dynamic
    }

    /// Returns the total segment count across all representations (best-effort for explicit timelines/lists).
    pub fn total_segment_count(&self) -> usize {
        let mut total = 0usize;
        for p in &self.periods {
            for aset in &p.adaptation_sets {
                for rep in &aset.representations {
                    let st = rep
                        .segment_template
                        .as_ref()
                        .or(aset.segment_template.as_ref());
                    let sl = rep.segment_list.as_ref().or(aset.segment_list.as_ref());
                    if let Some(st) = st {
                        if let Some(tl) = &st.segment_timeline {
                            if let Some(c) = tl.explicit_segment_count() {
                                total = total.saturating_add(c as usize);
                            }
                        } else if let (Some(dur), Some(ts), Some(mpd_dur)) = (
                            st.duration,
                            st.timescale,
                            p.duration.or(self.media_presentation_duration),
                        ) {
                            if dur > 0 && ts > 0 {
                                let seg_dur = dur as f64 / ts as f64;
                                total = total.saturating_add((mpd_dur / seg_dur).ceil() as usize);
                            }
                        }
                    } else if let Some(sl) = sl {
                        total = total.saturating_add(sl.segment_urls.len());
                    }
                }
            }
        }
        total
    }

    /// Serializes this MPD to canonical XML.
    pub fn to_xml(&self) -> String {
        let mut out = String::new();
        out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        out.push_str("<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"");
        let _ = write!(out, " type=\"{}\"", self.mpd_type.as_str());
        if let Some(profiles) = &self.profiles {
            let _ = write!(out, " profiles=\"{}\"", xml_escape_attr(profiles));
        }
        if let Some(d) = self.media_presentation_duration {
            let _ = write!(
                out,
                " mediaPresentationDuration=\"{}\"",
                format_iso8601_duration(d)
            );
        }
        if let Some(d) = self.min_buffer_time {
            let _ = write!(out, " minBufferTime=\"{}\"", format_iso8601_duration(d));
        }
        if let Some(d) = self.minimum_update_period {
            let _ = write!(
                out,
                " minimumUpdatePeriod=\"{}\"",
                format_iso8601_duration(d)
            );
        }
        if let Some(ast) = &self.availability_start_time {
            let _ = write!(out, " availabilityStartTime=\"{}\"", xml_escape_attr(ast));
        }
        if let Some(pt) = &self.publish_time {
            let _ = write!(out, " publishTime=\"{}\"", xml_escape_attr(pt));
        }
        out.push_str(">\n");
        for b in &self.base_urls {
            let _ = writeln!(out, "  <BaseURL>{}</BaseURL>", xml_escape_text(b));
        }
        for period in &self.periods {
            out.push_str("  <Period");
            if let Some(id) = &period.id {
                let _ = write!(out, " id=\"{}\"", xml_escape_attr(id));
            }
            if let Some(start) = period.start {
                let _ = write!(out, " start=\"{}\"", format_iso8601_duration(start));
            }
            if let Some(dur) = period.duration {
                let _ = write!(out, " duration=\"{}\"", format_iso8601_duration(dur));
            }
            out.push_str(">\n");
            for b in &period.base_urls {
                let _ = writeln!(out, "    <BaseURL>{}</BaseURL>", xml_escape_text(b));
            }
            for aset in &period.adaptation_sets {
                write_adaptation_set(&mut out, aset);
            }
            out.push_str("  </Period>\n");
        }
        out.push_str("</MPD>\n");
        out
    }
}

fn write_adaptation_set(out: &mut String, aset: &AdaptationSet) {
    out.push_str("    <AdaptationSet");
    if let Some(v) = &aset.id {
        let _ = write!(out, " id=\"{}\"", xml_escape_attr(v));
    }
    if let Some(v) = &aset.content_type {
        let _ = write!(out, " contentType=\"{}\"", xml_escape_attr(v));
    }
    if let Some(v) = &aset.mime_type {
        let _ = write!(out, " mimeType=\"{}\"", xml_escape_attr(v));
    }
    if let Some(v) = &aset.codecs {
        let _ = write!(out, " codecs=\"{}\"", xml_escape_attr(v));
    }
    if let Some(v) = &aset.lang {
        let _ = write!(out, " lang=\"{}\"", xml_escape_attr(v));
    }
    if let Some(v) = aset.segment_alignment {
        let _ = write!(
            out,
            " segmentAlignment=\"{}\"",
            if v { "true" } else { "false" }
        );
    }
    if let Some(v) = aset.start_with_sap {
        let _ = write!(out, " startWithSAP=\"{v}\"");
    }
    if let Some(v) = aset.max_width {
        let _ = write!(out, " maxWidth=\"{v}\"");
    }
    if let Some(v) = aset.max_height {
        let _ = write!(out, " maxHeight=\"{v}\"");
    }
    if let Some(v) = &aset.frame_rate {
        let _ = write!(out, " frameRate=\"{}\"", xml_escape_attr(v));
    }
    out.push_str(">\n");
    for b in &aset.base_urls {
        let _ = writeln!(out, "      <BaseURL>{}</BaseURL>", xml_escape_text(b));
    }
    for cp in &aset.content_protections {
        write_content_protection(out, cp, "      ");
    }
    if let Some(st) = &aset.segment_template {
        write_segment_template(out, st, "      ");
    }
    if let Some(sl) = &aset.segment_list {
        write_segment_list(out, sl, "      ");
    }
    for rep in &aset.representations {
        write_representation(out, rep);
    }
    out.push_str("    </AdaptationSet>\n");
}

fn write_representation(out: &mut String, rep: &Representation) {
    out.push_str("      <Representation");
    let _ = write!(out, " id=\"{}\"", xml_escape_attr(&rep.id));
    let _ = write!(out, " bandwidth=\"{}\"", rep.bandwidth);
    if let Some(v) = &rep.mime_type {
        let _ = write!(out, " mimeType=\"{}\"", xml_escape_attr(v));
    }
    if let Some(v) = &rep.codecs {
        let _ = write!(out, " codecs=\"{}\"", xml_escape_attr(v));
    }
    if let Some(v) = rep.width {
        let _ = write!(out, " width=\"{v}\"");
    }
    if let Some(v) = rep.height {
        let _ = write!(out, " height=\"{v}\"");
    }
    if let Some(v) = &rep.frame_rate {
        let _ = write!(out, " frameRate=\"{}\"", xml_escape_attr(v));
    }
    if let Some(v) = rep.audio_sampling_rate {
        let _ = write!(out, " audioSamplingRate=\"{v}\"");
    }
    let has_children = !rep.base_urls.is_empty()
        || !rep.content_protections.is_empty()
        || rep.segment_template.is_some()
        || rep.segment_list.is_some();
    if !has_children {
        out.push_str(" />\n");
        return;
    }
    out.push_str(">\n");
    for b in &rep.base_urls {
        let _ = writeln!(out, "        <BaseURL>{}</BaseURL>", xml_escape_text(b));
    }
    for cp in &rep.content_protections {
        write_content_protection(out, cp, "        ");
    }
    if let Some(st) = &rep.segment_template {
        write_segment_template(out, st, "        ");
    }
    if let Some(sl) = &rep.segment_list {
        write_segment_list(out, sl, "        ");
    }
    out.push_str("      </Representation>\n");
}

fn write_content_protection(out: &mut String, cp: &ContentProtection, indent: &str) {
    let _ = write!(
        out,
        "{indent}<ContentProtection schemeIdUri=\"{}\"",
        xml_escape_attr(&cp.scheme_id_uri)
    );
    if let Some(v) = &cp.value {
        let _ = write!(out, " value=\"{}\"", xml_escape_attr(v));
    }
    if let Some(kid) = &cp.default_kid {
        let _ = write!(out, " cenc:default_KID=\"{}\"", xml_escape_attr(kid));
    }
    out.push_str(" />\n");
}

fn write_segment_template(out: &mut String, st: &SegmentTemplate, indent: &str) {
    let _ = write!(out, "{indent}<SegmentTemplate");
    if let Some(v) = st.timescale {
        let _ = write!(out, " timescale=\"{v}\"");
    }
    if let Some(v) = st.duration {
        let _ = write!(out, " duration=\"{v}\"");
    }
    if let Some(v) = st.start_number {
        let _ = write!(out, " startNumber=\"{v}\"");
    }
    if let Some(v) = &st.initialization {
        let _ = write!(out, " initialization=\"{}\"", xml_escape_attr(v));
    }
    if let Some(v) = &st.media {
        let _ = write!(out, " media=\"{}\"", xml_escape_attr(v));
    }
    if let Some(tl) = &st.segment_timeline {
        out.push_str(">\n");
        let _ = writeln!(out, "{indent}  <SegmentTimeline>");
        for e in &tl.entries {
            let _ = write!(out, "{indent}    <S");
            if let Some(t) = e.t {
                let _ = write!(out, " t=\"{t}\"");
            }
            let _ = write!(out, " d=\"{}\"", e.d);
            if e.r != 0 {
                let _ = write!(out, " r=\"{}\"", e.r);
            }
            out.push_str(" />\n");
        }
        let _ = writeln!(out, "{indent}  </SegmentTimeline>");
        let _ = writeln!(out, "{indent}</SegmentTemplate>");
    } else {
        out.push_str(" />\n");
    }
}

fn write_segment_list(out: &mut String, sl: &SegmentList, indent: &str) {
    let _ = write!(out, "{indent}<SegmentList");
    if let Some(v) = sl.timescale {
        let _ = write!(out, " timescale=\"{v}\"");
    }
    if let Some(v) = sl.duration {
        let _ = write!(out, " duration=\"{v}\"");
    }
    if let Some(v) = sl.start_number {
        let _ = write!(out, " startNumber=\"{v}\"");
    }
    out.push_str(">\n");
    if let Some(init) = &sl.initialization {
        let _ = writeln!(
            out,
            "{indent}  <Initialization sourceURL=\"{}\" />",
            xml_escape_attr(init)
        );
    }
    for su in &sl.segment_urls {
        let _ = write!(out, "{indent}  <SegmentURL");
        if let Some(m) = &su.media {
            let _ = write!(out, " media=\"{}\"", xml_escape_attr(m));
        }
        if let Some(r) = &su.media_range {
            let _ = write!(out, " mediaRange=\"{}\"", xml_escape_attr(r));
        }
        if let Some(idx) = &su.index {
            let _ = write!(out, " index=\"{}\"", xml_escape_attr(idx));
        }
        if let Some(ir) = &su.index_range {
            let _ = write!(out, " indexRange=\"{}\"", xml_escape_attr(ir));
        }
        out.push_str(" />\n");
    }
    let _ = writeln!(out, "{indent}</SegmentList>");
}

/// Parses a DASH MPD from raw bytes, rejecting invalid UTF-8.
pub fn parse_dash_bytes(bytes: &[u8], limits: XmlLimits) -> Result<Mpd> {
    if bytes.len() > limits.max_input_bytes {
        return Err(Error::new(
            ErrorKind::LimitExceeded,
            format!(
                "DASH input size {} exceeds limit {}",
                bytes.len(),
                limits.max_input_bytes
            ),
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        Error::new(
            ErrorKind::InvalidUtf8,
            format!("invalid UTF-8 in DASH MPD: {e}"),
        )
    })?;
    parse_dash_str(text, limits)
}

/// Parses a DASH MPD XML string.
pub fn parse_dash_str(input: &str, limits: XmlLimits) -> Result<Mpd> {
    let mut root = parse_xml(input, limits)?;
    if root.local_name() != "MPD" {
        return Err(Error::at_line(
            ErrorKind::MissingField,
            root.line,
            format!("expected <MPD> root element, got <{}>", root.name),
        ));
    }

    let mpd_type = match take_attr(&mut root, "type").as_deref() {
        Some("static") | None => MpdType::Static,
        Some("dynamic") => MpdType::Dynamic,
        Some(other) => {
            return Err(Error::at_line(
                ErrorKind::InvalidValue,
                root.line,
                format!("invalid MPD type '{other}'"),
            ));
        }
    };

    let media_presentation_duration = opt_duration(&root, "mediaPresentationDuration")?;
    let min_buffer_time = opt_duration(&root, "minBufferTime")?;
    let minimum_update_period = opt_duration(&root, "minimumUpdatePeriod")?;

    let profiles = take_attr(&mut root, "profiles");
    let availability_start_time = take_attr(&mut root, "availabilityStartTime");
    let publish_time = take_attr(&mut root, "publishTime");

    let mut base_urls = Vec::new();
    let mut periods = Vec::new();
    for child in root.children {
        match child.local_name() {
            "BaseURL" => base_urls.push(child.text.trim().to_string()),
            "Period" => periods.push(parse_period(child)?),
            _ => {}
        }
    }

    Ok(Mpd {
        mpd_type,
        profiles,
        media_presentation_duration,
        min_buffer_time,
        minimum_update_period,
        availability_start_time,
        publish_time,
        base_urls,
        periods,
    })
}

fn take_attr(el: &mut XmlElement, name: &str) -> Option<String> {
    let idx = el.attrs.iter().position(|a| a.name == name)?;
    Some(el.attrs.swap_remove(idx).value)
}

fn opt_duration(el: &XmlElement, attr: &str) -> Result<Option<f64>> {
    match el.attr(attr) {
        Some(v) => Ok(Some(parse_iso8601_duration(v).map_err(|mut e| {
            e.line = Some(el.line);
            e
        })?)),
        None => Ok(None),
    }
}

fn opt_u64(el: &XmlElement, attr: &str) -> Result<Option<u64>> {
    match el.attr(attr) {
        Some(v) => Ok(Some(v.trim().parse::<u64>().map_err(|_| {
            Error::at_line(
                ErrorKind::InvalidValue,
                el.line,
                format!("invalid integer for {attr}: {v}"),
            )
        })?)),
        None => Ok(None),
    }
}

fn opt_u32(el: &XmlElement, attr: &str) -> Result<Option<u32>> {
    match el.attr(attr) {
        Some(v) => Ok(Some(v.trim().parse::<u32>().map_err(|_| {
            Error::at_line(
                ErrorKind::InvalidValue,
                el.line,
                format!("invalid integer for {attr}: {v}"),
            )
        })?)),
        None => Ok(None),
    }
}

fn opt_bool(el: &XmlElement, attr: &str) -> Result<Option<bool>> {
    match el.attr(attr) {
        Some("true") | Some("1") => Ok(Some(true)),
        Some("false") | Some("0") => Ok(Some(false)),
        Some(other) => Err(Error::at_line(
            ErrorKind::InvalidValue,
            el.line,
            format!("invalid boolean for {attr}: {other}"),
        )),
        None => Ok(None),
    }
}

fn take_content_protection(mut cp: XmlElement) -> Option<ContentProtection> {
    let scheme_id_uri = take_attr(&mut cp, "schemeIdUri")?;
    let default_kid =
        take_attr(&mut cp, "cenc:default_KID").or_else(|| take_attr(&mut cp, "default_KID"));
    Some(ContentProtection {
        scheme_id_uri,
        value: take_attr(&mut cp, "value"),
        default_kid,
    })
}

fn parse_period(mut el: XmlElement) -> Result<Period> {
    let start = opt_duration(&el, "start")?;
    let duration = opt_duration(&el, "duration")?;
    let id = take_attr(&mut el, "id");
    let mut base_urls = Vec::new();
    let mut adaptation_sets = Vec::new();
    for child in el.children {
        match child.local_name() {
            "BaseURL" => base_urls.push(child.text.trim().to_string()),
            "AdaptationSet" => adaptation_sets.push(parse_adaptation_set(child)?),
            _ => {}
        }
    }
    Ok(Period {
        id,
        start,
        duration,
        base_urls,
        adaptation_sets,
    })
}

fn parse_adaptation_set(mut el: XmlElement) -> Result<AdaptationSet> {
    let segment_alignment = opt_bool(&el, "segmentAlignment")?;
    let start_with_sap = opt_u32(&el, "startWithSAP")?;
    let max_width = opt_u32(&el, "maxWidth")?;
    let max_height = opt_u32(&el, "maxHeight")?;
    let id = take_attr(&mut el, "id");
    let content_type = take_attr(&mut el, "contentType");
    let mime_type = take_attr(&mut el, "mimeType");
    let codecs = take_attr(&mut el, "codecs");
    let lang = take_attr(&mut el, "lang");
    let frame_rate = take_attr(&mut el, "frameRate");

    let mut base_urls = Vec::new();
    let mut content_protections = Vec::new();
    let mut segment_template = None;
    let mut segment_list = None;
    let mut representations = Vec::new();
    for child in el.children {
        match child.local_name() {
            "BaseURL" => base_urls.push(child.text.trim().to_string()),
            "ContentProtection" => {
                if let Some(cp) = take_content_protection(child) {
                    content_protections.push(cp);
                }
            }
            "SegmentTemplate" if segment_template.is_none() => {
                segment_template = Some(parse_segment_template(child)?);
            }
            "SegmentList" if segment_list.is_none() => {
                segment_list = Some(parse_segment_list(child)?);
            }
            "Representation" => representations.push(parse_representation(child)?),
            _ => {}
        }
    }
    Ok(AdaptationSet {
        id,
        content_type,
        mime_type,
        codecs,
        lang,
        segment_alignment,
        start_with_sap,
        max_width,
        max_height,
        frame_rate,
        base_urls,
        content_protections,
        segment_template,
        segment_list,
        representations,
    })
}

fn parse_representation(mut el: XmlElement) -> Result<Representation> {
    let bandwidth = opt_u64(&el, "bandwidth")?.unwrap_or(0);
    let width = opt_u32(&el, "width")?;
    let height = opt_u32(&el, "height")?;
    let audio_sampling_rate = opt_u32(&el, "audioSamplingRate")?;
    let id = take_attr(&mut el, "id").unwrap_or_default();
    let mime_type = take_attr(&mut el, "mimeType");
    let codecs = take_attr(&mut el, "codecs");
    let frame_rate = take_attr(&mut el, "frameRate");

    let mut base_urls = Vec::new();
    let mut content_protections = Vec::new();
    let mut segment_template = None;
    let mut segment_list = None;
    for child in el.children {
        match child.local_name() {
            "BaseURL" => base_urls.push(child.text.trim().to_string()),
            "ContentProtection" => {
                if let Some(cp) = take_content_protection(child) {
                    content_protections.push(cp);
                }
            }
            "SegmentTemplate" if segment_template.is_none() => {
                segment_template = Some(parse_segment_template(child)?);
            }
            "SegmentList" if segment_list.is_none() => {
                segment_list = Some(parse_segment_list(child)?);
            }
            _ => {}
        }
    }
    Ok(Representation {
        id,
        bandwidth,
        mime_type,
        codecs,
        width,
        height,
        frame_rate,
        audio_sampling_rate,
        base_urls,
        content_protections,
        segment_template,
        segment_list,
    })
}

fn parse_segment_template(mut el: XmlElement) -> Result<SegmentTemplate> {
    let timescale = opt_u64(&el, "timescale")?;
    let duration = opt_u64(&el, "duration")?;
    let start_number = opt_u64(&el, "startNumber")?;
    let initialization = take_attr(&mut el, "initialization");
    let media = take_attr(&mut el, "media");
    let mut segment_timeline = None;
    for child in el.children {
        if child.local_name() == "SegmentTimeline" && segment_timeline.is_none() {
            segment_timeline = Some(parse_segment_timeline(child)?);
        }
    }
    Ok(SegmentTemplate {
        timescale,
        duration,
        start_number,
        initialization,
        media,
        segment_timeline,
    })
}

fn parse_segment_timeline(el: XmlElement) -> Result<SegmentTimeline> {
    let mut entries = Vec::with_capacity(el.children.len());
    for s in el.children {
        if s.local_name() != "S" {
            continue;
        }
        let d = opt_u64(&s, "d")?.ok_or_else(|| {
            Error::at_line(
                ErrorKind::MissingField,
                s.line,
                "<S> missing required 'd' attribute",
            )
        })?;
        let t = opt_u64(&s, "t")?;
        let r = match s.attr("r") {
            Some(v) => v.trim().parse::<i64>().map_err(|_| {
                Error::at_line(
                    ErrorKind::InvalidValue,
                    s.line,
                    format!("invalid <S r='{v}'>"),
                )
            })?,
            None => 0,
        };
        entries.push(SegmentTimelineEntry { t, d, r });
    }
    Ok(SegmentTimeline { entries })
}

fn parse_segment_list(el: XmlElement) -> Result<SegmentList> {
    let timescale = opt_u64(&el, "timescale")?;
    let duration = opt_u64(&el, "duration")?;
    let start_number = opt_u64(&el, "startNumber")?;
    let mut initialization = None;
    let mut segment_urls = Vec::new();
    for mut child in el.children {
        match child.local_name() {
            "Initialization" if initialization.is_none() => {
                initialization = take_attr(&mut child, "sourceURL");
            }
            "SegmentURL" => {
                segment_urls.push(SegmentUrl {
                    media: take_attr(&mut child, "media"),
                    media_range: take_attr(&mut child, "mediaRange"),
                    index: take_attr(&mut child, "index"),
                    index_range: take_attr(&mut child, "indexRange"),
                });
            }
            _ => {}
        }
    }
    Ok(SegmentList {
        timescale,
        duration,
        start_number,
        initialization,
        segment_urls,
    })
}

/// Helper builder emitting valid VOD (`static`) or live (`dynamic`) DASH MPD XML.
#[derive(Debug, Clone)]
pub struct DashPackager {
    mpd: Mpd,
}

impl DashPackager {
    /// Creates a new static (VOD) MPD packager.
    pub fn vod(media_presentation_duration: f64, min_buffer_time: f64) -> Self {
        Self {
            mpd: Mpd {
                mpd_type: MpdType::Static,
                profiles: Some("urn:mpeg:dash:profile:isoff-live:2011".to_string()),
                media_presentation_duration: Some(media_presentation_duration.max(0.0)),
                min_buffer_time: Some(min_buffer_time.max(0.1)),
                minimum_update_period: None,
                availability_start_time: None,
                publish_time: None,
                base_urls: Vec::new(),
                periods: vec![Period {
                    id: Some("0".to_string()),
                    start: Some(0.0),
                    ..Default::default()
                }],
            },
        }
    }

    /// Creates a new dynamic (live) MPD packager.
    pub fn live(minimum_update_period: f64, min_buffer_time: f64) -> Self {
        Self {
            mpd: Mpd {
                mpd_type: MpdType::Dynamic,
                profiles: Some("urn:mpeg:dash:profile:isoff-live:2011".to_string()),
                media_presentation_duration: None,
                min_buffer_time: Some(min_buffer_time.max(0.1)),
                minimum_update_period: Some(minimum_update_period.max(0.5)),
                availability_start_time: None,
                publish_time: None,
                base_urls: Vec::new(),
                periods: vec![Period {
                    id: Some("0".to_string()),
                    start: Some(0.0),
                    ..Default::default()
                }],
            },
        }
    }

    /// Adds an `AdaptationSet` to the primary period.
    pub fn add_adaptation_set(&mut self, aset: AdaptationSet) -> &mut Self {
        if self.mpd.periods.is_empty() {
            self.mpd.periods.push(Period::default());
        }
        self.mpd.periods[0].adaptation_sets.push(aset);
        self
    }

    /// Returns a reference to the built MPD model.
    pub fn mpd(&self) -> &Mpd {
        &self.mpd
    }

    /// Renders the MPD to canonical XML.
    pub fn render(&self) -> String {
        self.mpd.to_xml()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_url_templates() {
        let vars = SegmentUrlVars {
            representation_id: "0",
            number: 42,
            time: 128_000,
            bandwidth: 1_500_000,
            sub_number: 1,
        };
        assert_eq!(
            expand_segment_url("chunk-stream$RepresentationID$-$Number%05d$.m4s", vars).unwrap(),
            "chunk-stream0-00042.m4s"
        );
        assert_eq!(
            expand_segment_url("seg-$Time$-$Bandwidth$-$Number$-$$.m4s", vars).unwrap(),
            "seg-128000-1500000-42-$.m4s"
        );
    }

    #[test]
    fn dash_packager_round_trips() {
        let mut pk = DashPackager::vod(12.0, 2.0);
        pk.add_adaptation_set(AdaptationSet {
            id: Some("0".to_string()),
            content_type: Some("video".to_string()),
            mime_type: Some("video/mp4".to_string()),
            segment_alignment: Some(true),
            segment_template: Some(SegmentTemplate {
                timescale: Some(1000),
                duration: Some(4000),
                start_number: Some(1),
                initialization: Some("init-$RepresentationID$.m4s".to_string()),
                media: Some("chunk-$RepresentationID$-$Number%05d$.m4s".to_string()),
                segment_timeline: Some(SegmentTimeline {
                    entries: vec![SegmentTimelineEntry {
                        t: Some(0),
                        d: 4000,
                        r: 2,
                    }],
                }),
            }),
            representations: vec![Representation {
                id: "v0".to_string(),
                bandwidth: 1_200_000,
                codecs: Some("avc1.64001f".to_string()),
                width: Some(1280),
                height: Some(720),
                ..Default::default()
            }],
            ..Default::default()
        });
        let xml = pk.render();
        let parsed = parse_dash_str(&xml, XmlLimits::default()).unwrap();
        assert_eq!(parsed.mpd_type, MpdType::Static);
        assert_eq!(parsed.total_segment_count(), 3);
        assert_eq!(
            parsed.periods[0].adaptation_sets[0].representations[0].width,
            Some(1280)
        );
    }

    #[test]
    fn url_template_edge_cases() {
        let vars = SegmentUrlVars {
            representation_id: "v1",
            number: 7,
            time: 1000,
            bandwidth: 500_000,
            sub_number: 2,
        };
        assert_eq!(
            expand_segment_url("seg-$Number%05d$-$$.m4s", vars).unwrap(),
            "seg-00007-$.m4s"
        );
        assert_eq!(expand_segment_url("$Number%5d$", vars).unwrap(), "    7");
        assert_eq!(expand_segment_url("$$", vars).unwrap(), "$");
        assert_eq!(
            expand_segment_url("$Foo$", vars).unwrap_err().kind,
            ErrorKind::InvalidValue
        );
        assert_eq!(
            expand_segment_url("$Number", vars).unwrap_err().kind,
            ErrorKind::Syntax
        );
        assert_eq!(
            expand_segment_url("$Number%999d$", vars).unwrap_err().kind,
            ErrorKind::LimitExceeded
        );
    }

    #[test]
    fn segment_timeline_anti_oom_and_negative_repeat() {
        let neg = SegmentTimeline {
            entries: vec![SegmentTimelineEntry {
                t: Some(0),
                d: 2000,
                r: -1,
            }],
        };
        assert_eq!(
            expand_timeline(&neg, 16).unwrap_err().kind,
            ErrorKind::Unsupported
        );
        assert_eq!(neg.explicit_segment_count(), None);

        let huge = SegmentTimeline {
            entries: vec![SegmentTimelineEntry {
                t: Some(0),
                d: 2000,
                r: i64::MAX,
            }],
        };
        assert_eq!(
            expand_timeline(&huge, 64).unwrap_err().kind,
            ErrorKind::LimitExceeded
        );
    }
}
