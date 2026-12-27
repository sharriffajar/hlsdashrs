//! `hlsdashrs-core`: clean-room, zero-dependency pure-Rust HLS (RFC 8216) and
//! DASH (ISO/IEC 23009-1) manifest parser, validator, and packager.

#![forbid(unsafe_code)]

pub mod dash;
pub mod error;
pub mod hls;
pub mod iso8601;
pub mod validate;
pub mod xml;

pub use dash::{
    expand_segment_url, expand_timeline, parse_dash_bytes, parse_dash_str, AdaptationSet,
    ContentProtection, DashPackager, Mpd, MpdType, Period, Representation, SegmentList,
    SegmentTemplate, SegmentTimeline, SegmentTimelineEntry, SegmentUrl, SegmentUrlVars,
    DEFAULT_MAX_TIMELINE_SEGMENTS,
};
pub use error::{Error, ErrorKind, Result};
pub use hls::{
    parse_attribute_list, parse_hls_bytes, parse_hls_str, HlsByteRange, HlsIFrameVariant, HlsKey,
    HlsLimits, HlsMap, HlsMasterPlaylist, HlsMediaPlaylist, HlsMediaRendition, HlsMediaType,
    HlsPackager, HlsPart, HlsPartInf, HlsPlaylist, HlsPlaylistType, HlsResolution, HlsSegment,
    HlsServerControl, HlsVariant,
};
pub use iso8601::{format_iso8601_duration, parse_iso8601_duration};
pub use validate::{validate_dash_mpd, validate_hls_playlist, Severity, ValidationIssue};
pub use xml::{parse_xml, xml_escape_attr, xml_escape_text, XmlAttr, XmlElement, XmlLimits};

/// Parsed manifest of either HLS or DASH format.
#[derive(Debug, Clone, PartialEq)]
pub enum Manifest {
    Hls(HlsPlaylist),
    Dash(Mpd),
}

impl Manifest {
    /// Returns the detected format.
    pub fn format(&self) -> error::Format {
        match self {
            Manifest::Hls(_) => error::Format::Hls,
            Manifest::Dash(_) => error::Format::Dash,
        }
    }

    /// Runs spec-oriented validation and returns any diagnostics.
    pub fn validate(&self) -> Vec<ValidationIssue> {
        match self {
            Manifest::Hls(h) => validate_hls_playlist(h),
            Manifest::Dash(d) => validate_dash_mpd(d),
        }
    }

    /// Emits the manifest back to canonical M3U8 or MPD XML text.
    pub fn emit(&self) -> String {
        match self {
            Manifest::Hls(h) => h.to_m3u8(),
            Manifest::Dash(d) => d.to_xml(),
        }
    }
}

/// Combined safety limits used by auto-detecting entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Limits {
    pub hls: HlsLimits,
    pub xml: XmlLimits,
}

/// Sniffs whether the input looks like an HLS playlist or a DASH MPD.
pub fn detect_format(bytes: &[u8]) -> Option<error::Format> {
    let mut s = bytes;
    if s.starts_with(&[0xEF, 0xBB, 0xBF]) {
        s = &s[3..];
    }
    while let Some((&first, rest)) = s.split_first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            s = rest;
        } else {
            break;
        }
    }
    if s.starts_with(b"#EXTM3U") {
        return Some(error::Format::Hls);
    }
    if s.starts_with(b"<?xml") || s.starts_with(b"<MPD") {
        return Some(error::Format::Dash);
    }
    None
}

/// Auto-detects format and parses an HLS or DASH manifest from UTF-8 text.
pub fn parse_manifest(input: &str, limits: Limits) -> Result<Manifest> {
    match detect_format(input.as_bytes()) {
        Some(error::Format::Hls) => parse_hls_str(input, limits.hls).map(Manifest::Hls),
        Some(error::Format::Dash) => parse_dash_str(input, limits.xml).map(Manifest::Dash),
        None => Err(Error::new(
            ErrorKind::UnknownFormat,
            "unable to detect HLS (#EXTM3U) or DASH (<MPD>) format",
        )),
    }
}

/// Auto-detects format and parses an HLS or DASH manifest from raw bytes.
pub fn parse_manifest_bytes(bytes: &[u8], limits: Limits) -> Result<Manifest> {
    match detect_format(bytes) {
        Some(error::Format::Hls) => parse_hls_bytes(bytes, limits.hls).map(Manifest::Hls),
        Some(error::Format::Dash) => parse_dash_bytes(bytes, limits.xml).map(Manifest::Dash),
        None => Err(Error::new(
            ErrorKind::UnknownFormat,
            "unable to detect HLS (#EXTM3U) or DASH (<MPD>) format",
        )),
    }
}
