//! HLS (RFC 8216) playlist parser, writer, and packager.
//!
//! Supports master playlists, media playlists, quoted-string attribute lists
//! containing commas, byte ranges, initialization maps, encryption keys,
//! discontinuities, and LL-HLS metadata (`EXT-X-SERVER-CONTROL`, `EXT-X-PART-INF`,
//! `EXT-X-PART`).

use std::borrow::Cow;
use std::fmt::Write as _;

use crate::error::{Error, ErrorKind, Result};

/// Hardening limits for HLS playlist parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HlsLimits {
    /// Maximum raw input size in bytes.
    pub max_input_bytes: usize,
    /// Maximum number of lines processed.
    pub max_lines: usize,
    /// Maximum length of a single line in bytes.
    pub max_line_bytes: usize,
    /// Maximum number of attributes in a single tag attribute list.
    pub max_attributes: usize,
    /// Maximum number of segments or variants.
    pub max_items: usize,
}

impl Default for HlsLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_lines: 200_000,
            max_line_bytes: 64 * 1024,
            max_attributes: 128,
            max_items: 100_000,
        }
    }
}

/// Parsed HLS playlist.
#[derive(Debug, Clone, PartialEq)]
pub enum HlsPlaylist {
    /// Master / multivariant playlist.
    Master(HlsMasterPlaylist),
    /// Media segment playlist.
    Media(HlsMediaPlaylist),
}

impl HlsPlaylist {
    /// Serializes the playlist back to canonical M3U8 text.
    pub fn to_m3u8(&self) -> String {
        match self {
            HlsPlaylist::Master(m) => m.to_m3u8(),
            HlsPlaylist::Media(m) => m.to_m3u8(),
        }
    }

    /// Returns true if this playlist is a master (multivariant) playlist.
    pub fn is_master(&self) -> bool {
        matches!(self, HlsPlaylist::Master(_))
    }

    /// Returns true if this is a live (non-VOD, non-ended) media playlist.
    pub fn is_live(&self) -> bool {
        match self {
            HlsPlaylist::Master(_) => false,
            HlsPlaylist::Media(m) => !m.end_list && m.playlist_type != Some(HlsPlaylistType::Vod),
        }
    }
}

/// Video pixel resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HlsResolution {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

impl std::fmt::Display for HlsResolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}x{}", self.width, self.height)
    }
}

/// Media rendition type (`EXT-X-MEDIA TYPE=...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HlsMediaType {
    Audio,
    Video,
    Subtitles,
    ClosedCaptions,
    Other(String),
}

impl HlsMediaType {
    fn parse(s: &str) -> Self {
        match s {
            "AUDIO" => HlsMediaType::Audio,
            "VIDEO" => HlsMediaType::Video,
            "SUBTITLES" => HlsMediaType::Subtitles,
            "CLOSED-CAPTIONS" => HlsMediaType::ClosedCaptions,
            other => HlsMediaType::Other(other.to_string()),
        }
    }

    /// Returns the RFC 8216 wire string.
    pub fn as_str(&self) -> &str {
        match self {
            HlsMediaType::Audio => "AUDIO",
            HlsMediaType::Video => "VIDEO",
            HlsMediaType::Subtitles => "SUBTITLES",
            HlsMediaType::ClosedCaptions => "CLOSED-CAPTIONS",
            HlsMediaType::Other(s) => s.as_str(),
        }
    }
}

/// `EXT-X-MEDIA` rendition description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HlsMediaRendition {
    pub media_type: HlsMediaType,
    pub group_id: String,
    pub name: String,
    pub uri: Option<String>,
    pub language: Option<String>,
    pub assoc_language: Option<String>,
    pub default: Option<bool>,
    pub autoselect: Option<bool>,
    pub forced: Option<bool>,
    pub instream_id: Option<String>,
    pub channels: Option<String>,
    pub characteristics: Option<String>,
    pub line: usize,
}

/// `EXT-X-STREAM-INF` variant stream entry.
#[derive(Debug, Clone, PartialEq)]
pub struct HlsVariant {
    pub bandwidth: u64,
    pub average_bandwidth: Option<u64>,
    pub codecs: Option<String>,
    pub resolution: Option<HlsResolution>,
    pub frame_rate: Option<f64>,
    pub hdcp_level: Option<String>,
    pub audio: Option<String>,
    pub video: Option<String>,
    pub subtitles: Option<String>,
    pub closed_captions: Option<String>,
    pub uri: String,
    pub line: usize,
}

/// `EXT-X-I-FRAME-STREAM-INF` entry.
#[derive(Debug, Clone, PartialEq)]
pub struct HlsIFrameVariant {
    pub bandwidth: u64,
    pub average_bandwidth: Option<u64>,
    pub codecs: Option<String>,
    pub resolution: Option<HlsResolution>,
    pub hdcp_level: Option<String>,
    pub video: Option<String>,
    pub uri: String,
    pub line: usize,
}

/// HLS Master (multivariant) playlist.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HlsMasterPlaylist {
    pub version: Option<u32>,
    pub independent_segments: bool,
    pub media: Vec<HlsMediaRendition>,
    pub variants: Vec<HlsVariant>,
    pub i_frame_variants: Vec<HlsIFrameVariant>,
}

/// Media playlist type (`EXT-X-PLAYLIST-TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HlsPlaylistType {
    Event,
    Vod,
}

impl HlsPlaylistType {
    /// Returns the RFC 8216 wire string.
    pub fn as_str(&self) -> &'static str {
        match self {
            HlsPlaylistType::Event => "EVENT",
            HlsPlaylistType::Vod => "VOD",
        }
    }
}

/// `EXT-X-BYTERANGE` value (`length[@offset]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HlsByteRange {
    pub length: u64,
    pub offset: Option<u64>,
}

impl HlsByteRange {
    fn parse(s: &str, line: usize) -> Result<Self> {
        let s = s.trim();
        let (len_s, off_s) = match s.split_once('@') {
            Some((l, o)) => (l, Some(o)),
            None => (s, None),
        };
        let length = len_s.parse::<u64>().map_err(|_| {
            Error::at_line(
                ErrorKind::InvalidValue,
                line,
                format!("invalid BYTERANGE length: {s}"),
            )
        })?;
        let offset = match off_s {
            Some(o) => Some(o.parse::<u64>().map_err(|_| {
                Error::at_line(
                    ErrorKind::InvalidValue,
                    line,
                    format!("invalid BYTERANGE offset: {s}"),
                )
            })?),
            None => None,
        };
        Ok(Self { length, offset })
    }

    /// Formats as `length` or `length@offset`.
    pub fn format(&self) -> String {
        match self.offset {
            Some(off) => format!("{}@{}", self.length, off),
            None => self.length.to_string(),
        }
    }
}

/// `EXT-X-MAP` initialization segment metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HlsMap {
    pub uri: String,
    pub byte_range: Option<HlsByteRange>,
}

/// `EXT-X-KEY` encryption metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HlsKey {
    pub method: String,
    pub uri: Option<String>,
    pub iv: Option<String>,
    pub keyformat: Option<String>,
    pub keyformat_versions: Option<String>,
}

/// LL-HLS `EXT-X-PART` partial segment metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct HlsPart {
    pub duration: f64,
    pub uri: String,
    pub independent: bool,
    pub byte_range: Option<HlsByteRange>,
    pub gap: bool,
}

/// LL-HLS `EXT-X-SERVER-CONTROL` metadata.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HlsServerControl {
    pub can_skip_until: Option<f64>,
    pub can_skip_dateranges: Option<bool>,
    pub hold_back: Option<f64>,
    pub part_hold_back: Option<f64>,
    pub can_block_reload: Option<bool>,
}

/// LL-HLS `EXT-X-PART-INF` metadata.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HlsPartInf {
    pub part_target: f64,
}

/// A media segment entry (`EXTINF` + URI + attached state tags).
#[derive(Debug, Clone, PartialEq)]
pub struct HlsSegment {
    pub duration: f64,
    pub title: Option<String>,
    pub uri: String,
    pub byte_range: Option<HlsByteRange>,
    pub discontinuity: bool,
    pub map: Option<HlsMap>,
    pub key: Option<HlsKey>,
    pub program_date_time: Option<String>,
    pub gap: bool,
    pub parts: Vec<HlsPart>,
    pub line: usize,
}

/// HLS Media playlist.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HlsMediaPlaylist {
    pub version: Option<u32>,
    pub target_duration: u64,
    pub media_sequence: u64,
    pub discontinuity_sequence: Option<u64>,
    pub playlist_type: Option<HlsPlaylistType>,
    pub independent_segments: bool,
    pub end_list: bool,
    pub i_frames_only: bool,
    pub server_control: Option<HlsServerControl>,
    pub part_inf: Option<HlsPartInf>,
    pub segments: Vec<HlsSegment>,
    pub trailing_parts: Vec<HlsPart>,
}

impl HlsMediaPlaylist {
    /// Total duration of all media segments in seconds.
    pub fn total_duration(&self) -> f64 {
        self.segments.iter().map(|s| s.duration).sum()
    }

    /// Serializes this media playlist to canonical M3U8 text.
    pub fn to_m3u8(&self) -> String {
        let mut out = String::new();
        out.push_str("#EXTM3U\n");
        if let Some(ver) = self.version {
            let _ = writeln!(out, "#EXT-X-VERSION:{ver}");
        }
        let _ = writeln!(out, "#EXT-X-TARGETDURATION:{}", self.target_duration);
        if self.media_sequence > 0 {
            let _ = writeln!(out, "#EXT-X-MEDIA-SEQUENCE:{}", self.media_sequence);
        }
        if let Some(dseq) = self.discontinuity_sequence {
            if dseq > 0 {
                let _ = writeln!(out, "#EXT-X-DISCONTINUITY-SEQUENCE:{dseq}");
            }
        }
        if let Some(pt) = self.playlist_type {
            let _ = writeln!(out, "#EXT-X-PLAYLIST-TYPE:{}", pt.as_str());
        }
        if self.independent_segments {
            out.push_str("#EXT-X-INDEPENDENT-SEGMENTS\n");
        }
        if self.i_frames_only {
            out.push_str("#EXT-X-I-FRAMES-ONLY\n");
        }
        if let Some(sc) = &self.server_control {
            let mut attrs = Vec::new();
            if let Some(v) = sc.can_skip_until {
                attrs.push(format!("CAN-SKIP-UNTIL={v:.3}"));
            }
            if let Some(v) = sc.can_skip_dateranges {
                attrs.push(format!("CAN-SKIP-DATERANGES={}", yes_no(v)));
            }
            if let Some(v) = sc.hold_back {
                attrs.push(format!("HOLD-BACK={v:.3}"));
            }
            if let Some(v) = sc.part_hold_back {
                attrs.push(format!("PART-HOLD-BACK={v:.3}"));
            }
            if let Some(v) = sc.can_block_reload {
                attrs.push(format!("CAN-BLOCK-RELOAD={}", yes_no(v)));
            }
            if !attrs.is_empty() {
                let _ = writeln!(out, "#EXT-X-SERVER-CONTROL:{}", attrs.join(","));
            }
        }
        if let Some(pi) = self.part_inf {
            let _ = writeln!(out, "#EXT-X-PART-INF:PART-TARGET={:.5}", pi.part_target);
        }

        let mut last_map: Option<&HlsMap> = None;
        let mut last_key: Option<&HlsKey> = None;

        for seg in &self.segments {
            if seg.discontinuity {
                out.push_str("#EXT-X-DISCONTINUITY\n");
            }
            if seg.key.as_ref() != last_key {
                if let Some(key) = &seg.key {
                    write_key(&mut out, key);
                }
                last_key = seg.key.as_ref();
            }
            if seg.map.as_ref() != last_map {
                if let Some(map) = &seg.map {
                    write_map(&mut out, map);
                }
                last_map = seg.map.as_ref();
            }
            if let Some(pdt) = &seg.program_date_time {
                let _ = writeln!(out, "#EXT-X-PROGRAM-DATE-TIME:{pdt}");
            }
            for part in &seg.parts {
                write_part(&mut out, part);
            }
            if seg.gap {
                out.push_str("#EXT-X-GAP\n");
            }
            let title = seg.title.as_deref().unwrap_or("");
            let _ = writeln!(out, "#EXTINF:{:.6},{title}", seg.duration);
            if let Some(br) = seg.byte_range {
                let _ = writeln!(out, "#EXT-X-BYTERANGE:{}", br.format());
            }
            let _ = writeln!(out, "{}", seg.uri);
        }
        for part in &self.trailing_parts {
            write_part(&mut out, part);
        }
        if self.end_list {
            out.push_str("#EXT-X-ENDLIST\n");
        }
        out
    }
}

impl HlsMasterPlaylist {
    /// Serializes this master playlist to canonical M3U8 text.
    pub fn to_m3u8(&self) -> String {
        let mut out = String::new();
        out.push_str("#EXTM3U\n");
        if let Some(ver) = self.version {
            let _ = writeln!(out, "#EXT-X-VERSION:{ver}");
        }
        if self.independent_segments {
            out.push_str("#EXT-X-INDEPENDENT-SEGMENTS\n");
        }
        for media in &self.media {
            let mut attrs = Vec::new();
            attrs.push(format!("TYPE={}", media.media_type.as_str()));
            attrs.push(format!("GROUP-ID={}", quote_attr(&media.group_id)));
            attrs.push(format!("NAME={}", quote_attr(&media.name)));
            if let Some(uri) = &media.uri {
                attrs.push(format!("URI={}", quote_attr(uri)));
            }
            if let Some(lang) = &media.language {
                attrs.push(format!("LANGUAGE={}", quote_attr(lang)));
            }
            if let Some(al) = &media.assoc_language {
                attrs.push(format!("ASSOC-LANGUAGE={}", quote_attr(al)));
            }
            if let Some(def) = media.default {
                attrs.push(format!("DEFAULT={}", yes_no(def)));
            }
            if let Some(auto) = media.autoselect {
                attrs.push(format!("AUTOSELECT={}", yes_no(auto)));
            }
            if let Some(forced) = media.forced {
                attrs.push(format!("FORCED={}", yes_no(forced)));
            }
            if let Some(inst) = &media.instream_id {
                attrs.push(format!("INSTREAM-ID={}", quote_attr(inst)));
            }
            if let Some(ch) = &media.channels {
                attrs.push(format!("CHANNELS={}", quote_attr(ch)));
            }
            if let Some(chars) = &media.characteristics {
                attrs.push(format!("CHARACTERISTICS={}", quote_attr(chars)));
            }
            let _ = writeln!(out, "#EXT-X-MEDIA:{}", attrs.join(","));
        }
        for v in &self.variants {
            let mut attrs = Vec::new();
            attrs.push(format!("BANDWIDTH={}", v.bandwidth));
            if let Some(avg) = v.average_bandwidth {
                attrs.push(format!("AVERAGE-BANDWIDTH={avg}"));
            }
            if let Some(codecs) = &v.codecs {
                attrs.push(format!("CODECS={}", quote_attr(codecs)));
            }
            if let Some(res) = v.resolution {
                attrs.push(format!("RESOLUTION={res}"));
            }
            if let Some(fr) = v.frame_rate {
                attrs.push(format!("FRAME-RATE={fr:.3}"));
            }
            if let Some(hdcp) = &v.hdcp_level {
                attrs.push(format!("HDCP-LEVEL={hdcp}"));
            }
            if let Some(audio) = &v.audio {
                attrs.push(format!("AUDIO={}", quote_attr(audio)));
            }
            if let Some(video) = &v.video {
                attrs.push(format!("VIDEO={}", quote_attr(video)));
            }
            if let Some(sub) = &v.subtitles {
                attrs.push(format!("SUBTITLES={}", quote_attr(sub)));
            }
            if let Some(cc) = &v.closed_captions {
                if cc == "NONE" {
                    attrs.push("CLOSED-CAPTIONS=NONE".to_string());
                } else {
                    attrs.push(format!("CLOSED-CAPTIONS={}", quote_attr(cc)));
                }
            }
            let _ = writeln!(out, "#EXT-X-STREAM-INF:{}", attrs.join(","));
            let _ = writeln!(out, "{}", v.uri);
        }
        for ifr in &self.i_frame_variants {
            let mut attrs = Vec::new();
            attrs.push(format!("BANDWIDTH={}", ifr.bandwidth));
            if let Some(avg) = ifr.average_bandwidth {
                attrs.push(format!("AVERAGE-BANDWIDTH={avg}"));
            }
            if let Some(codecs) = &ifr.codecs {
                attrs.push(format!("CODECS={}", quote_attr(codecs)));
            }
            if let Some(res) = ifr.resolution {
                attrs.push(format!("RESOLUTION={res}"));
            }
            if let Some(hdcp) = &ifr.hdcp_level {
                attrs.push(format!("HDCP-LEVEL={hdcp}"));
            }
            if let Some(video) = &ifr.video {
                attrs.push(format!("VIDEO={}", quote_attr(video)));
            }
            attrs.push(format!("URI={}", quote_attr(&ifr.uri)));
            let _ = writeln!(out, "#EXT-X-I-FRAME-STREAM-INF:{}", attrs.join(","));
        }
        out
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "YES"
    } else {
        "NO"
    }
}

fn quote_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn write_map(out: &mut String, map: &HlsMap) {
    let _ = write!(out, "#EXT-X-MAP:URI={}", quote_attr(&map.uri));
    if let Some(br) = map.byte_range {
        let _ = write!(out, ",BYTERANGE={}", quote_attr(&br.format()));
    }
    out.push('\n');
}

fn write_key(out: &mut String, key: &HlsKey) {
    let _ = write!(out, "#EXT-X-KEY:METHOD={}", key.method);
    if let Some(uri) = &key.uri {
        let _ = write!(out, ",URI={}", quote_attr(uri));
    }
    if let Some(iv) = &key.iv {
        let _ = write!(out, ",IV={iv}");
    }
    if let Some(kf) = &key.keyformat {
        let _ = write!(out, ",KEYFORMAT={}", quote_attr(kf));
    }
    if let Some(kfv) = &key.keyformat_versions {
        let _ = write!(out, ",KEYFORMATVERSIONS={}", quote_attr(kfv));
    }
    out.push('\n');
}

fn write_part(out: &mut String, part: &HlsPart) {
    let _ = write!(
        out,
        "#EXT-X-PART:DURATION={:.5},URI={}",
        part.duration,
        quote_attr(&part.uri)
    );
    if part.independent {
        out.push_str(",INDEPENDENT=YES");
    }
    if let Some(br) = part.byte_range {
        let _ = write!(out, ",BYTERANGE={}", quote_attr(&br.format()));
    }
    if part.gap {
        out.push_str(",GAP=YES");
    }
    out.push('\n');
}

fn trim_ascii_ws(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() && matches!(bytes[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && matches!(bytes[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    if start == 0 && end == bytes.len() {
        s
    } else {
        let slice = &s[start..end];
        if slice.is_ascii() {
            slice
        } else {
            slice.trim()
        }
    }
}

fn parse_attribute_list_borrowed(
    input: &str,
    line: usize,
    max_attributes: usize,
) -> Result<Vec<(&str, Cow<'_, str>)>> {
    let mut attrs = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if attrs.len() >= max_attributes {
            return Err(Error::at_line(
                ErrorKind::LimitExceeded,
                line,
                "HLS attribute count exceeds limit",
            ));
        }

        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(Error::at_line(
                ErrorKind::Syntax,
                line,
                format!("expected '=' in HLS attribute list: {input}"),
            ));
        }
        let key = trim_ascii_ws(&input[key_start..i]);
        if key.is_empty() {
            return Err(Error::at_line(
                ErrorKind::Syntax,
                line,
                "empty HLS attribute key",
            ));
        }
        i += 1; // skip '='

        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1; // skip opening '"'
            let val_start = i;
            let mut has_escape = false;
            let mut closed = false;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'\\' {
                    has_escape = true;
                    break;
                }
                if b == b'"' {
                    closed = true;
                    break;
                }
                i += 1;
            }
            let cow = if !has_escape {
                if !closed {
                    return Err(Error::at_line(
                        ErrorKind::Syntax,
                        line,
                        format!("unterminated quoted string for attribute '{key}'"),
                    ));
                }
                let s = &input[val_start..i];
                i += 1; // skip closing '"'
                Cow::Borrowed(s)
            } else {
                let mut buf = String::with_capacity(bytes.len() - val_start);
                buf.push_str(&input[val_start..i]);
                while i < bytes.len() {
                    let ch = input[i..].chars().next().ok_or_else(|| {
                        Error::at_line(
                            ErrorKind::Syntax,
                            line,
                            "unexpected end of quoted attribute",
                        )
                    })?;
                    i += ch.len_utf8();
                    if ch == '\\' {
                        let next = input[i..].chars().next().ok_or_else(|| {
                            Error::at_line(
                                ErrorKind::Syntax,
                                line,
                                "dangling escape in quoted attribute",
                            )
                        })?;
                        i += next.len_utf8();
                        buf.push(next);
                    } else if ch == '"' {
                        closed = true;
                        break;
                    } else {
                        buf.push(ch);
                    }
                }
                if !closed {
                    return Err(Error::at_line(
                        ErrorKind::Syntax,
                        line,
                        format!("unterminated quoted string for attribute '{key}'"),
                    ));
                }
                Cow::Owned(buf)
            };

            // Require optional whitespace followed by ',' or end-of-line after closing quote.
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            if i < bytes.len() {
                if bytes[i] != b',' {
                    return Err(Error::at_line(
                        ErrorKind::Syntax,
                        line,
                        format!("unexpected character after quoted value for attribute '{key}'"),
                    ));
                }
                i += 1; // skip ','
            }
            cow
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            let s = trim_ascii_ws(&input[val_start..i]);
            if i < bytes.len() && bytes[i] == b',' {
                i += 1;
            }
            Cow::Borrowed(s)
        };

        attrs.push((key, val));
    }

    Ok(attrs)
}

/// Parses an RFC 8216 attribute list (`KEY=VAL,KEY2="a,b"`), properly preserving
/// commas and escaped characters inside double-quoted strings.
pub fn parse_attribute_list(
    input: &str,
    line: usize,
    max_attributes: usize,
) -> Result<Vec<(String, String)>> {
    parse_attribute_list_borrowed(input, line, max_attributes).map(|attrs| {
        attrs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.into_owned()))
            .collect()
    })
}

fn find_attr<'a>(attrs: &'a [(&'a str, Cow<'a, str>)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.as_ref())
}

fn parse_resolution(s: &str, line: usize) -> Result<HlsResolution> {
    let (w, h) = s
        .split_once('x')
        .or_else(|| s.split_once('X'))
        .ok_or_else(|| {
            Error::at_line(
                ErrorKind::InvalidValue,
                line,
                format!("invalid RESOLUTION: {s}"),
            )
        })?;
    let width = w.trim().parse::<u32>().map_err(|_| {
        Error::at_line(
            ErrorKind::InvalidValue,
            line,
            format!("invalid width in RESOLUTION: {s}"),
        )
    })?;
    let height = h.trim().parse::<u32>().map_err(|_| {
        Error::at_line(
            ErrorKind::InvalidValue,
            line,
            format!("invalid height in RESOLUTION: {s}"),
        )
    })?;
    Ok(HlsResolution { width, height })
}

fn parse_yes_no(s: &str, line: usize, key: &str) -> Result<bool> {
    match s {
        "YES" => Ok(true),
        "NO" => Ok(false),
        other => Err(Error::at_line(
            ErrorKind::InvalidValue,
            line,
            format!("expected YES or NO for {key}, got '{other}'"),
        )),
    }
}

fn parse_f64_finite(s: &str, line: usize, key: &str) -> Result<f64> {
    let v = s.trim().parse::<f64>().map_err(|_| {
        Error::at_line(
            ErrorKind::InvalidValue,
            line,
            format!("invalid float for {key}: {s}"),
        )
    })?;
    if !v.is_finite() || v < 0.0 {
        return Err(Error::at_line(
            ErrorKind::InvalidValue,
            line,
            format!("non-finite or negative value for {key}: {s}"),
        ));
    }
    Ok(v)
}

fn parse_u64(s: &str, line: usize, key: &str) -> Result<u64> {
    s.trim().parse::<u64>().map_err(|_| {
        Error::at_line(
            ErrorKind::InvalidValue,
            line,
            format!("invalid integer for {key}: {s}"),
        )
    })
}

fn parse_part(attrs: &[(&str, Cow<'_, str>)], line: usize) -> Result<HlsPart> {
    let duration = find_attr(attrs, "DURATION").ok_or_else(|| {
        Error::at_line(ErrorKind::MissingField, line, "EXT-X-PART missing DURATION")
    })?;
    let duration = parse_f64_finite(duration, line, "DURATION")?;
    let uri = find_attr(attrs, "URI")
        .ok_or_else(|| Error::at_line(ErrorKind::MissingField, line, "EXT-X-PART missing URI"))?
        .to_string();
    let independent = match find_attr(attrs, "INDEPENDENT") {
        Some(v) => parse_yes_no(v, line, "INDEPENDENT")?,
        None => false,
    };
    let byte_range = match find_attr(attrs, "BYTERANGE") {
        Some(v) => Some(HlsByteRange::parse(v, line)?),
        None => None,
    };
    let gap = match find_attr(attrs, "GAP") {
        Some(v) => parse_yes_no(v, line, "GAP")?,
        None => false,
    };
    Ok(HlsPart {
        duration,
        uri,
        independent,
        byte_range,
        gap,
    })
}

/// Parses an HLS playlist from raw bytes, rejecting invalid UTF-8.
pub fn parse_hls_bytes(bytes: &[u8], limits: HlsLimits) -> Result<HlsPlaylist> {
    if bytes.len() > limits.max_input_bytes {
        return Err(Error::new(
            ErrorKind::LimitExceeded,
            format!(
                "HLS input size {} exceeds limit {}",
                bytes.len(),
                limits.max_input_bytes
            ),
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        Error::new(
            ErrorKind::InvalidUtf8,
            format!("invalid UTF-8 in HLS playlist: {e}"),
        )
    })?;
    parse_hls_str(text, limits)
}

/// Parses an HLS playlist from UTF-8 text (handles CRLF, LF, and optional BOM).
pub fn parse_hls_str(input: &str, limits: HlsLimits) -> Result<HlsPlaylist> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    if trimmed.len() > limits.max_input_bytes {
        return Err(Error::new(
            ErrorKind::LimitExceeded,
            format!(
                "HLS input size {} exceeds limit {}",
                trimmed.len(),
                limits.max_input_bytes
            ),
        ));
    }

    let mut lines = trimmed.lines().enumerate();
    let first = loop {
        match lines.next() {
            Some((idx, raw)) => {
                let line_no = idx + 1;
                if raw.len() > limits.max_line_bytes {
                    return Err(Error::at_line(
                        ErrorKind::LimitExceeded,
                        line_no,
                        "HLS line length exceeds limit",
                    ));
                }
                let l = raw.trim();
                if !l.is_empty() {
                    break (line_no, l);
                }
            }
            None => {
                return Err(Error::new(ErrorKind::MissingField, "empty HLS playlist"));
            }
        }
    };

    if first.1 != "#EXTM3U" {
        return Err(Error::at_line(
            ErrorKind::MissingField,
            first.0,
            "HLS playlist must start with #EXTM3U",
        ));
    }

    let mut version: Option<u32> = None;
    let mut independent_segments = false;
    let mut is_master = false;
    let mut is_media = false;

    let mut media_renditions: Vec<HlsMediaRendition> = Vec::new();
    let mut variants: Vec<HlsVariant> = Vec::new();
    let mut i_frame_variants: Vec<HlsIFrameVariant> = Vec::new();
    let mut pending_variant: Option<HlsVariant> = None;

    let mut target_duration: u64 = 0;
    let mut media_sequence: u64 = 0;
    let mut discontinuity_sequence: Option<u64> = None;
    let mut playlist_type: Option<HlsPlaylistType> = None;
    let mut end_list = false;
    let mut i_frames_only = false;
    let mut server_control: Option<HlsServerControl> = None;
    let mut part_inf: Option<HlsPartInf> = None;

    let mut segments: Vec<HlsSegment> = Vec::new();
    let mut pending_extinf: Option<(f64, Option<String>, usize)> = None;
    let mut pending_byte_range: Option<HlsByteRange> = None;
    let mut pending_discontinuity = false;
    let mut pending_gap = false;
    let mut pending_pdt: Option<String> = None;
    let mut pending_parts: Vec<HlsPart> = Vec::new();
    let mut current_map: Option<HlsMap> = None;
    let mut current_key: Option<HlsKey> = None;

    let mut line_count = 1usize;

    for (idx, raw) in lines {
        let line_no = idx + 1;
        line_count += 1;
        if line_count > limits.max_lines {
            return Err(Error::at_line(
                ErrorKind::LimitExceeded,
                line_no,
                "HLS line count exceeds limit",
            ));
        }
        if raw.len() > limits.max_line_bytes {
            return Err(Error::at_line(
                ErrorKind::LimitExceeded,
                line_no,
                "HLS line length exceeds limit",
            ));
        }
        let line = trim_ascii_ws(raw);
        if line.is_empty() {
            continue;
        }

        if !line.starts_with('#') {
            if let Some(mut var) = pending_variant.take() {
                var.uri = line.to_string();
                variants.push(var);
            } else if let Some((duration, title, seg_line)) = pending_extinf.take() {
                if segments.len() >= limits.max_items {
                    return Err(Error::at_line(
                        ErrorKind::LimitExceeded,
                        line_no,
                        "too many HLS segments",
                    ));
                }
                let mut byte_range = pending_byte_range.take();
                if let Some(ref mut br) = byte_range {
                    if br.offset.is_none() {
                        if let Some(prev) = segments.last() {
                            if prev.uri == line {
                                if let Some(prev_br) = prev.byte_range {
                                    if let Some(prev_off) = prev_br.offset {
                                        br.offset =
                                            Some(prev_off.checked_add(prev_br.length).ok_or_else(
                                                || {
                                                    Error::at_line(
                                                        ErrorKind::InvalidValue,
                                                        line_no,
                                                        "BYTERANGE offset overflow",
                                                    )
                                                },
                                            )?);
                                    }
                                }
                            }
                        }
                    }
                }
                segments.push(HlsSegment {
                    duration,
                    title,
                    uri: line.to_string(),
                    byte_range,
                    discontinuity: std::mem::take(&mut pending_discontinuity),
                    map: current_map.clone(),
                    key: current_key.clone(),
                    program_date_time: pending_pdt.take(),
                    gap: std::mem::take(&mut pending_gap),
                    parts: std::mem::take(&mut pending_parts),
                    line: seg_line,
                });
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("#EXTINF:") {
            is_media = true;
            if segments.is_empty() {
                let est = (trimmed.len() / 24).clamp(1, limits.max_items);
                segments.reserve(est);
            }
            let (dur_s, title_s) = match rest.split_once(',') {
                Some((d, t)) => (
                    d,
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    },
                ),
                None => (rest, None),
            };
            let duration = parse_f64_finite(dur_s, line_no, "EXTINF")?;
            pending_extinf = Some((duration, title_s, line_no));
            continue;
        }

        if let Some(rest) = line.strip_prefix("#EXT-X-VERSION:") {
            let v = rest.trim().parse::<u32>().map_err(|_| {
                Error::at_line(
                    ErrorKind::InvalidValue,
                    line_no,
                    format!("invalid EXT-X-VERSION: {rest}"),
                )
            })?;
            version = Some(v);
        } else if line == "#EXT-X-INDEPENDENT-SEGMENTS" {
            independent_segments = true;
        } else if let Some(rest) = line.strip_prefix("#EXT-X-MEDIA:") {
            is_master = true;
            if media_renditions.len() >= limits.max_items {
                return Err(Error::at_line(
                    ErrorKind::LimitExceeded,
                    line_no,
                    "too many EXT-X-MEDIA entries",
                ));
            }
            let attrs = parse_attribute_list_borrowed(rest, line_no, limits.max_attributes)?;
            let mtype = find_attr(&attrs, "TYPE").ok_or_else(|| {
                Error::at_line(ErrorKind::MissingField, line_no, "EXT-X-MEDIA missing TYPE")
            })?;
            let group_id = find_attr(&attrs, "GROUP-ID")
                .ok_or_else(|| {
                    Error::at_line(
                        ErrorKind::MissingField,
                        line_no,
                        "EXT-X-MEDIA missing GROUP-ID",
                    )
                })?
                .to_string();
            let name = find_attr(&attrs, "NAME")
                .ok_or_else(|| {
                    Error::at_line(ErrorKind::MissingField, line_no, "EXT-X-MEDIA missing NAME")
                })?
                .to_string();
            let default = match find_attr(&attrs, "DEFAULT") {
                Some(v) => Some(parse_yes_no(v, line_no, "DEFAULT")?),
                None => None,
            };
            let autoselect = match find_attr(&attrs, "AUTOSELECT") {
                Some(v) => Some(parse_yes_no(v, line_no, "AUTOSELECT")?),
                None => None,
            };
            let forced = match find_attr(&attrs, "FORCED") {
                Some(v) => Some(parse_yes_no(v, line_no, "FORCED")?),
                None => None,
            };
            media_renditions.push(HlsMediaRendition {
                media_type: HlsMediaType::parse(mtype),
                group_id,
                name,
                uri: find_attr(&attrs, "URI").map(str::to_string),
                language: find_attr(&attrs, "LANGUAGE").map(str::to_string),
                assoc_language: find_attr(&attrs, "ASSOC-LANGUAGE").map(str::to_string),
                default,
                autoselect,
                forced,
                instream_id: find_attr(&attrs, "INSTREAM-ID").map(str::to_string),
                channels: find_attr(&attrs, "CHANNELS").map(str::to_string),
                characteristics: find_attr(&attrs, "CHARACTERISTICS").map(str::to_string),
                line: line_no,
            });
        } else if let Some(rest) = line.strip_prefix("#EXT-X-STREAM-INF:") {
            is_master = true;
            if variants.len() >= limits.max_items {
                return Err(Error::at_line(
                    ErrorKind::LimitExceeded,
                    line_no,
                    "too many variants",
                ));
            }
            let attrs = parse_attribute_list_borrowed(rest, line_no, limits.max_attributes)?;
            let bw_s = find_attr(&attrs, "BANDWIDTH").ok_or_else(|| {
                Error::at_line(
                    ErrorKind::MissingField,
                    line_no,
                    "EXT-X-STREAM-INF missing BANDWIDTH",
                )
            })?;
            let bandwidth = parse_u64(bw_s, line_no, "BANDWIDTH")?;
            let average_bandwidth = match find_attr(&attrs, "AVERAGE-BANDWIDTH") {
                Some(v) => Some(parse_u64(v, line_no, "AVERAGE-BANDWIDTH")?),
                None => None,
            };
            let resolution = match find_attr(&attrs, "RESOLUTION") {
                Some(v) => Some(parse_resolution(v, line_no)?),
                None => None,
            };
            let frame_rate = match find_attr(&attrs, "FRAME-RATE") {
                Some(v) => Some(parse_f64_finite(v, line_no, "FRAME-RATE")?),
                None => None,
            };
            pending_variant = Some(HlsVariant {
                bandwidth,
                average_bandwidth,
                codecs: find_attr(&attrs, "CODECS").map(str::to_string),
                resolution,
                frame_rate,
                hdcp_level: find_attr(&attrs, "HDCP-LEVEL").map(str::to_string),
                audio: find_attr(&attrs, "AUDIO").map(str::to_string),
                video: find_attr(&attrs, "VIDEO").map(str::to_string),
                subtitles: find_attr(&attrs, "SUBTITLES").map(str::to_string),
                closed_captions: find_attr(&attrs, "CLOSED-CAPTIONS").map(str::to_string),
                uri: String::new(),
                line: line_no,
            });
        } else if let Some(rest) = line.strip_prefix("#EXT-X-I-FRAME-STREAM-INF:") {
            is_master = true;
            if i_frame_variants.len() >= limits.max_items {
                return Err(Error::at_line(
                    ErrorKind::LimitExceeded,
                    line_no,
                    "too many I-frame variants",
                ));
            }
            let attrs = parse_attribute_list_borrowed(rest, line_no, limits.max_attributes)?;
            let bw_s = find_attr(&attrs, "BANDWIDTH").ok_or_else(|| {
                Error::at_line(
                    ErrorKind::MissingField,
                    line_no,
                    "EXT-X-I-FRAME-STREAM-INF missing BANDWIDTH",
                )
            })?;
            let uri = find_attr(&attrs, "URI")
                .ok_or_else(|| {
                    Error::at_line(
                        ErrorKind::MissingField,
                        line_no,
                        "EXT-X-I-FRAME-STREAM-INF missing URI",
                    )
                })?
                .to_string();
            let average_bandwidth = match find_attr(&attrs, "AVERAGE-BANDWIDTH") {
                Some(v) => Some(parse_u64(v, line_no, "AVERAGE-BANDWIDTH")?),
                None => None,
            };
            let resolution = match find_attr(&attrs, "RESOLUTION") {
                Some(v) => Some(parse_resolution(v, line_no)?),
                None => None,
            };
            i_frame_variants.push(HlsIFrameVariant {
                bandwidth: parse_u64(bw_s, line_no, "BANDWIDTH")?,
                average_bandwidth,
                codecs: find_attr(&attrs, "CODECS").map(str::to_string),
                resolution,
                hdcp_level: find_attr(&attrs, "HDCP-LEVEL").map(str::to_string),
                video: find_attr(&attrs, "VIDEO").map(str::to_string),
                uri,
                line: line_no,
            });
        } else if let Some(rest) = line.strip_prefix("#EXT-X-TARGETDURATION:") {
            is_media = true;
            target_duration = parse_u64(rest, line_no, "EXT-X-TARGETDURATION")?;
        } else if let Some(rest) = line.strip_prefix("#EXT-X-MEDIA-SEQUENCE:") {
            is_media = true;
            media_sequence = parse_u64(rest, line_no, "EXT-X-MEDIA-SEQUENCE")?;
        } else if let Some(rest) = line.strip_prefix("#EXT-X-DISCONTINUITY-SEQUENCE:") {
            is_media = true;
            discontinuity_sequence =
                Some(parse_u64(rest, line_no, "EXT-X-DISCONTINUITY-SEQUENCE")?);
        } else if let Some(rest) = line.strip_prefix("#EXT-X-PLAYLIST-TYPE:") {
            is_media = true;
            playlist_type = match rest.trim() {
                "EVENT" => Some(HlsPlaylistType::Event),
                "VOD" => Some(HlsPlaylistType::Vod),
                other => {
                    return Err(Error::at_line(
                        ErrorKind::InvalidValue,
                        line_no,
                        format!("invalid EXT-X-PLAYLIST-TYPE: {other}"),
                    ));
                }
            };
        } else if line == "#EXT-X-ENDLIST" {
            is_media = true;
            end_list = true;
        } else if line == "#EXT-X-I-FRAMES-ONLY" {
            is_media = true;
            i_frames_only = true;
        } else if line == "#EXT-X-DISCONTINUITY" {
            is_media = true;
            pending_discontinuity = true;
        } else if line == "#EXT-X-GAP" {
            is_media = true;
            pending_gap = true;
        } else if let Some(rest) = line.strip_prefix("#EXT-X-PROGRAM-DATE-TIME:") {
            is_media = true;
            pending_pdt = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("#EXT-X-BYTERANGE:") {
            is_media = true;
            pending_byte_range = Some(HlsByteRange::parse(rest, line_no)?);
        } else if let Some(rest) = line.strip_prefix("#EXT-X-MAP:") {
            is_media = true;
            let attrs = parse_attribute_list_borrowed(rest, line_no, limits.max_attributes)?;
            let uri = find_attr(&attrs, "URI")
                .ok_or_else(|| {
                    Error::at_line(ErrorKind::MissingField, line_no, "EXT-X-MAP missing URI")
                })?
                .to_string();
            let byte_range = match find_attr(&attrs, "BYTERANGE") {
                Some(v) => Some(HlsByteRange::parse(v, line_no)?),
                None => None,
            };
            current_map = Some(HlsMap { uri, byte_range });
        } else if let Some(rest) = line.strip_prefix("#EXT-X-KEY:") {
            is_media = true;
            let attrs = parse_attribute_list_borrowed(rest, line_no, limits.max_attributes)?;
            let method = find_attr(&attrs, "METHOD")
                .ok_or_else(|| {
                    Error::at_line(ErrorKind::MissingField, line_no, "EXT-X-KEY missing METHOD")
                })?
                .to_string();
            current_key = Some(HlsKey {
                method,
                uri: find_attr(&attrs, "URI").map(str::to_string),
                iv: find_attr(&attrs, "IV").map(str::to_string),
                keyformat: find_attr(&attrs, "KEYFORMAT").map(str::to_string),
                keyformat_versions: find_attr(&attrs, "KEYFORMATVERSIONS").map(str::to_string),
            });
        } else if let Some(rest) = line.strip_prefix("#EXT-X-SERVER-CONTROL:") {
            is_media = true;
            let attrs = parse_attribute_list_borrowed(rest, line_no, limits.max_attributes)?;
            server_control = Some(HlsServerControl {
                can_skip_until: match find_attr(&attrs, "CAN-SKIP-UNTIL") {
                    Some(v) => Some(parse_f64_finite(v, line_no, "CAN-SKIP-UNTIL")?),
                    None => None,
                },
                can_skip_dateranges: match find_attr(&attrs, "CAN-SKIP-DATERANGES") {
                    Some(v) => Some(parse_yes_no(v, line_no, "CAN-SKIP-DATERANGES")?),
                    None => None,
                },
                hold_back: match find_attr(&attrs, "HOLD-BACK") {
                    Some(v) => Some(parse_f64_finite(v, line_no, "HOLD-BACK")?),
                    None => None,
                },
                part_hold_back: match find_attr(&attrs, "PART-HOLD-BACK") {
                    Some(v) => Some(parse_f64_finite(v, line_no, "PART-HOLD-BACK")?),
                    None => None,
                },
                can_block_reload: match find_attr(&attrs, "CAN-BLOCK-RELOAD") {
                    Some(v) => Some(parse_yes_no(v, line_no, "CAN-BLOCK-RELOAD")?),
                    None => None,
                },
            });
        } else if let Some(rest) = line.strip_prefix("#EXT-X-PART-INF:") {
            is_media = true;
            let attrs = parse_attribute_list_borrowed(rest, line_no, limits.max_attributes)?;
            let pt = find_attr(&attrs, "PART-TARGET").ok_or_else(|| {
                Error::at_line(
                    ErrorKind::MissingField,
                    line_no,
                    "EXT-X-PART-INF missing PART-TARGET",
                )
            })?;
            part_inf = Some(HlsPartInf {
                part_target: parse_f64_finite(pt, line_no, "PART-TARGET")?,
            });
        } else if let Some(rest) = line.strip_prefix("#EXT-X-PART:") {
            is_media = true;
            let attrs = parse_attribute_list_borrowed(rest, line_no, limits.max_attributes)?;
            if pending_parts.len() >= limits.max_items {
                return Err(Error::at_line(
                    ErrorKind::LimitExceeded,
                    line_no,
                    "too many EXT-X-PART entries",
                ));
            }
            pending_parts.push(parse_part(&attrs, line_no)?);
        } else {
            // Ignore unknown/extension tags and comments per RFC 8216 forward-compat rules.
        }
    }

    if is_master && is_media {
        return Err(Error::new(
            ErrorKind::Syntax,
            "playlist mixes master playlist tags and media playlist tags",
        ));
    }

    if is_master {
        Ok(HlsPlaylist::Master(HlsMasterPlaylist {
            version,
            independent_segments,
            media: media_renditions,
            variants,
            i_frame_variants,
        }))
    } else if is_media {
        Ok(HlsPlaylist::Media(HlsMediaPlaylist {
            version,
            target_duration,
            media_sequence,
            discontinuity_sequence,
            playlist_type,
            independent_segments,
            end_list,
            i_frames_only,
            server_control,
            part_inf,
            segments,
            trailing_parts: pending_parts,
        }))
    } else {
        Err(Error::new(
            ErrorKind::MissingField,
            "HLS playlist contains neither master nor media tags",
        ))
    }
}

/// Rolling-window live or VOD HLS media playlist packager.
#[derive(Debug, Clone)]
pub struct HlsPackager {
    playlist: HlsMediaPlaylist,
    rolling_window: Option<usize>,
    pending_discontinuity: bool,
    current_map: Option<HlsMap>,
    current_key: Option<HlsKey>,
}

impl HlsPackager {
    /// Creates a VOD HLS packager.
    pub fn vod(target_duration: u64) -> Self {
        Self {
            playlist: HlsMediaPlaylist {
                version: Some(3),
                target_duration: target_duration.max(1),
                playlist_type: Some(HlsPlaylistType::Vod),
                ..Default::default()
            },
            rolling_window: None,
            pending_discontinuity: false,
            current_map: None,
            current_key: None,
        }
    }

    /// Creates a live rolling-window HLS packager retaining at most `window_size` segments.
    pub fn live(target_duration: u64, window_size: usize) -> Self {
        Self {
            playlist: HlsMediaPlaylist {
                version: Some(3),
                target_duration: target_duration.max(1),
                ..Default::default()
            },
            rolling_window: Some(window_size.max(1)),
            pending_discontinuity: false,
            current_map: None,
            current_key: None,
        }
    }

    /// Sets the `EXT-X-VERSION` value (for example, `7` when using fMP4 `EXT-X-MAP`).
    pub fn set_version(&mut self, version: u32) -> &mut Self {
        self.playlist.version = Some(version);
        self
    }

    /// Sets the active `EXT-X-MAP` initialization segment for subsequent segments.
    pub fn set_map(&mut self, map: HlsMap) -> &mut Self {
        if self.playlist.version.unwrap_or(0) < 7 {
            self.playlist.version = Some(7);
        }
        self.current_map = Some(map);
        self
    }

    /// Sets the active `EXT-X-KEY` encryption metadata for subsequent segments.
    pub fn set_key(&mut self, key: HlsKey) -> &mut Self {
        self.current_key = Some(key);
        self
    }

    /// Marks that the next added segment starts after an `EXT-X-DISCONTINUITY`.
    pub fn mark_discontinuity(&mut self) -> &mut Self {
        self.pending_discontinuity = true;
        self
    }

    /// Appends a segment and advances the rolling window if configured.
    pub fn add_segment(&mut self, duration: f64, uri: impl Into<String>) -> Result<&mut Self> {
        if !duration.is_finite() || duration <= 0.0 {
            return Err(Error::new(
                ErrorKind::Packager,
                "HLS segment duration must be positive and finite",
            ));
        }
        let ceil = duration.ceil() as u64;
        if ceil > self.playlist.target_duration {
            self.playlist.target_duration = ceil;
        }
        self.playlist.segments.push(HlsSegment {
            duration,
            title: None,
            uri: uri.into(),
            byte_range: None,
            discontinuity: std::mem::take(&mut self.pending_discontinuity),
            map: self.current_map.clone(),
            key: self.current_key.clone(),
            program_date_time: None,
            gap: false,
            parts: Vec::new(),
            line: 0,
        });
        if let Some(win) = self.rolling_window {
            while self.playlist.segments.len() > win {
                let removed = self.playlist.segments.remove(0);
                self.playlist.media_sequence += 1;
                if removed.discontinuity {
                    *self.playlist.discontinuity_sequence.get_or_insert(0) += 1;
                }
            }
        }
        Ok(self)
    }

    /// Marks the playlist as ended (`#EXT-X-ENDLIST`).
    pub fn finalize(&mut self) -> &mut Self {
        self.playlist.end_list = true;
        self
    }

    /// Returns a reference to the underlying playlist model.
    pub fn playlist(&self) -> &HlsMediaPlaylist {
        &self.playlist
    }

    /// Renders the current playlist to M3U8 text.
    pub fn render(&self) -> String {
        self.playlist.to_m3u8()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_commas_in_codecs() {
        let m3u8 = "\
#EXTM3U\r\n\
#EXT-X-VERSION:4\r\n\
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"aac\",NAME=\"English, Stereo\",LANGUAGE=\"en\",DEFAULT=YES,AUTOSELECT=YES,URI=\"audio.m3u8\"\r\n\
#EXT-X-STREAM-INF:BANDWIDTH=1280000,RESOLUTION=1280x720,FRAME-RATE=29.970,CODECS=\"avc1.64001f,mp4a.40.2\",AUDIO=\"aac\"\r\n\
video_720p.m3u8\r\n";
        let pl = parse_hls_str(m3u8, HlsLimits::default()).unwrap();
        let HlsPlaylist::Master(master) = &pl else {
            panic!("expected master playlist");
        };
        assert_eq!(master.media.len(), 1);
        assert_eq!(master.media[0].name, "English, Stereo");
        assert_eq!(master.variants.len(), 1);
        assert_eq!(
            master.variants[0].codecs.as_deref(),
            Some("avc1.64001f,mp4a.40.2")
        );
        assert_eq!(
            master.variants[0].resolution,
            Some(HlsResolution {
                width: 1280,
                height: 720
            })
        );

        let emitted = pl.to_m3u8();
        let reparsed = parse_hls_str(&emitted, HlsLimits::default()).unwrap();
        let HlsPlaylist::Master(m2) = reparsed else {
            panic!("expected master playlist on round-trip");
        };
        assert_eq!(m2.variants[0].codecs, master.variants[0].codecs);
        assert_eq!(m2.media[0].name, "English, Stereo");
    }

    #[test]
    fn rolling_live_packager_advances_sequence() {
        let mut pk = HlsPackager::live(4, 2);
        pk.add_segment(4.0, "seg0.ts").unwrap();
        pk.add_segment(4.0, "seg1.ts").unwrap();
        pk.add_segment(4.0, "seg2.ts").unwrap();
        let pl = pk.playlist();
        assert_eq!(pl.media_sequence, 1);
        assert_eq!(pl.segments.len(), 2);
        assert_eq!(pl.segments[0].uri, "seg1.ts");
        assert!(!pl.end_list);
    }

    #[test]
    fn parses_ll_hls_metadata() {
        let m3u8 = "\
#EXTM3U
#EXT-X-VERSION:9
#EXT-X-TARGETDURATION:4
#EXT-X-SERVER-CONTROL:CAN-BLOCK-RELOAD=YES,PART-HOLD-BACK=1.0
#EXT-X-PART-INF:PART-TARGET=0.50000
#EXT-X-MAP:URI=\"init.mp4\"
#EXT-X-PART:DURATION=0.50000,URI=\"seg0.0.m4s\",INDEPENDENT=YES
#EXT-X-PART:DURATION=0.50000,URI=\"seg0.1.m4s\"
#EXTINF:1.00000,
seg0.m4s
#EXT-X-ENDLIST
";
        let pl = parse_hls_str(m3u8, HlsLimits::default()).unwrap();
        let HlsPlaylist::Media(media) = pl else {
            panic!("expected media");
        };
        assert_eq!(
            media.server_control.as_ref().unwrap().can_block_reload,
            Some(true)
        );
        assert!((media.part_inf.unwrap().part_target - 0.5).abs() < 1e-6);
        assert_eq!(media.segments[0].parts.len(), 2);
        assert!(media.segments[0].parts[0].independent);
    }

    #[test]
    fn quoted_attr_commas_equals_and_escaped_quotes() {
        let attrs = parse_attribute_list(
            r#"GROUP-ID="g=1,2",NAME="Say \"Hi\", ok\\now",URI="a.m3u8?k=v&x=1""#,
            1,
            16,
        )
        .unwrap();
        assert_eq!(attrs[0], ("GROUP-ID".into(), "g=1,2".into()));
        assert_eq!(attrs[1], ("NAME".into(), "Say \"Hi\", ok\\now".into()));
        assert_eq!(attrs[2], ("URI".into(), "a.m3u8?k=v&x=1".into()));

        // Trailing garbage after closing quote must fail.
        assert!(parse_attribute_list(r#"NAME="ok"garbage,BANDWIDTH=100"#, 1, 16).is_err());
        // Dangling escape / unterminated quote must fail.
        assert!(parse_attribute_list(r#"NAME="unterminated\"#, 1, 16).is_err());
        assert!(parse_attribute_list(r#"NAME="unterminated"#, 1, 16).is_err());
    }

    #[test]
    fn byterange_offset_inheritance_and_overflow() {
        let m3u8 = "\
#EXTM3U
#EXT-X-VERSION:4
#EXT-X-TARGETDURATION:6
#EXTINF:2.0,
#EXT-X-BYTERANGE:100@0
big.ts
#EXTINF:2.0,
#EXT-X-BYTERANGE:200
big.ts
#EXTINF:2.0,
#EXT-X-BYTERANGE:50
big.ts
#EXTINF:2.0,
#EXT-X-BYTERANGE:40
other.ts
#EXT-X-ENDLIST
";
        let HlsPlaylist::Media(media) = parse_hls_str(m3u8, HlsLimits::default()).unwrap() else {
            panic!("expected media playlist");
        };
        assert_eq!(media.segments[0].byte_range.unwrap().offset, Some(0));
        assert_eq!(media.segments[1].byte_range.unwrap().offset, Some(100));
        assert_eq!(media.segments[2].byte_range.unwrap().offset, Some(300));
        // Different URI does not inherit from big.ts.
        assert_eq!(media.segments[3].byte_range.unwrap().offset, None);

        let overflow = format!(
            "#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:6\n#EXTINF:2.0,\n#EXT-X-BYTERANGE:10@{}\nbig.ts\n#EXTINF:2.0,\n#EXT-X-BYTERANGE:5\nbig.ts\n",
            u64::MAX
        );
        assert!(parse_hls_str(&overflow, HlsLimits::default()).is_err());
    }

    #[test]
    fn discontinuity_and_key_rotation_round_trip() {
        let m3u8 = "\u{feff}#EXTM3U\r\n\
#EXT-X-VERSION:3\r\n\
#EXT-X-TARGETDURATION:6\r\n\
#EXT-X-KEY:METHOD=AES-128,URI=\"https://example.com/k1.bin\",IV=0x0001\r\n\
#EXTINF:4.0,\r\n\
s0.ts\r\n\
#EXT-X-DISCONTINUITY\r\n\
#EXT-X-KEY:METHOD=AES-128,URI=\"https://example.com/k2.bin\",IV=0x0002\r\n\
#EXTINF:4.0,\r\n\
s1.ts\r\n\
#EXT-X-KEY:METHOD=NONE\r\n\
#EXTINF:4.0,\r\n\
s2.ts\r\n\
#EXT-X-ENDLIST\r\n";
        let pl = parse_hls_str(m3u8, HlsLimits::default()).unwrap();
        let HlsPlaylist::Media(media) = &pl else {
            panic!("expected media playlist");
        };
        assert_eq!(media.segments.len(), 3);
        assert_eq!(
            media.segments[0].key.as_ref().unwrap().uri.as_deref(),
            Some("https://example.com/k1.bin")
        );
        assert!(media.segments[1].discontinuity);
        assert_eq!(
            media.segments[1].key.as_ref().unwrap().uri.as_deref(),
            Some("https://example.com/k2.bin")
        );
        assert_eq!(media.segments[2].key.as_ref().unwrap().method, "NONE");

        let emitted = pl.to_m3u8();
        let HlsPlaylist::Media(rt) = parse_hls_str(&emitted, HlsLimits::default()).unwrap() else {
            panic!("expected media playlist");
        };
        assert_eq!(rt.segments[0].key, media.segments[0].key);
        assert!(rt.segments[1].discontinuity);
        assert_eq!(rt.segments[1].key, media.segments[1].key);
        assert_eq!(rt.segments[2].key, media.segments[2].key);
    }

    #[test]
    fn rejects_nan_inf_negative_extinf_and_handles_huge_duration() {
        for bad in ["NaN", "inf", "-inf", "-1.5"] {
            let m3u8 = format!("#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:{bad},\ns0.ts\n");
            assert!(
                parse_hls_str(&m3u8, HlsLimits::default()).is_err(),
                "expected error for EXTINF:{bad}"
            );
        }
        // Very large finite duration parses without panic.
        let huge = "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:1e20,\ns0.ts\n#EXT-X-ENDLIST\n";
        let pl = parse_hls_str(huge, HlsLimits::default()).unwrap();
        let issues = crate::validate::validate_hls_playlist(&pl);
        assert!(issues
            .iter()
            .any(|i| i.code == "HLS_SEGMENT_EXCEEDS_TARGETDURATION"));
    }

    #[test]
    fn rolling_live_packager_tracks_discontinuity_sequence() {
        let mut pk = HlsPackager::live(4, 2);
        pk.add_segment(4.0, "s0.ts").unwrap();
        pk.mark_discontinuity().add_segment(4.0, "s1.ts").unwrap();
        pk.add_segment(4.0, "s2.ts").unwrap();
        // s0 evicted (no discontinuity)
        assert_eq!(pk.playlist().media_sequence, 1);
        assert_eq!(pk.playlist().discontinuity_sequence, None);
        pk.add_segment(4.0, "s3.ts").unwrap();
        // s1 evicted (had discontinuity)
        assert_eq!(pk.playlist().media_sequence, 2);
        assert_eq!(pk.playlist().discontinuity_sequence, Some(1));
        assert_eq!(pk.playlist().segments[0].uri, "s2.ts");
    }
}
