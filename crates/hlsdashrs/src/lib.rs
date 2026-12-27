//! `hlsdashrs`: safe high-level Rust API for HLS (RFC 8216) and DASH
//! (ISO/IEC 23009-1) manifest parsing, inspection, validation, and packaging.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

pub use hlsdashrs_core::error::Format;
pub use hlsdashrs_core::*;

/// High-level summary of a parsed HLS or DASH manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub format: Format,
    pub is_master: bool,
    pub is_live: bool,
    pub variant_count: usize,
    pub segment_count: usize,
    pub total_duration: f64,
    pub target_duration: Option<f64>,
    pub resolutions: Vec<String>,
    pub codecs: Vec<String>,
    pub issues: Vec<ValidationIssue>,
}

/// Parses, summarizes, and validates an HLS or DASH manifest string using default safety limits.
pub fn inspect_manifest(input: &str) -> Result<(Manifest, Summary)> {
    let manifest = parse_manifest(input, Limits::default())?;
    let summary = summarize(&manifest);
    Ok((manifest, summary))
}

/// Parses, summarizes, and validates an HLS or DASH manifest from raw bytes using default safety limits.
pub fn inspect_manifest_bytes(bytes: &[u8]) -> Result<(Manifest, Summary)> {
    let manifest = parse_manifest_bytes(bytes, Limits::default())?;
    let summary = summarize(&manifest);
    Ok((manifest, summary))
}

/// Computes a [`Summary`] and runs validation on an already-parsed [`Manifest`].
pub fn summarize(manifest: &Manifest) -> Summary {
    let issues = manifest.validate();
    let mut resolutions = Vec::new();
    let mut codecs = Vec::new();

    match manifest {
        Manifest::Hls(HlsPlaylist::Master(m)) => {
            for v in &m.variants {
                if let Some(r) = v.resolution {
                    push_unique(&mut resolutions, r.to_string());
                }
                if let Some(c) = &v.codecs {
                    push_unique(&mut codecs, c.clone());
                }
            }
            Summary {
                format: Format::Hls,
                is_master: true,
                is_live: false,
                variant_count: m.variants.len(),
                segment_count: 0,
                total_duration: 0.0,
                target_duration: None,
                resolutions,
                codecs,
                issues,
            }
        }
        Manifest::Hls(HlsPlaylist::Media(m)) => Summary {
            format: Format::Hls,
            is_master: false,
            is_live: !m.end_list && m.playlist_type != Some(HlsPlaylistType::Vod),
            variant_count: 0,
            segment_count: m.segments.len(),
            total_duration: m.total_duration(),
            target_duration: Some(m.target_duration as f64),
            resolutions,
            codecs,
            issues,
        },
        Manifest::Dash(mpd) => {
            let mut rep_count = 0usize;
            for p in &mpd.periods {
                for aset in &p.adaptation_sets {
                    if let Some(c) = &aset.codecs {
                        push_unique(&mut codecs, c.clone());
                    }
                    for rep in &aset.representations {
                        rep_count += 1;
                        if let (Some(w), Some(h)) = (rep.width, rep.height) {
                            push_unique(&mut resolutions, format!("{w}x{h}"));
                        }
                        if let Some(c) = &rep.codecs {
                            push_unique(&mut codecs, c.clone());
                        }
                    }
                }
            }
            Summary {
                format: Format::Dash,
                is_master: false,
                is_live: mpd.is_live(),
                variant_count: rep_count,
                segment_count: mpd.total_segment_count(),
                total_duration: mpd.media_presentation_duration.unwrap_or(0.0),
                target_duration: mpd.min_buffer_time,
                resolutions,
                codecs,
                issues,
            }
        }
    }
}

fn push_unique(vec: &mut Vec<String>, val: String) {
    if !vec.iter().any(|existing| existing == &val) {
        vec.push(val);
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Serializes a [`Summary`] to compact JSON without external crates.
pub fn summary_to_json(summary: &Summary) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"format\":\"{}\",\"is_master\":{},\"is_live\":{},\"variant_count\":{},\"segment_count\":{},\"total_duration\":{:.3},\"target_duration\":",
        summary.format,
        summary.is_master,
        summary.is_live,
        summary.variant_count,
        summary.segment_count,
        summary.total_duration,
    );
    match summary.target_duration {
        Some(td) => {
            let _ = write!(out, "{td:.3}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"resolutions\":[");
    for (i, r) in summary.resolutions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\"", json_escape(r));
    }
    out.push_str("],\"codecs\":[");
    for (i, c) in summary.codecs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\"", json_escape(c));
    }
    out.push_str("],\"issues\":[");
    for (i, issue) in summary.issues.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let sev = match issue.severity {
            Severity::Warning => "warning",
            Severity::Error => "error",
        };
        let _ = write!(
            out,
            "{{\"severity\":\"{}\",\"code\":\"{}\",\"message\":\"{}\",\"line\":",
            sev,
            issue.code,
            json_escape(&issue.message),
        );
        match issue.line {
            Some(l) => {
                let _ = write!(out, "{l}");
            }
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

/// Formats an error as a compact JSON object without external crates.
pub fn error_to_json(err: &Error) -> String {
    format!(
        "{{\"error\":\"{}\",\"kind\":\"{:?}\"}}",
        json_escape(&err.message),
        err.kind
    )
}
