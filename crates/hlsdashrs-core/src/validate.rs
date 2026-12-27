//! Spec-oriented validation rules for parsed HLS playlists and DASH MPDs.

use crate::dash::{Mpd, MpdType};
use crate::hls::HlsPlaylist;

/// Validation diagnostic severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    Warning,
    Error,
}

/// A single validation issue discovered in a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
    pub line: Option<usize>,
}

/// Validates an HLS playlist against core RFC 8216 invariants.
pub fn validate_hls_playlist(playlist: &HlsPlaylist) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    match playlist {
        HlsPlaylist::Master(m) => {
            if m.variants.is_empty() && m.i_frame_variants.is_empty() {
                issues.push(ValidationIssue {
                    severity: Severity::Error,
                    code: "HLS_NO_VARIANTS",
                    message: "master playlist contains no EXT-X-STREAM-INF or EXT-X-I-FRAME-STREAM-INF entries".to_string(),
                    line: None,
                });
            }
            for v in &m.variants {
                if v.bandwidth == 0 {
                    issues.push(ValidationIssue {
                        severity: Severity::Error,
                        code: "HLS_ZERO_BANDWIDTH",
                        message: format!("variant '{}' has zero BANDWIDTH", v.uri),
                        line: Some(v.line),
                    });
                }
                if v.uri.is_empty() {
                    issues.push(ValidationIssue {
                        severity: Severity::Error,
                        code: "HLS_EMPTY_VARIANT_URI",
                        message: "variant stream is missing its URI".to_string(),
                        line: Some(v.line),
                    });
                }
                if let Some(audio_group) = &v.audio {
                    if !m.media.iter().any(|r| r.group_id == *audio_group) {
                        issues.push(ValidationIssue {
                            severity: Severity::Warning,
                            code: "HLS_MISSING_AUDIO_GROUP",
                            message: format!("variant references AUDIO group '{audio_group}' not declared in EXT-X-MEDIA"),
                            line: Some(v.line),
                        });
                    }
                }
                if let Some(sub_group) = &v.subtitles {
                    if !m.media.iter().any(|r| r.group_id == *sub_group) {
                        issues.push(ValidationIssue {
                            severity: Severity::Warning,
                            code: "HLS_MISSING_SUBTITLES_GROUP",
                            message: format!("variant references SUBTITLES group '{sub_group}' not declared in EXT-X-MEDIA"),
                            line: Some(v.line),
                        });
                    }
                }
            }
        }
        HlsPlaylist::Media(m) => {
            if m.target_duration == 0 {
                issues.push(ValidationIssue {
                    severity: Severity::Error,
                    code: "HLS_MISSING_TARGETDURATION",
                    message: "media playlist is missing a positive EXT-X-TARGETDURATION"
                        .to_string(),
                    line: None,
                });
            }
            if m.segments.is_empty() && m.trailing_parts.is_empty() {
                issues.push(ValidationIssue {
                    severity: Severity::Warning,
                    code: "HLS_NO_SEGMENTS",
                    message: "media playlist contains no segments".to_string(),
                    line: None,
                });
            }
            for seg in &m.segments {
                if m.target_duration > 0 && seg.duration.round() as u64 > m.target_duration {
                    issues.push(ValidationIssue {
                        severity: Severity::Error,
                        code: "HLS_SEGMENT_EXCEEDS_TARGETDURATION",
                        message: format!(
                            "segment '{}' rounded duration ({:.3}s) exceeds EXT-X-TARGETDURATION ({}s)",
                            seg.uri, seg.duration, m.target_duration
                        ),
                        line: Some(seg.line),
                    });
                }
                if seg.uri.is_empty() {
                    issues.push(ValidationIssue {
                        severity: Severity::Error,
                        code: "HLS_EMPTY_SEGMENT_URI",
                        message: "segment is missing its URI".to_string(),
                        line: Some(seg.line),
                    });
                }
                if seg.map.is_some() && m.version.unwrap_or(0) < 5 {
                    issues.push(ValidationIssue {
                        severity: Severity::Warning,
                        code: "HLS_MAP_LOW_VERSION",
                        message: "EXT-X-MAP typically requires EXT-X-VERSION >= 5 (7 for fMP4)"
                            .to_string(),
                        line: Some(seg.line),
                    });
                }
            }
        }
    }
    issues
}

/// Validates a DASH MPD against core ISO/IEC 23009-1 invariants.
pub fn validate_dash_mpd(mpd: &Mpd) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    if mpd.periods.is_empty() {
        issues.push(ValidationIssue {
            severity: Severity::Error,
            code: "DASH_NO_PERIODS",
            message: "MPD contains no <Period> elements".to_string(),
            line: None,
        });
        return issues;
    }
    if mpd.mpd_type == MpdType::Static && mpd.media_presentation_duration.is_none() {
        issues.push(ValidationIssue {
            severity: Severity::Warning,
            code: "DASH_STATIC_NO_DURATION",
            message: "static MPD is missing mediaPresentationDuration".to_string(),
            line: None,
        });
    }
    if mpd.mpd_type == MpdType::Dynamic && mpd.availability_start_time.is_none() {
        issues.push(ValidationIssue {
            severity: Severity::Warning,
            code: "DASH_DYNAMIC_NO_AST",
            message: "dynamic MPD is missing availabilityStartTime".to_string(),
            line: None,
        });
    }
    for (pidx, period) in mpd.periods.iter().enumerate() {
        if period.adaptation_sets.is_empty() {
            issues.push(ValidationIssue {
                severity: Severity::Warning,
                code: "DASH_EMPTY_PERIOD",
                message: format!("Period #{pidx} contains no <AdaptationSet> elements"),
                line: None,
            });
        }
        for (aidx, aset) in period.adaptation_sets.iter().enumerate() {
            if aset.representations.is_empty() {
                issues.push(ValidationIssue {
                    severity: Severity::Warning,
                    code: "DASH_EMPTY_ADAPTATION_SET",
                    message: format!(
                        "AdaptationSet #{aidx} in Period #{pidx} has no <Representation> elements"
                    ),
                    line: None,
                });
            }
            for rep in &aset.representations {
                if rep.bandwidth == 0 {
                    issues.push(ValidationIssue {
                        severity: Severity::Warning,
                        code: "DASH_ZERO_BANDWIDTH",
                        message: format!("Representation '{}' has zero bandwidth", rep.id),
                        line: None,
                    });
                }
                let has_seg_info = rep.segment_template.is_some()
                    || aset.segment_template.is_some()
                    || rep.segment_list.is_some()
                    || aset.segment_list.is_some()
                    || !rep.base_urls.is_empty()
                    || !aset.base_urls.is_empty()
                    || !period.base_urls.is_empty()
                    || !mpd.base_urls.is_empty();
                if !has_seg_info {
                    issues.push(ValidationIssue {
                        severity: Severity::Error,
                        code: "DASH_NO_SEGMENT_INFO",
                        message: format!(
                            "Representation '{}' has no SegmentTemplate, SegmentList, or BaseURL",
                            rep.id
                        ),
                        line: None,
                    });
                }
            }
        }
    }
    issues
}
