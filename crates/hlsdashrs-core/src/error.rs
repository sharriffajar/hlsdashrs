//! Error types and manifest format identifiers.

use std::fmt;

/// Detected or requested streaming manifest format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// HTTP Live Streaming (RFC 8216) M3U8 playlist.
    Hls,
    /// Dynamic Adaptive Streaming over HTTP (ISO/IEC 23009-1) MPD manifest.
    Dash,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Format::Hls => f.write_str("HLS"),
            Format::Dash => f.write_str("DASH"),
        }
    }
}

/// Errors produced when parsing, validating, or packaging HLS/DASH manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Error kind category.
    pub kind: ErrorKind,
    /// Human-readable description.
    pub message: String,
    /// 1-indexed line number where the error occurred, if known.
    pub line: Option<usize>,
    /// 1-indexed column number where the error occurred, if known.
    pub column: Option<usize>,
}

/// High-level error classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Input was not valid UTF-8.
    InvalidUtf8,
    /// Input exceeded a configured safety limit.
    LimitExceeded,
    /// Manifest format could not be determined.
    UnknownFormat,
    /// Malformed syntax (HLS tag, attribute list, XML token, or URL template).
    Syntax,
    /// Invalid or out-of-range attribute or tag value.
    InvalidValue,
    /// Required header, tag, or element is missing.
    MissingField,
    /// Unsupported construct (for example, XML DTD entity expansion).
    Unsupported,
    /// Packager state error.
    Packager,
}

impl Error {
    /// Creates a new error without line/column context.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            line: None,
            column: None,
        }
    }

    /// Creates a new error anchored at a 1-indexed line number.
    pub fn at_line(kind: ErrorKind, line: usize, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            line: Some(line),
            column: None,
        }
    }

    /// Creates a new error anchored at a 1-indexed line and column.
    pub fn at(kind: ErrorKind, line: usize, column: usize, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            line: Some(line),
            column: Some(column),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line, self.column) {
            (Some(line), Some(col)) => {
                write!(f, "{}:{} {:?}: {}", line, col, self.kind, self.message)
            }
            (Some(line), None) => write!(f, "line {} {:?}: {}", line, self.kind, self.message),
            _ => write!(f, "{:?}: {}", self.kind, self.message),
        }
    }
}

impl std::error::Error for Error {}

/// Convenience result alias for `hlsdashrs-core`.
pub type Result<T> = std::result::Result<T, Error>;
