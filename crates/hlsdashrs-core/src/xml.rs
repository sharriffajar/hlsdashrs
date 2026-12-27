//! Minimal, hardened, zero-dependency XML tokenizer and bounded DOM parser
//! tailored for DASH MPD manifests.
//!
//! Security hardening:
//! - Rejects `<!DOCTYPE` and `<!ENTITY` declarations (anti-billion-laughs).
//! - Only expands the 5 predefined XML entities (`&amp;`, `&lt;`, `&gt;`,
//!   `&quot;`, `&apos;`) plus numeric character references (`&#...;`, `&#x...;`).
//! - Enforces configurable limits on input size, nesting depth, total node count,
//!   attributes per element, and expanded entity/text bytes.

use crate::error::{Error, ErrorKind, Result};

/// Hardening limits applied during XML parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlLimits {
    /// Maximum raw input size in bytes.
    pub max_input_bytes: usize,
    /// Maximum element nesting depth.
    pub max_depth: usize,
    /// Maximum total number of elements.
    pub max_nodes: usize,
    /// Maximum attributes on any single element.
    pub max_attributes: usize,
    /// Maximum length of a single decoded text or attribute value.
    pub max_value_bytes: usize,
    /// Maximum total bytes emitted while decoding entities.
    pub max_decoded_bytes: usize,
}

impl Default for XmlLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_nodes: 100_000,
            max_attributes: 256,
            max_value_bytes: 64 * 1024,
            max_decoded_bytes: 16 * 1024 * 1024,
        }
    }
}

/// An XML attribute key-value pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttr {
    /// Attribute name (including namespace prefix if present).
    pub name: String,
    /// Decoded attribute value.
    pub value: String,
}

/// A parsed XML element node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElement {
    /// Full tag name (e.g. `MPD` or `cenc:pssh`).
    pub name: String,
    /// Attributes on this element.
    pub attrs: Vec<XmlAttr>,
    /// Concatenated decoded text content directly inside this element.
    pub text: String,
    /// Child elements in document order.
    pub children: Vec<XmlElement>,
    /// 1-indexed line number where the opening tag started.
    pub line: usize,
}

impl XmlElement {
    /// Returns the local tag name without any XML namespace prefix.
    pub fn local_name(&self) -> &str {
        match self.name.rsplit_once(':') {
            Some((_, local)) => local,
            None => &self.name,
        }
    }

    /// Looks up an attribute by exact name.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.value.as_str())
    }

    /// Returns the first direct child matching `local_name`.
    pub fn child(&self, local_name: &str) -> Option<&XmlElement> {
        self.children.iter().find(|c| c.local_name() == local_name)
    }

    /// Iterates over direct children matching `local_name`.
    pub fn children_named<'a>(
        &'a self,
        local_name: &'a str,
    ) -> impl Iterator<Item = &'a XmlElement> {
        self.children
            .iter()
            .filter(move |c| c.local_name() == local_name)
    }
}

/// Escapes text for safe XML element content emission.
pub fn xml_escape_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes a value for safe double-quoted XML attribute emission.
pub fn xml_escape_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
    limits: XmlLimits,
    nodes_seen: usize,
    decoded_bytes: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str, limits: XmlLimits) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
            limits,
            nodes_seen: 0,
            decoded_bytes: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, needle: &str) -> bool {
        self.bytes[self.pos..].starts_with(needle.as_bytes())
    }

    fn advance_byte(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn advance_bytes(&mut self, n: usize) {
        for _ in 0..n {
            if self.advance_byte().is_none() {
                break;
            }
        }
    }

    fn advance_ascii_no_newline(&mut self, len: usize) {
        self.pos += len;
        self.col += len;
    }

    fn skip_ws(&mut self) {
        let bytes = self.bytes;
        let mut pos = self.pos;
        let mut line = self.line;
        let mut col = self.col;
        while pos < bytes.len() {
            match bytes[pos] {
                b' ' | b'\t' | b'\r' => {
                    pos += 1;
                    col += 1;
                }
                b'\n' => {
                    pos += 1;
                    line += 1;
                    col = 1;
                }
                _ => break,
            }
        }
        self.pos = pos;
        self.line = line;
        self.col = col;
    }

    fn err(&self, kind: ErrorKind, msg: impl Into<String>) -> Error {
        Error::at(kind, self.line, self.col, msg)
    }

    fn parse_name(&mut self) -> Result<&'a str> {
        let start = self.pos;
        let bytes = self.bytes;
        let mut pos = start;
        while pos < bytes.len() {
            let b = bytes[pos];
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':') || b >= 0x80 {
                pos += 1;
            } else {
                break;
            }
        }
        if pos == start {
            return Err(self.err(ErrorKind::Syntax, "expected XML name"));
        }
        self.advance_ascii_no_newline(pos - start);
        Ok(&self.src[start..pos])
    }

    fn skip_comment(&mut self) -> Result<()> {
        self.advance_bytes(4); // <!--
        while self.pos < self.bytes.len() {
            if self.starts_with("-->") {
                self.advance_bytes(3);
                return Ok(());
            }
            self.advance_byte();
        }
        Err(self.err(ErrorKind::Syntax, "unterminated XML comment"))
    }

    fn skip_pi(&mut self) -> Result<()> {
        self.advance_bytes(2); // <?
        while self.pos < self.bytes.len() {
            if self.starts_with("?>") {
                self.advance_bytes(2);
                return Ok(());
            }
            self.advance_byte();
        }
        Err(self.err(ErrorKind::Syntax, "unterminated XML processing instruction"))
    }

    fn parse_cdata(&mut self) -> Result<&'a str> {
        self.advance_bytes(9); // <![CDATA[
        let start = self.pos;
        while self.pos < self.bytes.len() {
            if self.starts_with("]]>") {
                let text = &self.src[start..self.pos];
                self.advance_bytes(3);
                return Ok(text);
            }
            self.advance_byte();
        }
        Err(self.err(ErrorKind::Syntax, "unterminated CDATA section"))
    }

    fn charge_decoded(&mut self, add: usize) -> Result<()> {
        self.decoded_bytes = self
            .decoded_bytes
            .checked_add(add)
            .ok_or_else(|| self.err(ErrorKind::LimitExceeded, "decoded byte counter overflow"))?;
        if self.decoded_bytes > self.limits.max_decoded_bytes {
            return Err(self.err(
                ErrorKind::LimitExceeded,
                "decoded XML content exceeds safety limit",
            ));
        }
        Ok(())
    }

    fn decode_entity(&mut self, raw: &str) -> Result<char> {
        match raw {
            "amp" => Ok('&'),
            "lt" => Ok('<'),
            "gt" => Ok('>'),
            "quot" => Ok('"'),
            "apos" => Ok('\''),
            _ if raw.starts_with("#x") || raw.starts_with("#X") => {
                let hex = &raw[2..];
                let code = u32::from_str_radix(hex, 16).map_err(|_| {
                    self.err(
                        ErrorKind::InvalidValue,
                        format!("invalid hex entity &{raw};"),
                    )
                })?;
                if code == 0 {
                    return Err(self.err(
                        ErrorKind::InvalidValue,
                        format!("null character reference &{raw}; is forbidden"),
                    ));
                }
                char::from_u32(code).ok_or_else(|| {
                    self.err(
                        ErrorKind::InvalidValue,
                        format!("invalid unicode scalar &{raw};"),
                    )
                })
            }
            _ if raw.starts_with('#') => {
                let dec = &raw[1..];
                let code = dec.parse::<u32>().map_err(|_| {
                    self.err(
                        ErrorKind::InvalidValue,
                        format!("invalid numeric entity &{raw};"),
                    )
                })?;
                if code == 0 {
                    return Err(self.err(
                        ErrorKind::InvalidValue,
                        format!("null character reference &{raw}; is forbidden"),
                    ));
                }
                char::from_u32(code).ok_or_else(|| {
                    self.err(
                        ErrorKind::InvalidValue,
                        format!("invalid unicode scalar &{raw};"),
                    )
                })
            }
            _ => Err(self.err(
                ErrorKind::Unsupported,
                format!("unsupported XML entity reference &{raw};"),
            )),
        }
    }

    fn decode_slice(&mut self, raw: &str) -> Result<String> {
        if !raw.as_bytes().contains(&b'&') {
            self.charge_decoded(raw.len())?;
            if raw.len() > self.limits.max_value_bytes {
                return Err(self.err(
                    ErrorKind::LimitExceeded,
                    "XML value exceeds max_value_bytes",
                ));
            }
            return Ok(raw.to_string());
        }

        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(amp) = rest.find('&') {
            out.push_str(&rest[..amp]);
            let after_amp = &rest[amp + 1..];
            let semi = after_amp
                .find(';')
                .ok_or_else(|| self.err(ErrorKind::Syntax, "unterminated XML entity reference"))?;
            let ent = &after_amp[..semi];
            if ent.len() > 32 {
                return Err(self.err(ErrorKind::LimitExceeded, "XML entity name too long"));
            }
            let ch = self.decode_entity(ent)?;
            out.push(ch);
            if out.len() > self.limits.max_value_bytes {
                return Err(self.err(
                    ErrorKind::LimitExceeded,
                    "XML value exceeds max_value_bytes",
                ));
            }
            rest = &after_amp[semi + 1..];
        }
        out.push_str(rest);
        self.charge_decoded(out.len())?;
        if out.len() > self.limits.max_value_bytes {
            return Err(self.err(
                ErrorKind::LimitExceeded,
                "XML value exceeds max_value_bytes",
            ));
        }
        Ok(out)
    }

    fn parse_attr_value(&mut self) -> Result<String> {
        let quote = self
            .advance_byte()
            .filter(|b| *b == b'"' || *b == b'\'')
            .ok_or_else(|| self.err(ErrorKind::Syntax, "expected quoted attribute value"))?;
        let start = self.pos;
        let bytes = self.bytes;
        let mut pos = start;
        let mut line = self.line;
        let mut col = self.col;
        while pos < bytes.len() {
            let b = bytes[pos];
            if b == quote {
                let raw = &self.src[start..pos];
                self.pos = pos + 1;
                self.line = line;
                self.col = col + 1;
                return self.decode_slice(raw);
            }
            if b == b'\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            pos += 1;
        }
        self.pos = pos;
        self.line = line;
        self.col = col;
        Err(self.err(ErrorKind::Syntax, "unterminated XML attribute value"))
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlElement> {
        if depth > self.limits.max_depth {
            return Err(self.err(ErrorKind::LimitExceeded, "XML nesting depth exceeds limit"));
        }
        self.nodes_seen += 1;
        if self.nodes_seen > self.limits.max_nodes {
            return Err(self.err(ErrorKind::LimitExceeded, "XML node count exceeds limit"));
        }

        let elem_line = self.line;
        if self.advance_byte() != Some(b'<') {
            return Err(self.err(ErrorKind::Syntax, "expected '<'"));
        }
        let name = self.parse_name()?.to_string();
        let mut attrs = Vec::new();

        loop {
            self.skip_ws();
            if self.starts_with("/>") {
                self.advance_bytes(2);
                return Ok(XmlElement {
                    name,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                    line: elem_line,
                });
            }
            if self.peek() == Some(b'>') {
                self.advance_byte();
                break;
            }
            if self.pos >= self.bytes.len() {
                return Err(self.err(ErrorKind::Syntax, format!("unclosed start tag <{name}>")));
            }
            if attrs.len() >= self.limits.max_attributes {
                return Err(self.err(
                    ErrorKind::LimitExceeded,
                    "XML element attribute count exceeds limit",
                ));
            }
            let attr_name = self.parse_name()?.to_string();
            self.skip_ws();
            if self.advance_byte() != Some(b'=') {
                return Err(self.err(
                    ErrorKind::Syntax,
                    format!("expected '=' after attribute '{attr_name}'"),
                ));
            }
            self.skip_ws();
            let value = self.parse_attr_value()?;
            attrs.push(XmlAttr {
                name: attr_name,
                value,
            });
        }

        let mut text = String::new();
        let mut children = Vec::new();

        loop {
            if self.pos >= self.bytes.len() {
                return Err(self.err(ErrorKind::Syntax, format!("unclosed element <{name}>")));
            }
            if self.starts_with("</") {
                self.advance_bytes(2);
                let close_name = self.parse_name()?;
                self.skip_ws();
                if self.advance_byte() != Some(b'>') {
                    return Err(self.err(
                        ErrorKind::Syntax,
                        format!("expected '>' in closing tag </{close_name}>"),
                    ));
                }
                if close_name != name {
                    return Err(self.err(
                        ErrorKind::Syntax,
                        format!("mismatched closing tag: expected </{name}>, got </{close_name}>"),
                    ));
                }
                return Ok(XmlElement {
                    name,
                    attrs,
                    text,
                    children,
                    line: elem_line,
                });
            }
            if self.starts_with("<!--") {
                self.skip_comment()?;
                continue;
            }
            if self.starts_with("<![CDATA[") {
                let cdata = self.parse_cdata()?;
                self.charge_decoded(cdata.len())?;
                if text.len().saturating_add(cdata.len()) <= self.limits.max_value_bytes {
                    text.push_str(cdata);
                } else {
                    return Err(self.err(
                        ErrorKind::LimitExceeded,
                        "element text content exceeds max_value_bytes",
                    ));
                }
                continue;
            }
            if self.starts_with("<?") {
                self.skip_pi()?;
                continue;
            }
            if self.starts_with("<!") {
                return Err(self.err(
                    ErrorKind::Unsupported,
                    "XML DTD/ENTITY declarations are forbidden",
                ));
            }
            if self.peek() == Some(b'<') {
                let child = self.parse_element(depth + 1)?;
                children.push(child);
                continue;
            }

            let start = self.pos;
            let bytes = self.bytes;
            let mut pos = start;
            let mut line = self.line;
            let mut col = self.col;
            let mut only_ws = true;
            while pos < bytes.len() {
                let b = bytes[pos];
                if b == b'<' {
                    break;
                }
                if b == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    if !matches!(b, b' ' | b'\t' | b'\r') {
                        only_ws = false;
                    }
                    col += 1;
                }
                pos += 1;
            }
            self.pos = pos;
            self.line = line;
            self.col = col;
            if only_ws {
                continue;
            }
            let raw = &self.src[start..pos];
            let decoded = self.decode_slice(raw)?;
            if !decoded.trim().is_empty() {
                if text.len().saturating_add(decoded.len()) > self.limits.max_value_bytes {
                    return Err(self.err(
                        ErrorKind::LimitExceeded,
                        "element text content exceeds max_value_bytes",
                    ));
                }
                text.push_str(&decoded);
            }
        }
    }

    fn parse_document(&mut self) -> Result<XmlElement> {
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err(self.err(ErrorKind::Syntax, "XML document has no root element"));
            }
            if self.starts_with("<?") {
                self.skip_pi()?;
            } else if self.starts_with("<!--") {
                self.skip_comment()?;
            } else if self.starts_with("<!") {
                return Err(self.err(
                    ErrorKind::Unsupported,
                    "XML DTD/ENTITY declarations are forbidden",
                ));
            } else if self.peek() == Some(b'<') {
                break;
            } else {
                return Err(self.err(ErrorKind::Syntax, "unexpected content before root element"));
            }
        }

        let root = self.parse_element(0)?;
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                break;
            }
            if self.starts_with("<!--") {
                self.skip_comment()?;
            } else if self.starts_with("<?") {
                self.skip_pi()?;
            } else {
                return Err(self.err(
                    ErrorKind::Syntax,
                    "unexpected trailing content after root element",
                ));
            }
        }
        Ok(root)
    }
}

/// Parses an XML document string into a bounded DOM root element.
pub fn parse_xml(input: &str, limits: XmlLimits) -> Result<XmlElement> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    if trimmed.len() > limits.max_input_bytes {
        return Err(Error::new(
            ErrorKind::LimitExceeded,
            format!(
                "XML input size {} exceeds limit {}",
                trimmed.len(),
                limits.max_input_bytes
            ),
        ));
    }
    let mut parser = Parser::new(trimmed, limits);
    parser.parse_document()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_billion_laughs_doctype() {
        let bomb = r#"<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
]>
<MPD>&lol2;</MPD>"#;
        let err = parse_xml(bomb, XmlLimits::default()).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported);
    }

    #[test]
    fn enforces_depth_limit() {
        let mut s = String::new();
        for _ in 0..80 {
            s.push_str("<a>");
        }
        for _ in 0..80 {
            s.push_str("</a>");
        }
        let err = parse_xml(&s, XmlLimits::default()).unwrap_err();
        assert_eq!(err.kind, ErrorKind::LimitExceeded);
    }

    #[test]
    fn decodes_standard_entities_and_cdata() {
        let doc =
            r#"<MPD note="a&amp;b &quot;c&quot;">hello &lt;world&gt;<![CDATA[ & raw]]></MPD>"#;
        let root = parse_xml(doc, XmlLimits::default()).unwrap();
        assert_eq!(root.attr("note"), Some("a&b \"c\""));
        assert_eq!(root.text, "hello <world> & raw");
    }

    #[test]
    fn decodes_numeric_char_refs_and_skips_comments() {
        let doc = r#"<!-- header --><MPD a="&#x27;&#60;ok&#x3e;"><!-- mid -->hi&#x20;&#33;</MPD><!-- tail -->"#;
        let root = parse_xml(doc, XmlLimits::default()).unwrap();
        assert_eq!(root.attr("a"), Some("'<ok>"));
        assert_eq!(root.text, "hi !");
    }

    #[test]
    fn rejects_null_and_surrogate_char_refs() {
        for bad in [
            "<MPD>&#0;</MPD>",
            "<MPD>&#x0;</MPD>",
            "<MPD>&#xD800;</MPD>",
            "<MPD>&#x110000;</MPD>",
        ] {
            let err = parse_xml(bad, XmlLimits::default()).unwrap_err();
            assert_eq!(
                err.kind,
                ErrorKind::InvalidValue,
                "expected error for {bad}"
            );
        }
    }
}
