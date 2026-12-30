//! Strict, bounded, zero-allocation decoders for URL-safe Base64 and JWT JSON headers.

/// Decodes a single URL-safe Base64 byte (`A-Z`, `a-z`, `0-9`, `-`, `_`).
#[inline]
pub(crate) fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Validates that `input` is well-formed canonical URL-safe Base64 (no padding).
pub(crate) fn is_valid_b64url_unpadded(input: &[u8]) -> bool {
    let rem = input.len() % 4;
    if input.is_empty() || rem == 1 {
        return false;
    }
    if !input.iter().all(|&b| b64url_val(b).is_some()) {
        return false;
    }
    match rem {
        2 => b64url_val(input[input.len() - 1]).is_some_and(|v| v & 0x0F == 0),
        3 => b64url_val(input[input.len() - 1]).is_some_and(|v| v & 0x03 == 0),
        _ => true,
    }
}

/// Decodes URL-safe Base64 (with optional trailing `=` padding when `allow_pad` is true)
/// into `out`, returning the decoded byte length or `None` on malformed input or overflow.
pub(crate) fn decode_b64url(input: &[u8], allow_pad: bool, out: &mut [u8]) -> Option<usize> {
    let trimmed = if allow_pad {
        let mut end = input.len();
        let mut pads = 0usize;
        while end > 0 && input[end - 1] == b'=' && pads < 2 {
            end -= 1;
            pads += 1;
        }
        if pads > 0 && input.len() % 4 != 0 {
            return None;
        }
        &input[..end]
    } else {
        input
    };

    if trimmed.is_empty() || trimmed.len() % 4 == 1 {
        return None;
    }

    let mut di = 0usize;
    let mut chunks = trimmed.chunks_exact(4);
    for chunk in &mut chunks {
        let v0 = u32::from(b64url_val(chunk[0])?);
        let v1 = u32::from(b64url_val(chunk[1])?);
        let v2 = u32::from(b64url_val(chunk[2])?);
        let v3 = u32::from(b64url_val(chunk[3])?);
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        if di + 3 > out.len() {
            return None;
        }
        out[di] = ((triple >> 16) & 0xFF) as u8;
        out[di + 1] = ((triple >> 8) & 0xFF) as u8;
        out[di + 2] = (triple & 0xFF) as u8;
        di += 3;
    }

    let rem = chunks.remainder();
    match rem.len() {
        0 => Some(di),
        2 => {
            let v0 = u32::from(b64url_val(rem[0])?);
            let v1 = u32::from(b64url_val(rem[1])?);
            if (v1 & 0x0F) != 0 || di + 1 > out.len() {
                return None;
            }
            out[di] = (((v0 << 6) | v1) >> 4) as u8;
            Some(di + 1)
        }
        3 => {
            let v0 = u32::from(b64url_val(rem[0])?);
            let v1 = u32::from(b64url_val(rem[1])?);
            let v2 = u32::from(b64url_val(rem[2])?);
            if (v2 & 0x03) != 0 || di + 2 > out.len() {
                return None;
            }
            let triple = (v0 << 12) | (v1 << 6) | v2;
            out[di] = ((triple >> 10) & 0xFF) as u8;
            out[di + 1] = ((triple >> 2) & 0xFF) as u8;
            Some(di + 2)
        }
        _ => None,
    }
}

/// Validates that `bytes` is a well-formed JSON object containing a top-level
/// `"alg"` string key with a non-empty string value. Runs in strict `O(len)`
/// time with bounded nesting depth (`<= 4`).
pub(crate) fn json_header_has_alg(bytes: &[u8]) -> bool {
    let mut p = JsonParser { bytes, pos: 0 };
    p.skip_ws();
    if p.next_byte() != Some(b'{') {
        return false;
    }
    let mut has_alg = false;
    p.skip_ws();
    if p.peek() == Some(b'}') {
        return false;
    }
    loop {
        p.skip_ws();
        let Some(key_span) = p.parse_string_span() else {
            return false;
        };
        let is_alg = key_span == b"alg";
        p.skip_ws();
        if p.next_byte() != Some(b':') {
            return false;
        }
        p.skip_ws();
        if is_alg {
            let Some(val_span) = p.parse_string_span() else {
                return false;
            };
            if val_span.is_empty() {
                return false;
            }
            has_alg = true;
        } else if !p.parse_value(1) {
            return false;
        }
        p.skip_ws();
        match p.next_byte() {
            Some(b',') => continue,
            Some(b'}') => break,
            _ => return false,
        }
    }
    p.skip_ws();
    has_alg && p.pos == p.bytes.len()
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_string_span(&mut self) -> Option<&'a [u8]> {
        if self.next_byte() != Some(b'"') {
            return None;
        }
        let start = self.pos;
        while let Some(b) = self.next_byte() {
            match b {
                b'"' => return Some(&self.bytes[start..self.pos - 1]),
                b'\\' => {
                    let esc = self.next_byte()?;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            for _ in 0..4 {
                                if !self.next_byte()?.is_ascii_hexdigit() {
                                    return None;
                                }
                            }
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1F => return None,
                _ => {}
            }
        }
        None
    }

    fn parse_value(&mut self, depth: u8) -> bool {
        if depth > 4 {
            return false;
        }
        match self.peek() {
            Some(b'"') => self.parse_string_span().is_some(),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b't') => self.consume_lit(b"true"),
            Some(b'f') => self.consume_lit(b"false"),
            Some(b'n') => self.consume_lit(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => false,
        }
    }

    fn consume_lit(&mut self, lit: &[u8]) -> bool {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_number(&mut self) -> bool {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return false,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return false;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return false;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        true
    }

    fn parse_object(&mut self, depth: u8) -> bool {
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return true;
        }
        loop {
            self.skip_ws();
            if self.parse_string_span().is_none() {
                return false;
            }
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return false;
            }
            self.skip_ws();
            if !self.parse_value(depth) {
                return false;
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => return true,
                _ => return false,
            }
        }
    }

    fn parse_array(&mut self, depth: u8) -> bool {
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return true;
        }
        loop {
            self.skip_ws();
            if !self.parse_value(depth) {
                return false;
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => return true,
                _ => return false,
            }
        }
    }
}
