//! Writing CSV records.
//!
//! Owns: `Writer`. Never absorbs: reading, which is `reader.rs`.
//!
//! The properties it keeps, tested in `tests.rs`: with the formula guard
//! off, a record written by `Writer::record` is read back by `Reader` as
//! the same fields; a field that contains the delimiter, a `"`, CR or LF, or starts with U+FEFF,
//! is enclosed in double quotes, with each `"` doubled; with the formula
//! guard on, a field that starts with `=`, `+`, `-`, `@`, tab, CR or LF is
//! prefixed with a `'`, which the reader then sees as part of the field,
//! so a spreadsheet shows it as text and not as a formula. The guard looks
//! at the start of each field as this writer's delimiter splits them: a
//! spreadsheet that splits on another character, such as `;`, may find a
//! formula inside a field.

/// Writes CSV records (RFC 4180 section 2), one record at a time.
#[derive(Clone, Copy, Debug)]
pub struct Writer {
    delimiter: u8,
    /// Prefix a field that starts with `=`, `+`, `-`, `@`, tab or CR with
    /// a `'`, so a spreadsheet does not evaluate it as a formula.
    guard_formulas: bool,
}

impl Writer {
    /// A writer with the given delimiter (usually `b','`). The delimiter
    /// must be an ASCII byte and not `"`, `\r` or `\n`; anything else
    /// panics.
    pub fn new(delimiter: u8) -> Writer {
        crate::check_delimiter(delimiter);
        Writer { delimiter, guard_formulas: false }
    }

    /// Turn the spreadsheet formula guard on or off. When on, a field
    /// whose first character is `=`, `+`, `-`, `@`, tab, CR or LF is prefixed
    /// with a `'`, which a spreadsheet reads as text rather than a formula.
    pub fn with_formula_guard(mut self, on: bool) -> Writer {
        self.guard_formulas = on;
        self
    }

    /// One record as CSV text, fields in order, with a CRLF at the end.
    /// A record has at least one field (RFC 4180 section 2), so an empty
    /// field list panics: write `&[""]` for one empty field, which is
    /// written `""` so that no reader takes the line for a blank one.
    pub fn record(&self, fields: &[&str]) -> String {
        assert!(!fields.is_empty(), "a record has at least one field");
        let mut out = String::new();
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                out.push(self.delimiter as char);
            }
            self.write_field(&mut out, field);
        }
        if out.is_empty() {
            out.push_str("\"\"");
        }
        out.push_str("\r\n");
        out
    }

    fn write_field(&self, out: &mut String, field: &str) {
        let guarded;
        let field: &str = if self.guard_formulas && starts_formula(field) {
            guarded = format!("'{field}");
            &guarded
        } else {
            field
        };
        let delimiter = self.delimiter as char;
        // A leading U+FEFF unquoted at the start of a file would be read as
        // a byte order mark and dropped.
        let needs_quotes = field.starts_with('\u{feff}') ||
            field.contains(delimiter) || field.contains('"') || field.contains('\r') || field.contains('\n');
        if needs_quotes {
            out.push('"');
            for c in field.chars() {
                if c == '"' {
                    out.push('"');
                }
                out.push(c);
            }
            out.push('"');
        } else {
            out.push_str(field);
        }
    }
}

/// Does `field` start with a character a spreadsheet evaluates as a formula?
fn starts_formula(field: &str) -> bool {
    matches!(field.chars().next(), Some('=' | '+' | '-' | '@' | '\t' | '\r' | '\n'))
}
