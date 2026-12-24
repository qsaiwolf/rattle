//! The properties the crate doc claims, checked here until they are
//! contracts: the examples of RFC 4180 section 2, every split of the
//! input, round trips, the limits and the malformed input.

use crate::{ColumnError, Error, ErrorKind, Limits, Reader, Record, Writer};

/// A generous limit set for tests that are not about limits.
fn loose() -> Limits {
    Limits::new(1 << 20, 1 << 10, 1 << 10)
}

/// Build expected records from string slices.
fn recs(records: &[&[&str]]) -> Vec<Record> {
    records.iter().map(|r| r.iter().map(|s| s.to_string()).collect()).collect()
}

/// Feed `input` to a reader in one piece and collect the records.
fn read_all(input: &[u8], delimiter: u8, limits: Limits) -> Result<Vec<Record>, Error> {
    let mut reader = Reader::new(delimiter, limits);
    let mut records = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (used, record) = reader.feed(rest)?;
        rest = &rest[used..];
        if let Some(record) = record {
            records.push(record);
        }
    }
    if let Some(record) = reader.finish()? {
        records.push(record);
    }
    Ok(records)
}

/// Feed `input` to a reader in two pieces, split at `cut`.
fn read_split(input: &[u8], cut: usize, delimiter: u8, limits: Limits) -> Result<Vec<Record>, Error> {
    let mut reader = Reader::new(delimiter, limits);
    let mut records = Vec::new();
    for chunk in [&input[..cut], &input[cut..]] {
        let mut rest = chunk;
        while !rest.is_empty() {
            let (used, record) = reader.feed(rest)?;
            rest = &rest[used..];
            if let Some(record) = record {
                records.push(record);
            }
        }
    }
    if let Some(record) = reader.finish()? {
        records.push(record);
    }
    Ok(records)
}

/// Feed `input` to a reader one byte at a time.
fn read_by_byte(input: &[u8], delimiter: u8, limits: Limits) -> Result<Vec<Record>, Error> {
    let mut reader = Reader::new(delimiter, limits);
    let mut records = Vec::new();
    for &byte in input {
        let mut rest = std::slice::from_ref(&byte);
        while !rest.is_empty() {
            let (used, record) = reader.feed(rest)?;
            rest = &rest[used..];
            if let Some(record) = record {
                records.push(record);
            }
        }
    }
    if let Some(record) = reader.finish()? {
        records.push(record);
    }
    Ok(records)
}

#[test]
fn the_rfc_4180_section_2_examples_are_read() {
    let limits = loose();
    // "Each record is located on a separate line, delimited by a line break
    // (CRLF)." aaa,bbb,ccc CRLF zzz,yyy,xxx CRLF
    assert_eq!(
        read_all(b"aaa,bbb,ccc\r\nzzz,yyy,xxx\r\n", b',', limits).unwrap(),
        recs(&[&["aaa", "bbb", "ccc"], &["zzz", "yyy", "xxx"]])
    );
    // "Each field may or may not be enclosed in double quotes."
    // "aaa","bbb","ccc" CRLF zzz,yyy,xxx CRLF
    assert_eq!(
        read_all(b"\"aaa\",\"bbb\",\"ccc\"\r\nzzz,yyy,xxx\r\n", b',', limits).unwrap(),
        recs(&[&["aaa", "bbb", "ccc"], &["zzz", "yyy", "xxx"]])
    );
    // "Fields containing line breaks (CRLF), double quotes, and commas
    // should be enclosed in double-quotes." "aaa","b""bb","ccc" CRLF
    assert_eq!(
        read_all(b"\"aaa\",\"b\"\"bb\",\"ccc\"\r\nzzz,yyy,xxx\r\n", b',', limits).unwrap(),
        recs(&[&["aaa", "b\"bb", "ccc"], &["zzz", "yyy", "xxx"]])
    );
    // A line break inside a quoted field is field content.
    assert_eq!(
        read_all(b"\"aaa\r\nbbb\",ccc\r\n", b',', limits).unwrap(),
        recs(&[&["aaa\r\nbbb", "ccc"]])
    );
    // LF is accepted as a line break too.
    assert_eq!(
        read_all(b"aaa,bbb,ccc\nzzz,yyy,xxx\n", b',', limits).unwrap(),
        recs(&[&["aaa", "bbb", "ccc"], &["zzz", "yyy", "xxx"]])
    );
}

#[test]
fn the_records_are_the_same_in_every_split_and_a_byte_at_a_time() {
    let input = b"aaa,bbb,ccc\r\n\"a,b\",\"b\"\"bb\",\"line1\r\nline2\"\r\nzzz,yyy,xxx\nlast,record";
    let limits = loose();
    let expected = read_all(input, b',', limits).unwrap();
    assert_eq!(expected.len(), 4, "the whole input reads as four records");
    for cut in 0..=input.len() {
        let got = read_split(input, cut, b',', limits).unwrap();
        assert_eq!(got, expected, "split at {cut}");
    }
    assert_eq!(read_by_byte(input, b',', limits).unwrap(), expected, "a byte at a time");
}

#[test]
fn every_split_of_each_rfc_example_is_the_same() {
    let limits = loose();
    let inputs: [&[u8]; 4] = [
        b"aaa,bbb,ccc\r\nzzz,yyy,xxx\r\n",
        b"\"aaa\",\"bbb\",\"ccc\"\r\nzzz,yyy,xxx\r\n",
        b"\"aaa\",\"b\"\"bb\",\"ccc\"\r\nzzz,yyy,xxx\r\n",
        b"\"aaa\r\nbbb\",ccc\r\n",
    ];
    for input in inputs {
        let expected = read_all(input, b',', limits).unwrap();
        for cut in 0..=input.len() {
            assert_eq!(read_split(input, cut, b',', limits).unwrap(), expected, "split at {cut} of {input:?}");
        }
        assert_eq!(read_by_byte(input, b',', limits).unwrap(), expected, "a byte at a time of {input:?}");
    }
}

#[test]
fn empty_lines_are_records_with_one_empty_field() {
    let limits = loose();
    assert_eq!(read_all(b"", b',', limits).unwrap(), Vec::<Record>::new());
    assert_eq!(read_all(b"\r\n", b',', limits).unwrap(), recs(&[&[""]]));
    assert_eq!(read_all(b"\n", b',', limits).unwrap(), recs(&[&[""]]));
    assert_eq!(read_all(b"a\r\n\r\nb\r\n", b',', limits).unwrap(), recs(&[&["a"], &[""], &["b"]]));
}

#[test]
fn empty_fields_around_delimiters_are_kept() {
    let limits = loose();
    assert_eq!(read_all(b",a,", b',', limits).unwrap(), recs(&[&["", "a", ""]]));
    assert_eq!(read_all(b",,", b',', limits).unwrap(), recs(&[&["", "", ""]]));
    assert_eq!(read_all(b"\"\",\"\"", b',', limits).unwrap(), recs(&[&["", ""]]));
    // A record with no trailing line break is completed by finish.
    assert_eq!(read_all(b"a,b,c", b',', limits).unwrap(), recs(&[&["a", "b", "c"]]));
    assert_eq!(read_all(b"a,", b',', limits).unwrap(), recs(&[&["a", ""]]));
}

#[test]
fn a_bare_cr_ends_a_record_too() {
    let limits = loose();
    assert_eq!(read_all(b"a,b\rc,d\r", b',', limits).unwrap(), recs(&[&["a", "b"], &["c", "d"]]));
    // A CR at the end of one feed and an LF at the start of the next is
    // one CRLF, not two line breaks.
    let mut reader = Reader::new(b',', limits);
    let (used, record) = reader.feed(b"a,b\r").unwrap();
    assert_eq!(used, 4);
    assert_eq!(record, Some(recs(&[&["a", "b"]]).remove(0)));
    // The remaining LF completes the CRLF and is consumed silently; then
    // the next record is read and returned.
    let (used, record) = reader.feed(b"\nc,d\r\n").unwrap();
    assert_eq!(used, 5);
    assert_eq!(record, Some(recs(&[&["c", "d"]]).remove(0)));
    // The trailing LF of the last CRLF is consumed silently.
    let (used, record) = reader.feed(b"\n").unwrap();
    assert_eq!((used, record), (1, None));
    assert_eq!(reader.finish().unwrap(), None);
}

#[test]
fn a_quote_in_an_unquoted_field_is_refused_with_its_line() {
    let limits = loose();
    let err = read_all(b"ok,fine\r\nbad\"quote,x\r\n", b',', limits).unwrap_err();
    assert_eq!(err.kind, ErrorKind::QuoteInUnquoted);
    assert_eq!(err.line, 2, "the bad quote is on the second line");
    // The same error however the input is split.
    for cut in 0..=b"ok,fine\r\nbad\"quote,x\r\n".len() {
        let err = read_split(b"ok,fine\r\nbad\"quote,x\r\n", cut, b',', limits).unwrap_err();
        assert_eq!((err.kind, err.line), (ErrorKind::QuoteInUnquoted, 2), "split at {cut}");
    }
}

#[test]
fn bytes_after_a_closing_quote_are_refused_with_their_line() {
    let limits = loose();
    let err = read_all(b"\"a\"b,c\r\n", b',', limits).unwrap_err();
    assert_eq!(err.kind, ErrorKind::AfterQuote);
    assert_eq!(err.line, 1);
    let err = read_all(b"ok\r\n\"a\" x\r\n", b',', limits).unwrap_err();
    assert_eq!(err.kind, ErrorKind::AfterQuote);
    assert_eq!(err.line, 2);
}

#[test]
fn a_quoted_field_left_open_at_the_end_is_refused() {
    let limits = loose();
    let err = read_all(b"a,\"unterminated", b',', limits).unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnterminatedQuote);
    assert_eq!(err.line, 1);
    // A quote seen inside a quoted field at the end of the input is the
    // closing quote, not an error: the field is complete.
    assert_eq!(read_all(b"\"a\"\"\"", b',', limits).unwrap(), recs(&[&["a\""]]));
}

#[test]
fn a_field_over_its_limit_is_refused_before_it_is_held() {
    let limits = Limits::new(4, 10, 10);
    let err = read_all(b"1234,12345\r\n", b',', limits).unwrap_err();
    assert_eq!(err.kind, ErrorKind::FieldTooLarge);
    assert_eq!(err.line, 1);
    // A field of exactly the limit is accepted.
    assert_eq!(read_all(b"1234\r\n", b',', limits).unwrap(), recs(&[&["1234"]]));
    // The limit applies inside quotes too.
    let err = read_all(b"\"12345\"\r\n", b',', limits).unwrap_err();
    assert_eq!(err.kind, ErrorKind::FieldTooLarge);
}

#[test]
fn a_record_over_its_field_limit_is_refused() {
    let limits = Limits::new(100, 2, 10);
    let err = read_all(b"a,b,c\r\n", b',', limits).unwrap_err();
    assert_eq!(err.kind, ErrorKind::TooManyFields);
    assert_eq!(err.line, 1);
    assert_eq!(read_all(b"a,b\r\n", b',', limits).unwrap(), recs(&[&["a", "b"]]));
}

#[test]
fn too_many_records_are_refused() {
    let limits = Limits::new(100, 10, 2);
    let err = read_all(b"a\r\nb\r\nc\r\n", b',', limits).unwrap_err();
    assert_eq!(err.kind, ErrorKind::TooManyRecords);
    assert_eq!(err.line, 3);
    assert_eq!(read_all(b"a\r\nb\r\n", b',', limits).unwrap(), recs(&[&["a"], &["b"]]));
}

#[test]
fn a_field_that_is_not_utf8_is_refused() {
    let limits = loose();
    let err = read_all(b"a,\xff\xfe\r\n", b',', limits).unwrap_err();
    assert_eq!(err.kind, ErrorKind::NotUtf8);
    assert_eq!(err.line, 1);
}

/// Read all of `input` with its first record as the names.
fn read_named(input: &[u8]) -> (Reader, Vec<Record>) {
    let mut reader = Reader::new(b',', loose()).with_header();
    let mut records = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (used, record) = reader.feed(rest).unwrap();
        rest = &rest[used..];
        records.extend(record);
    }
    records.extend(reader.finish().unwrap());
    (reader, records)
}

/// The fields of `record` under `names`, `None` where the record has none.
fn named<'a>(reader: &Reader, record: &'a Record, names: &[&str]) -> Vec<Option<&'a str>> {
    names.iter().map(|name| record.get(reader.column(name).unwrap()).map(String::as_str)).collect()
}

#[test]
fn a_column_is_found_by_its_name_wherever_it_moves() {
    for input in [&b"name,city\r\nAda,London\r\n"[..], b"city,name\r\nLondon,Ada\r\n"] {
        let (reader, records) = read_named(input);
        assert_eq!(records.len(), 1, "the header row is not returned as a record");
        assert_eq!(named(&reader, &records[0], &["name", "city"]), [Some("Ada"), Some("London")]);
    }
}

#[test]
fn a_name_that_is_not_there_is_an_error_that_says_which() {
    let (reader, _) = read_named(b"name,city\n");
    assert_eq!(reader.column("note"), Err(ColumnError::Missing("note".to_string())));
}

#[test]
fn names_are_compared_exactly() {
    let (reader, _) = read_named(b"Name, city \n");
    assert_eq!(reader.column("Name"), Ok(0));
    assert_eq!(reader.column(" city "), Ok(1));
    for near in ["name", "city", "Name "] {
        assert_eq!(reader.column(near), Err(ColumnError::Missing(near.to_string())));
    }
}

#[test]
fn a_repeated_name_is_an_error_only_when_it_is_asked_for() {
    let (reader, records) = read_named(b"id,x,,x,\n1,2,3,4,5\n");
    assert_eq!(reader.column("x"), Err(ColumnError::Repeated("x".to_string())));
    assert_eq!(reader.column(""), Err(ColumnError::Repeated(String::new())));
    assert_eq!(named(&reader, &records[0], &["id"]), [Some("1")]);
}

#[test]
fn a_short_row_lacks_the_field_and_a_long_row_keeps_the_rest() {
    let (reader, records) = read_named(b"a,b,c\n1\n1,,3,4\n");
    assert_eq!(named(&reader, &records[0], &["a", "b", "c"]), [Some("1"), None, None]);
    assert_eq!(named(&reader, &records[1], &["a", "b", "c"]), [Some("1"), Some(""), Some("3")]);
    assert_eq!(records[1], ["1", "", "3", "4"], "the field without a name is still in the record");
}

#[test]
fn an_empty_file_has_no_names() {
    for input in [&b""[..], b"\xef\xbb\xbf"] {
        let (reader, records) = read_named(input);
        assert_eq!(records, Vec::<Record>::new());
        assert_eq!(reader.header(), None);
        assert_eq!(reader.column("name"), Err(ColumnError::NoHeader));
    }
}

#[test]
fn there_are_no_names_before_the_first_record_ends_or_without_with_header() {
    let mut reader = Reader::new(b',', loose()).with_header();
    reader.feed(b"name").unwrap();
    assert_eq!(reader.column("name"), Err(ColumnError::NoHeader));
    reader.finish().unwrap();
    assert_eq!(reader.column("name"), Ok(0), "a file of names alone, with no line break");
    let mut plain = Reader::new(b',', loose());
    plain.feed(b"name\n").unwrap();
    assert_eq!(plain.column("name"), Err(ColumnError::NoHeader));
}

#[test]
fn a_byte_order_mark_is_not_part_of_the_first_name() {
    let (reader, _) = read_named(b"\xef\xbb\xbfname,city\n");
    assert_eq!(reader.column("name"), Ok(0));
}

#[test]
fn the_header_row_counts_toward_the_record_limit() {
    let limits = Limits::new(100, 10, 2);
    let mut reader = Reader::new(b',', limits).with_header();
    // The header is record 1, "a,b" is record 2.
    let mut rest: &[u8] = b"h1,h2\r\na,b\r\n";
    let mut records = Vec::new();
    while !rest.is_empty() {
        let (used, record) = reader.feed(rest).unwrap();
        rest = &rest[used..];
        if let Some(record) = record {
            records.push(record);
        }
    }
    assert_eq!(records, recs(&[&["a", "b"]]));
    assert_eq!(reader.header(), Some(&["h1".to_string(), "h2".to_string()][..]));
    // "c,d" would be record 3: refused.
    let err = reader.feed(b"c,d\r\n").unwrap_err();
    assert_eq!(err.kind, ErrorKind::TooManyRecords);
}

#[test]
fn a_configurable_delimiter_is_used() {
    let limits = loose();
    assert_eq!(read_all(b"a;b;c\r\n", b';', limits).unwrap(), recs(&[&["a", "b", "c"]]));
    assert_eq!(read_all(b"a\tb\tc\r\n", b'\t', limits).unwrap(), recs(&[&["a", "b", "c"]]));
    assert_eq!(read_all(b"a|b|c\r\n", b'|', limits).unwrap(), recs(&[&["a", "b", "c"]]));
    // A comma is now ordinary field content.
    assert_eq!(read_all(b"a,b;c\r\n", b';', limits).unwrap(), recs(&[&["a,b", "c"]]));
}

#[test]
fn a_record_written_is_read_back_as_the_same_fields() {
    let limits = loose();
    let writer = Writer::new(b',');
    let records: Vec<Vec<&str>> = vec![
        vec!["aaa", "bbb", "ccc"],
        vec!["a,b", "b\"bb", "line1\r\nline2"],
        vec!["", "plain", "with,comma", "with\"quote"],
        vec!["unicode: é中🙂", "tab\there"],
    ];
    let mut input = String::new();
    for record in &records {
        input.push_str(&writer.record(record));
    }
    let read = read_all(input.as_bytes(), b',', limits).unwrap();
    let expected: Vec<Record> = records.iter().map(|r| r.iter().map(|s| s.to_string()).collect()).collect();
    assert_eq!(read, expected);
    // Every split of the written text reads the same.
    let bytes = input.as_bytes();
    for cut in 0..=bytes.len() {
        assert_eq!(read_split(bytes, cut, b',', limits).unwrap(), expected, "split at {cut}");
    }
}

#[test]
fn the_formula_guard_prefixes_dangerous_fields() {
    let writer = Writer::new(b',').with_formula_guard(true);
    assert_eq!(writer.record(&["=1+1"]), "'=1+1\r\n");
    assert_eq!(writer.record(&["+1"]), "'+1\r\n");
    assert_eq!(writer.record(&["-1"]), "'-1\r\n");
    assert_eq!(writer.record(&["@sum"]), "'@sum\r\n");
    assert_eq!(writer.record(&["\ttab"]), "'\ttab\r\n");
    // A field starting with CR or LF is quoted after the prefix.
    assert_eq!(writer.record(&["\ra"]), "\"'\ra\"\r\n");
    assert_eq!(writer.record(&["\na"]), "\"'\na\"\r\n");
    // = not at the start, and safe fields, are unchanged.
    assert_eq!(writer.record(&["a=b"]), "a=b\r\n");
    assert_eq!(writer.record(&["hello"]), "hello\r\n");
    // With the guard off there is no prefix.
    let plain = Writer::new(b',');
    assert_eq!(plain.record(&["=1+1"]), "=1+1\r\n");
    // The guard composes with quoting: a dangerous field that also
    // contains the delimiter is quoted with the prefix inside.
    assert_eq!(writer.record(&["=a,b"]), "\"'=a,b\"\r\n");
}

#[test]
fn a_guarded_record_reads_back_with_the_prefix() {
    let limits = loose();
    // The round trip is exact with the guard off,
    // a_record_written_is_read_back_as_the_same_fields. With the guard on
    // the `'`, prefix is written into the field, so the reader sees it as
    // part of the field rather than the original text.
    let guarded = Writer::new(b',').with_formula_guard(true);
    let input = guarded.record(&["=1+1", "a,b"]);
    assert_eq!(input, "'=1+1,\"a,b\"\r\n");
    assert_eq!(
        read_all(input.as_bytes(), b',', limits).unwrap(),
        recs(&[&["'=1+1", "a,b"]])
    );
    // A field that does not start a formula is unchanged either way.
    let input = guarded.record(&["plain"]);
    assert_eq!(read_all(input.as_bytes(), b',', limits).unwrap(), recs(&[&["plain"]]));
}

#[test]
fn the_writer_quotes_fields_that_need_it() {
    let writer = Writer::new(b',');
    assert_eq!(writer.record(&["plain"]), "plain\r\n");
    assert_eq!(writer.record(&["with,comma"]), "\"with,comma\"\r\n");
    assert_eq!(writer.record(&["with\"quote"]), "\"with\"\"quote\"\r\n");
    assert_eq!(writer.record(&["with\rCR"]), "\"with\rCR\"\r\n");
    assert_eq!(writer.record(&["with\nLF"]), "\"with\nLF\"\r\n");
    assert_eq!(writer.record(&[""]), "\"\"\r\n");
    assert_eq!(writer.record(&["a", "b"]), "a,b\r\n");
    // A custom delimiter is quoted when it appears in a field.
    let semicolon = Writer::new(b';');
    assert_eq!(semicolon.record(&["a;b"]), "\"a;b\"\r\n");
    assert_eq!(semicolon.record(&["a,b"]), "a,b\r\n");
}

#[test]
fn the_line_number_counts_physical_lines() {
    let limits = loose();
    // Two CRLFs, then a bad quote on the third line.
    let err = read_all(b"a\r\nb\r\nc\"d\r\n", b',', limits).unwrap_err();
    assert_eq!((err.kind, err.line), (ErrorKind::QuoteInUnquoted, 3));
    // A line break inside quotes still counts as a physical line.
    let err = read_all(b"\"a\r\nb\",x\r\ny\"z\r\n", b',', limits).unwrap_err();
    assert_eq!((err.kind, err.line), (ErrorKind::QuoteInUnquoted, 3));
    // A bare CR counts as a line too.
    let err = read_all(b"a\rb\"c\r\n", b',', limits).unwrap_err();
    assert_eq!((err.kind, err.line), (ErrorKind::QuoteInUnquoted, 2));
}

#[test]
fn the_reader_line_tracks_the_physical_line() {
    let limits = loose();
    let mut reader = Reader::new(b',', limits);
    assert_eq!(reader.line(), 1);
    let mut rest: &[u8] = b"a,b\r\n";
    while !rest.is_empty() {
        let (used, _) = reader.feed(rest).unwrap();
        rest = &rest[used..];
    }
    assert_eq!(reader.line(), 2);
    let mut rest: &[u8] = b"c,d\n";
    while !rest.is_empty() {
        let (used, _) = reader.feed(rest).unwrap();
        rest = &rest[used..];
    }
    assert_eq!(reader.line(), 3);
    let mut rest: &[u8] = b"e,f\r";
    while !rest.is_empty() {
        let (used, _) = reader.feed(rest).unwrap();
        rest = &rest[used..];
    }
    assert_eq!(reader.line(), 4);
    // The LF of a CRLF split over two feeds does not count again.
    let mut rest: &[u8] = b"\n";
    while !rest.is_empty() {
        let (used, _) = reader.feed(rest).unwrap();
        rest = &rest[used..];
    }
    assert_eq!(reader.line(), 4);
}

#[test]
fn errors_are_repeated_and_no_more_bytes_are_taken() {
    let limits = loose();
    let mut reader = Reader::new(b',', limits);
    let err = reader.feed(b"a\"b").unwrap_err();
    assert_eq!(err.kind, ErrorKind::QuoteInUnquoted);
    // The same error is repeated, and nothing is taken.
    let err2 = reader.feed(b"more").unwrap_err();
    assert_eq!(err2, err);
    // finish reports the same error.
    assert_eq!(reader.finish().unwrap_err(), err);
}

#[test]
fn feed_after_finish_takes_nothing() {
    let limits = loose();
    let mut reader = Reader::new(b',', limits);
    reader.feed(b"a,b\r\n").unwrap();
    assert_eq!(reader.finish().unwrap(), None);
    assert_eq!(reader.feed(b"c,d\r\n").unwrap(), (0, None));
    assert_eq!(reader.finish().unwrap(), None);
}

#[test]
fn a_quoted_field_may_span_many_lines() {
    let limits = loose();
    let input = b"\"line1\r\nline2\r\nline3\",x\r\n";
    let expected = recs(&[&["line1\r\nline2\r\nline3", "x"]]);
    assert_eq!(read_all(input, b',', limits).unwrap(), expected);
    for cut in 0..=input.len() {
        assert_eq!(read_split(input, cut, b',', limits).unwrap(), expected, "split at {cut}");
    }
}

#[test]
#[should_panic(expected = "the delimiter must be an ASCII byte")]
fn the_reader_refuses_a_quote_delimiter() {
    let _ = Reader::new(b'"', loose());
}

#[test]
#[should_panic(expected = "the delimiter must be an ASCII byte")]
fn the_reader_refuses_a_line_break_delimiter() {
    let _ = Reader::new(b'\r', loose());
}

#[test]
#[should_panic(expected = "the delimiter must be an ASCII byte")]
fn the_writer_refuses_a_line_break_delimiter() {
    let _ = Writer::new(b'\n');
}

#[test]
#[should_panic(expected = "the delimiter must be an ASCII byte")]
fn the_writer_refuses_a_non_ascii_delimiter() {
    let _ = Writer::new(0xB7);
}

#[test]
fn a_field_is_never_held_past_its_limit() {
    let limits = Limits::new(2, 10, 10);
    let mut reader = Reader::new(b',', limits);
    let err = reader.feed(b"abc").unwrap_err();
    assert_eq!(err.kind, ErrorKind::FieldTooLarge);
    // The reader prints itself with Debug: the partial field holds only
    // the bytes within the limit, not the byte that was refused.
    let debug = format!("{reader:?}");
    assert!(debug.contains("field: [97, 98]"), "{debug}");
}

#[test]
#[should_panic(expected = "a record has at least one field")]
fn the_writer_refuses_an_empty_field_list() {
    let _ = Writer::new(b',').record(&[]);
}

#[test]
fn a_byte_order_mark_at_the_start_is_skipped() {
    let read = |pieces: &[&[u8]]| {
        let mut reader = Reader::new(b',', Limits::new(100, 10, 10));
        let mut records = Vec::new();
        for piece in pieces {
            let mut at = 0;
            while at < piece.len() {
                let (used, record) = reader.feed(&piece[at..]).unwrap();
                at += used;
                records.extend(record);
            }
        }
        records.extend(reader.finish().unwrap());
        records
    };
    let name = vec![vec!["name".to_string(), "x".to_string()]];
    assert_eq!(read(&[b"\xef\xbb\xbfname,x\n"]), name);
    assert_eq!(read(&[b"\xef", b"\xbb", b"\xbfname,x\n"]), name);
    assert_eq!(read(&[b"\xef\xbb\xbf\"name\",x\n"]), name);
    // Only one, and only at the start.
    assert_eq!(read(&[b"a,\xef\xbb\xbf"]), vec![vec!["a".to_string(), "\u{feff}".to_string()]]);
    // A character that only begins like the mark stays.
    assert_eq!(read(&[b"\xef\xbb", b"\x80"]), vec![vec!["\u{fec0}".to_string()]]);
    assert_eq!(read(&[b""]), Vec::<Vec<String>>::new());
}

#[test]
fn input_past_a_limit_is_refused_before_it_is_read() {
    let mut reader = Reader::new(b',', Limits::new(600_000, 50, 1));
    reader.feed(b"a\n").unwrap();
    assert_eq!(reader.feed(b"b").unwrap_err().kind, ErrorKind::TooManyRecords);
    let mut reader = Reader::new(b',', Limits::new(600_000, 2, 1));
    assert_eq!(reader.feed(b"a,b,c").unwrap_err().kind, ErrorKind::TooManyFields);
}

#[test]
fn one_empty_field_is_not_written_as_a_blank_line() {
    assert_eq!(Writer::new(b',').record(&[""]), "\"\"\r\n");
    assert_eq!(Writer::new(b',').record(&["", ""]), ",\r\n");
}

#[test]
fn a_field_starting_with_the_mark_character_is_quoted_and_read_back() {
    for first in ["\u{feff}name", "\u{feff}=1+1", "\u{feff}"] {
        let text = Writer::new(b',').record(&[first, "x"]);
        assert!(text.starts_with('"'), "{text:?}");
        let mut reader = Reader::new(b',', Limits::new(100, 10, 10));
        let (_, record) = reader.feed(text.as_bytes()).unwrap();
        assert_eq!(record.unwrap(), vec![first.to_string(), "x".to_string()]);
    }
}

#[test]
fn the_end_of_the_input_still_checks_the_last_field_and_half_a_mark() {
    let mut reader = Reader::new(b',', Limits::new(100, 2, 10));
    reader.feed(b"a,b,").unwrap();
    assert_eq!(reader.finish().unwrap_err().kind, ErrorKind::TooManyFields);
    let mut reader = Reader::new(b',', Limits::new(100, 2, 10));
    reader.feed(b"\xef\xbb").unwrap();
    assert_eq!(reader.finish().unwrap_err().kind, ErrorKind::NotUtf8);
}
