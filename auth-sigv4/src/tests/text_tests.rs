// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wiping and spill-behavior tests for `Text<N>`.

use std::fmt::Write as _;

use super::*;

#[test]
fn a_text_that_outgrows_its_inline_room_wipes_what_it_held_there() {
    let mut text = Text::<16>::new();
    text.push_str("SESSION-TOKEN");
    assert_eq!(&text.inline[..13], b"SESSION-TOKEN");
    text.push_str("-PAST-THE-INLINE-ROOM");
    assert_eq!(text.as_str(), "SESSION-TOKEN-PAST-THE-INLINE-ROOM");
    assert_eq!(text.inline, [0; 16], "the inline copy is wiped at the move");
}

#[test]
fn a_cut_tail_is_wiped() {
    let mut text = Text::<16>::new();
    text.push_str("/a/secret");
    text.truncate(2);
    assert_eq!(text.as_str(), "/a");
    assert_eq!(text.inline[2..], [0; 14], "the cut tail is wiped inline");

    let mut long = Text::<4>::new();
    long.push_str("/a/secret");
    long.truncate(2);
    assert_eq!(long.as_str(), "/a");
    long.push_str("/b");
    assert_eq!(long.as_str(), "/a/b");
}

#[test]
fn a_text_reads_the_same_inline_and_spilled() {
    fn written<const N: usize>() -> Text<N> {
        let mut text = Text::<N>::new();
        text.push_str("Host");
        text.push(':');
        text.push_lower("X-Amz-Dáte");
        text.push('é');
        text.push_spaced("  a   b  c ");
        let (scope, day) = ("scope", 7);
        let _ = write!(text, "/{scope}/{day:02}");
        text.push_spaced("   ");
        text.push_spaced("");
        text
    }
    let expected = "Host:x-amz-dáteéa b c/scope/07";
    assert_eq!(written::<1>().as_str(), expected);
    assert_eq!(written::<7>().as_str(), expected);
    assert_eq!(written::<16>().as_str(), expected);
    assert_eq!(written::<64>().as_str(), expected);
    assert_eq!(written::<64>().to_string(), expected);
    assert_eq!(written::<7>().as_bytes(), expected.as_bytes());
    assert_eq!(written::<64>().as_bytes(), expected.as_bytes());
    assert_eq!(written::<7>().len(), expected.len());
    assert_eq!(Text::<8>::new().as_str(), "");
}

#[test]
fn byte_len_and_rfind_byte_read_the_bytes_held() {
    for room in ["/a/b/c", "/a/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/c"] {
        let mut text = Text::<16>::new();
        text.push_str(room);
        assert_eq!(text.byte_len(), room.len(), "{room}");
        assert_eq!(text.rfind_byte(0, b'/'), room.rfind('/'), "{room}");
        assert_eq!(text.rfind_byte(2, b'/'), room[2..].rfind('/'), "{room}");
        assert_eq!(text.rfind_byte(0, b'x'), None, "{room}");
        assert_eq!(text.rfind_byte(room.len() + 1, b'/'), None, "{room}");
    }
}

#[test]
fn push_lower_ascii_path_lowercases_only_the_appended_slice() {
    for cap_case in [true, false] {
        let mut inline = Text::<32>::new();
        let mut spilled = Text::<8>::new();
        if cap_case {
            inline.push_str("PREFIX:");
            spilled.push_str("PREFIX:");
            inline.push_lower("X-Amz-Date");
            spilled.push_lower("X-Amz-Date");
            assert_eq!(inline.as_str(), "PREFIX:x-amz-date");
            assert_eq!(spilled.as_str(), "PREFIX:x-amz-date");
        } else {
            inline.push_str("UPPER");
            spilled.push_str("UPPER_LONG_PREFIX");
            inline.push_lower("AbC-123");
            spilled.push_lower("AbC-123");
            assert_eq!(inline.as_str(), "UPPERabc-123");
            assert_eq!(spilled.as_str(), "UPPER_LONG_PREFIXabc-123");
        }
    }
}
