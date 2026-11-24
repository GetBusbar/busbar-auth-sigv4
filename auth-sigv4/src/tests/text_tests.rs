// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The stack text's custody: a text can carry a session token, a presigned query or the secret a
//! day key is derived from, so no byte it held is left behind unwiped.

use std::fmt::Write as _;

use super::*;

/// A text that outgrows its inline room moves to the heap and wipes what it held inline: growth
/// leaves no second copy (the hole `zeroize::Zeroizing` is banned for).
#[test]
fn a_text_that_outgrows_its_inline_room_wipes_what_it_held_there() {
    let mut text = Text::<16>::new();
    text.push_str("SESSION-TOKEN");
    assert_eq!(&text.inline[..13], b"SESSION-TOKEN");
    text.push_str("-PAST-THE-INLINE-ROOM");
    assert_eq!(text.as_str(), "SESSION-TOKEN-PAST-THE-INLINE-ROOM");
    assert_eq!(text.inline, [0; 16], "the inline copy is wiped at the move");
}

/// A cut tail is wiped where it lay, inline and on the heap.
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

/// Every way of writing reads back the same whether the text stays inline, crosses to the heap in
/// the middle of a write, or starts past its inline room.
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
    assert_eq!(written::<7>().len(), expected.len());
    assert_eq!(Text::<8>::new().as_str(), "");
}

/// The byte length and the backward byte search agree with the text, inline and spilled, and
/// answer offsets from `from`.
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
