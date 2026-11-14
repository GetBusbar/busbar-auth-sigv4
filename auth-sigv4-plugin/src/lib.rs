// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` auth as a droppable busbar plugin: the `cdylib` a signed tarball carries
//! (`kind: auth`, key `sigv4`). The logic crate exposes only its registration entry, and its door
//! (`busbar_auth_sigv4::door`) is exported as this image's ONE symbol, `busbar_plugin_door`
//! (`export_door!`), so the library carries exactly the door a busbar build links.
//!
//! This crate is `deny(unsafe_code)`: the export macro's `#[unsafe(no_mangle)]` is the one reviewed
//! `unsafe` here, written as an explicit `unsafe` attribute, which the lint accepts; no other
//! `unsafe` exists here.

#![forbid(unsafe_code)]

pub use busbar_auth_sigv4::{door, MACRO_DOOR};

busbar_contract::export_door!(busbar_auth_sigv4::door);
