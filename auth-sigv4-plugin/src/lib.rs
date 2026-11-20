// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` auth as a droppable `kind: auth` plugin: the logic crate exposes only its `PLUGIN`
//! header, exported here as this image's ONE symbol, `busbar_plugin` (`export!`, whose one
//! `#[unsafe(no_mangle)]` attribute is the only `unsafe` token a plugin crate carries, so this
//! crate cannot `forbid(unsafe_code)`). The logic crate holds no `unsafe` and exports nothing, so
//! a build that links it carries no symbol.

#![deny(missing_docs)]

#[cfg(feature = "dropped-in")]
busbar_plugin_abi::export!(busbar_auth_sigv4::PLUGIN);
