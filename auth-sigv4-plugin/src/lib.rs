// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Droppable `kind: auth` plugin exporting `busbar_plugin` via `export!` (safe under
//! `#![forbid(unsafe_code)]` because rustc exempts foreign macro expansions).

#![deny(missing_docs)]
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_auth_sigv4::PLUGIN);
