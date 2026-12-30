#!/bin/sh
# Copyright (c) 2026 Rin contributors
# SPDX-License-Identifier: Apache-2.0

set -eu

cd "$(dirname "$0")/.."

rm -rf dist src/generated

export RUSTFLAGS="${RUSTFLAGS-} --remap-path-prefix=$HOME=~ --remap-path-prefix=$(dirname "$PWD")=."

cargo build --locked --release --target wasm32-unknown-unknown --manifest-path wasm/Cargo.toml
wasm-bindgen --target web --omit-default-module-path --out-dir src/generated \
	wasm/target/wasm32-unknown-unknown/release/rin_transport.wasm
wasm-opt -O3 --enable-bulk-memory-opt --enable-nontrapping-float-to-int --enable-sign-ext --enable-mutable-globals --enable-reference-types --enable-multivalue --enable-bulk-memory -o src/generated/rin_transport_bg.wasm src/generated/rin_transport_bg.wasm

printf "export const wasmBase64: string = '%s';\n" \
	"$(base64 -w 0 src/generated/rin_transport_bg.wasm)" >src/generated/wasm.ts

bun build src/index.ts --outdir dist --target browser --external libcurl.js/bundled
bunx tsc
mkdir -p dist/generated
cp src/generated/rin_transport.d.ts dist/generated/
