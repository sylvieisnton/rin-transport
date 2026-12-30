// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

mod tunnel;

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
#[derive(Clone, Copy)]
pub enum EventKind {
    Established,
    Data,
    End,
    Reset,
    Draining,
    Closed,
}

#[wasm_bindgen]
pub struct Event {
    kind: EventKind,
    stream: u32,
    data: Vec<u8>,
    message: String,
}

#[wasm_bindgen]
impl Event {
    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> EventKind {
        self.kind
    }

    #[wasm_bindgen(getter)]
    pub fn stream(&self) -> u32 {
        self.stream
    }

    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    #[wasm_bindgen(js_name = takeData)]
    pub fn take_data(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.data)
    }
}

#[wasm_bindgen]
pub struct Tunnel(tunnel::Tunnel);

#[wasm_bindgen]
impl Tunnel {
    #[wasm_bindgen(constructor)]
    pub fn new(
        identity_key: &[u8],
        token_key: Option<Vec<u8>>,
        token: Option<Vec<u8>>,
        signing_key: Option<Vec<u8>>,
        random: &[u8],
        path: &str,
        subprotocol: &str,
    ) -> Result<Tunnel, JsError> {
        tunnel::Tunnel::new(
            identity_key,
            token_key,
            token,
            signing_key,
            random,
            path,
            subprotocol,
        )
        .map(Tunnel)
        .map_err(|message| JsError::new(&message))
    }

    pub fn receive(&mut self, message: &[u8]) {
        self.0.receive(message);
    }

    #[wasm_bindgen(js_name = pollTransmit)]
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.0.poll_transmit()
    }

    pub fn open(&mut self, host: &str, port: u16) -> Result<u32, JsError> {
        self.0
            .open(host, port)
            .map_err(|message| JsError::new(&message))
    }

    pub fn write(&mut self, stream: u32, data: &[u8]) {
        self.0.write(stream, data);
    }

    pub fn close(&mut self, stream: u32) {
        self.0.close(stream);
    }

    pub fn tick(&mut self) {
        self.0.tick();
    }

    pub fn shutdown(&mut self) {
        self.0.shutdown();
    }

    #[wasm_bindgen(js_name = pollEvent)]
    pub fn poll_event(&mut self) -> Option<Event> {
        self.0.poll_event()
    }
}
