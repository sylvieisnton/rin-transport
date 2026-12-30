// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use rin_core::params::{DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_MAX_RECORD_SIZE};
use rin_core::service::{
    Host, MAX_EARLY_DATA_SIZE, Response, ResponseStatus, ServiceError, ServiceId, TcpRequest,
    valid_dns_name,
};
use rin_core::{
    CarrierShape, ClientAuth, ClientConfig, CoverPhase, CoverStep, ErrorCode, MuxError, MuxLimits,
    PaddingMode, Param, Profile, ProfileId, ProfilePolicy, RecordLimits, Session, SessionError,
    SessionEvent, SessionParams, ShapingConfig, StreamId, TimingMode, validate_message, varint,
};
use web_time::Instant;

use crate::{Event, EventKind};

const VERSION: u16 = 0x0100;
const CIPHER_SUITE: u16 = 1;
const MAX_RECORD_SIZE: u32 = DEFAULT_MAX_RECORD_SIZE;
const COVER_SERVER_NAME: &str = "localhost";
const CONNECTION_WINDOW: u64 = 32 << 20;
const STREAM_WINDOW: u64 = 8 << 20;
const CONNECTION_CREDIT_THRESHOLD: u64 = CONNECTION_WINDOW / 4;
const STREAM_CREDIT_THRESHOLD: u64 = STREAM_WINDOW / 4;
const WRITE_CHUNK_SIZE: usize = 64 * 1024;
const RANDOM_LENGTH: usize = 160;

struct Stream {
    id: Option<StreamId>,
    request: Vec<u8>,
    queue: VecDeque<u8>,
    response: Option<Vec<u8>>,
    early_sent: usize,
    received: u64,
    send_closed: bool,
    receive_closed: bool,
}

struct Unsent {
    id: StreamId,
    request: Vec<u8>,
    handle: Option<u32>,
}

pub struct Tunnel {
    session: Session,
    streams: HashMap<u32, Stream>,
    handles: HashMap<u64, u32>,
    waiting: VecDeque<u32>,
    unsent: Option<Unsent>,
    events: VecDeque<Event>,
    next_handle: u32,
    retry_random: [u8; 64],
    established: bool,
    draining: bool,
    closed: bool,
    consumed: u64,
    ping_after: Duration,
    ping_nonce: u64,
    last_receive: Instant,
    last_ping: Instant,
}

fn key(bytes: &[u8], name: &str) -> Result<[u8; 32], String> {
    bytes
        .try_into()
        .map_err(|_| format!("{name} must be 32 bytes"))
}

fn event(kind: EventKind, stream: u32, data: Vec<u8>, message: String) -> Event {
    Event {
        kind,
        stream,
        data,
        message,
    }
}

fn error_code(error: &SessionError) -> Option<ErrorCode> {
    match error {
        SessionError::Secure(_) | SessionError::Crypto(_) => None,
        SessionError::Mux(mux) => Some(mux.code()),
        SessionError::Frame(frame) => Some(frame.code()),
        SessionError::Record(_) => Some(ErrorCode::ENCODING),
        _ => Some(ErrorCode::PROTOCOL),
    }
}

fn client_params() -> Result<Vec<u8>, String> {
    let mut params = SessionParams::new();
    for param in [
        Param::MaxRecordSize(MAX_RECORD_SIZE),
        Param::InitialMaxData(CONNECTION_WINDOW),
        Param::InitMaxStrData(STREAM_WINDOW),
        Param::InitMaxStr2(0),
        Param::InitMaxStr1(0),
        Param::IdleTimeoutMs(DEFAULT_IDLE_TIMEOUT_MS),
        Param::FeatureBits(0),
        Param::Profile(vec![Profile {
            id: ProfileId::HTTPS_WS.get(),
            padding: PaddingMode::None.to_u8(),
            timing: TimingMode::None.to_u8(),
        }]),
    ] {
        params.push(param);
    }
    let mut encoded = Vec::new();
    params
        .encode(&mut encoded)
        .map_err(|error| format!("{error:?}"))?;
    Ok(encoded)
}

fn profile_policy(path: &str, subprotocol: &str, seed: [u8; 32]) -> Result<ProfilePolicy, String> {
    let describe = |error| format!("unsupported relay URL or subprotocol: {error:?}");
    let shape = CarrierShape::new(
        ProfileId::HTTPS_WS,
        Some(path),
        COVER_SERVER_NAME,
        Some(subprotocol),
        &[],
    )
    .map_err(describe)?;
    let mut cover = CoverPhase::new(shape);
    for step in [
        CoverStep::Tls {
            server_name: COVER_SERVER_NAME,
            alpn: "http/1.1",
        },
        CoverStep::HttpRequest {
            method: "GET",
            path,
            headers: &[],
        },
        CoverStep::WebSocketUpgrade { subprotocol },
    ] {
        cover.observe(step).map_err(describe)?;
    }
    let shaping = ShapingConfig {
        profile: ProfileId::HTTPS_WS,
        ..ShapingConfig::default()
    };
    ProfilePolicy::new(cover.finish().map_err(describe)?, shaping, seed).map_err(describe)
}

fn encode_request(host: &str, port: u16) -> Result<Vec<u8>, String> {
    let literal = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    let name = literal.to_ascii_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    let host = match literal.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => Host::Ipv4(address.octets()),
        Ok(IpAddr::V6(address)) => Host::Ipv6(address.octets()),
        Err(_) if valid_dns_name(name) => Host::Dns(name),
        Err(_) => return Err(format!("unsupported host name: {host}")),
    };
    let mut request = Vec::new();
    varint::encode_into(ServiceId::TCP.to_u64(), &mut request)
        .map_err(|error| format!("{error:?}"))?;
    TcpRequest { host, port }
        .encode(&mut request)
        .map_err(|_| "invalid destination".to_owned())?;
    Ok(request)
}

impl Tunnel {
    pub fn new(
        identity_key: &[u8],
        token_key: Option<Vec<u8>>,
        token: Option<Vec<u8>>,
        signing_key: Option<Vec<u8>>,
        random: &[u8],
        path: &str,
        subprotocol: &str,
    ) -> Result<Self, String> {
        let random: [u8; RANDOM_LENGTH] = random
            .try_into()
            .map_err(|_| format!("random must be {RANDOM_LENGTH} bytes"))?;
        let (auth, server_token_key) = match (token, signing_key) {
            (None, None) => (ClientAuth::None, [0; 32]),
            (Some(token), Some(signing_key)) => (
                ClientAuth::Token {
                    token,
                    signing_key: key(&signing_key, "signing key")?,
                },
                key(
                    &token_key.ok_or("token authentication needs the token key")?,
                    "token key",
                )?,
            ),
            _ => return Err("token and signing key must be given together".to_owned()),
        };
        let mut client_nonce = [0; 32];
        let mut client_eph_private = [0; 32];
        let mut retry_random = [0; 64];
        let mut shaping_seed = [0; 32];
        client_nonce.copy_from_slice(&random[..32]);
        client_eph_private.copy_from_slice(&random[32..64]);
        retry_random.copy_from_slice(&random[64..128]);
        shaping_seed.copy_from_slice(&random[128..]);
        let config = ClientConfig {
            server_identity: key(identity_key, "identity key")?,
            server_token_key,
            client_nonce,
            client_eph_private,
            auth,
            params: client_params()?,
            version_min: VERSION,
            version_max: VERSION,
            cipher_suite: CIPHER_SUITE,
            mux_limits: MuxLimits::new(0, 0, CONNECTION_WINDOW, STREAM_WINDOW),
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
        };
        let policy = profile_policy(path, subprotocol, shaping_seed)?;
        let session =
            Session::new_profiled_client(config, policy).map_err(|error| format!("{error:?}"))?;
        let now = Instant::now();
        Ok(Self {
            session,
            streams: HashMap::new(),
            handles: HashMap::new(),
            waiting: VecDeque::new(),
            unsent: None,
            events: VecDeque::new(),
            next_handle: 0,
            retry_random,
            established: false,
            draining: false,
            closed: false,
            consumed: 0,
            ping_after: Duration::from_millis(u64::from(DEFAULT_IDLE_TIMEOUT_MS / 3)),
            ping_nonce: 0,
            last_receive: now,
            last_ping: now,
        })
    }

    pub fn open(&mut self, host: &str, port: u16) -> Result<u32, String> {
        if self.closed || self.draining {
            return Err("tunnel is closed".to_owned());
        }
        let request = encode_request(host, port)?;
        self.next_handle = self.next_handle.wrapping_add(1);
        let handle = self.next_handle;
        self.streams.insert(
            handle,
            Stream {
                id: None,
                request,
                queue: VecDeque::new(),
                response: Some(Vec::new()),
                early_sent: 0,
                received: 0,
                send_closed: false,
                receive_closed: false,
            },
        );
        self.waiting.push_back(handle);
        Ok(handle)
    }

    pub fn write(&mut self, handle: u32, data: &[u8]) {
        if let Some(stream) = self.streams.get_mut(&handle)
            && !stream.send_closed
        {
            stream.queue.extend(data);
        }
    }

    pub fn close(&mut self, handle: u32) {
        let Some(stream) = self.streams.remove(&handle) else {
            return;
        };
        let Some(id) = stream.id else {
            self.waiting.retain(|waiting| *waiting != handle);
            return;
        };
        self.handles.remove(&id.value());
        if let Some(unsent) = self.unsent.as_mut()
            && unsent.id == id
        {
            unsent.handle = None;
            return;
        }
        if stream.receive_closed && stream.queue.is_empty() && !stream.send_closed {
            let result = self.session.send_data(id, &[], true);
            self.check(result);
            return;
        }
        self.abort(id, &stream, ErrorCode::NONE);
    }

    pub fn shutdown(&mut self) {
        self.fail(Some(ErrorCode::NONE), "closed by client".to_owned());
    }

    pub fn receive(&mut self, message: &[u8]) {
        if self.closed {
            return;
        }
        let events = RecordLimits::new(MAX_RECORD_SIZE)
            .and_then(|limits| validate_message(message, limits))
            .map_err(|error| (Some(ErrorCode::ENCODING), format!("{error:?}")))
            .and_then(|_| {
                self.session
                    .receive(message)
                    .map_err(|error| (error_code(&error), format!("{error:?}")))
            });
        match events {
            Ok(events) => {
                self.last_receive = Instant::now();
                for event in events {
                    if self.closed {
                        break;
                    }
                    self.handle(event);
                }
            }
            Err((code, message)) => self.fail(code, message),
        }
    }

    pub fn tick(&mut self) {
        if self.closed {
            return;
        }
        let now = Instant::now();
        if self.session.is_idle(now) {
            self.fail(Some(ErrorCode::IDLE_TIMEOUT), "idle timeout".to_owned());
            return;
        }
        if self.established
            && now.duration_since(self.last_receive) >= self.ping_after
            && now.duration_since(self.last_ping) >= self.ping_after
        {
            self.last_ping = now;
            self.ping_nonce += 1;
            let result = self.session.ping(self.ping_nonce);
            self.check(result);
        }
    }

    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.pump();
        match self.session.poll_transmit() {
            Ok(record) => record,
            Err(error) => {
                self.fail(None, format!("{error:?}"));
                None
            }
        }
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    fn check(&mut self, result: Result<(), SessionError>) {
        if let Err(error) = result {
            self.fail(error_code(&error), format!("{error:?}"));
        }
    }

    fn fail(&mut self, code: Option<ErrorCode>, message: String) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Some(code) = code
            && self.established
            && let Err(error) = self.session.close(code, &[])
        {
            self.events.push_back(event(
                EventKind::Closed,
                0,
                Vec::new(),
                format!("{message}; close failed: {error:?}"),
            ));
            return;
        }
        self.events
            .push_back(event(EventKind::Closed, 0, Vec::new(), message));
    }

    fn abort(&mut self, id: StreamId, stream: &Stream, code: ErrorCode) {
        if self.closed {
            return;
        }
        if !stream.send_closed {
            let result = self.session.reset_stream(id, code);
            self.check(result);
        }
        if !stream.receive_closed && !self.closed {
            let result = self.session.stop_sending(id, code);
            self.check(result);
        }
    }

    fn reset(&mut self, handle: u32, code: ErrorCode, message: String) {
        let Some(stream) = self.streams.remove(&handle) else {
            return;
        };
        self.events.push_back(event(
            EventKind::Reset,
            handle,
            Vec::new(),
            format!("{message} (code {:#x})", code.to_wire()),
        ));
        let Some(id) = stream.id else {
            return;
        };
        self.handles.remove(&id.value());
        if let Some(unsent) = self.unsent.as_mut()
            && unsent.id == id
        {
            unsent.handle = None;
            return;
        }
        self.abort(id, &stream, ErrorCode::NONE);
    }

    fn pump(&mut self) {
        if !self.established || self.closed {
            return;
        }
        while !self.closed {
            if !self.send_request() {
                break;
            }
            if self.draining {
                break;
            }
            let Some(&handle) = self.waiting.front() else {
                break;
            };
            let id = match self.session.open_bidi() {
                Ok(id) => id,
                Err(SessionError::Mux(MuxError::StreamLimit { .. })) => break,
                Err(error) => {
                    self.check(Err(error));
                    break;
                }
            };
            self.waiting.pop_front();
            let Some(stream) = self.streams.get_mut(&handle) else {
                continue;
            };
            stream.id = Some(id);
            self.handles.insert(id.value(), handle);
            self.unsent = Some(Unsent {
                id,
                request: std::mem::take(&mut stream.request),
                handle: Some(handle),
            });
        }
        let handles: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, stream)| !stream.queue.is_empty())
            .map(|(handle, _)| *handle)
            .collect();
        for handle in handles {
            self.send_queued(handle);
        }
    }

    fn send_request(&mut self) -> bool {
        let Some(unsent) = self.unsent.take() else {
            return true;
        };
        let capacity = match self.session.send_capacity(unsent.id) {
            Ok(capacity) => capacity,
            Err(error) => {
                self.check(Err(error));
                return false;
            }
        };
        if capacity < unsent.request.len() as u64 {
            self.unsent = Some(unsent);
            return false;
        }
        let result = self.session.send_data(unsent.id, &unsent.request, false);
        self.check(result);
        if unsent.handle.is_none() && !self.closed {
            let result = self.session.reset_stream(unsent.id, ErrorCode::NONE);
            self.check(result);
            let result = self.session.stop_sending(unsent.id, ErrorCode::NONE);
            self.check(result);
        }
        true
    }

    fn send_queued(&mut self, handle: u32) {
        while !self.closed {
            let Some(stream) = self.streams.get_mut(&handle) else {
                return;
            };
            let Some(id) = stream.id else {
                return;
            };
            if self.unsent.as_ref().is_some_and(|unsent| unsent.id == id) {
                return;
            }
            let early_limit = match stream.response {
                Some(_) => MAX_EARLY_DATA_SIZE - stream.early_sent,
                None => usize::MAX,
            };
            let capacity = match self.session.send_capacity(id) {
                Ok(capacity) => usize::try_from(capacity).unwrap_or(usize::MAX),
                Err(error) => {
                    self.check(Err(error));
                    return;
                }
            };
            let length = stream
                .queue
                .len()
                .min(capacity)
                .min(early_limit)
                .min(WRITE_CHUNK_SIZE);
            if length == 0 {
                return;
            }
            let chunk: Vec<u8> = stream.queue.drain(..length).collect();
            if stream.response.is_some() {
                stream.early_sent += length;
            }
            let result = self.session.send_data(id, &chunk, false);
            self.check(result);
        }
    }

    fn handle(&mut self, session_event: SessionEvent) {
        match session_event {
            SessionEvent::HandshakeComplete => self.complete_handshake(),
            SessionEvent::HandshakeFailed { code } => self.fail(
                None,
                format!("handshake failed (code {:#x})", code.to_wire()),
            ),
            SessionEvent::Retry { .. } => {
                let mut nonce = [0; 32];
                let mut eph_private = [0; 32];
                nonce.copy_from_slice(&self.retry_random[..32]);
                eph_private.copy_from_slice(&self.retry_random[32..]);
                let result = self.session.retry(nonce, eph_private);
                self.check(result);
            }
            SessionEvent::StreamData {
                stream_id,
                fin,
                payload,
                ..
            } => self.receive_data(stream_id, fin, payload),
            SessionEvent::StreamReset {
                stream_id,
                code,
                unreceived,
            } => {
                self.consume(unreceived);
                if let Some(&handle) = self.handles.get(&stream_id.value()) {
                    if let Some(stream) = self.streams.get_mut(&handle) {
                        stream.receive_closed = true;
                    }
                    self.reset(handle, code, "stream reset by relay".to_owned());
                }
            }
            SessionEvent::StopSending { stream_id, code } => {
                let Some(stream) = self
                    .handles
                    .get(&stream_id.value())
                    .and_then(|handle| self.streams.get_mut(handle))
                else {
                    return;
                };
                if stream.send_closed {
                    return;
                }
                stream.send_closed = true;
                stream.queue.clear();
                let result = self.session.reset_stream(stream_id, code);
                self.check(result);
            }
            SessionEvent::StreamDataBlocked { stream_id, .. } => {
                if let Some(&handle) = self.handles.get(&stream_id.value()) {
                    self.grant_stream(handle, 1);
                }
            }
            SessionEvent::DataBlocked { .. } => self.grant_connection(1),
            SessionEvent::Ping { nonce, ack: false } => {
                let result = self.session.pong(nonce);
                self.check(result);
            }
            SessionEvent::GoAway { cutoffs, code, .. } => {
                self.draining = true;
                self.events.push_back(event(
                    EventKind::Draining,
                    0,
                    Vec::new(),
                    format!("relay is draining (code {:#x})", code.to_wire()),
                ));
                let refused: Vec<u32> = self
                    .streams
                    .iter()
                    .filter(|(_, stream)| {
                        stream
                            .id
                            .is_none_or(|id| !cutoffs.accepts(id.direction(), id.index()))
                    })
                    .map(|(handle, _)| *handle)
                    .collect();
                self.waiting.clear();
                for handle in refused {
                    self.reset(
                        handle,
                        ErrorCode::SHUTTING_DOWN,
                        "relay is draining".to_owned(),
                    );
                }
            }
            SessionEvent::ConnectionClose { code, reason } => self.fail(
                None,
                format!(
                    "relay closed the session (code {:#x}) {}",
                    code.to_wire(),
                    String::from_utf8_lossy(&reason)
                ),
            ),
            _ => {}
        }
    }

    fn complete_handshake(&mut self) {
        let Some(params) = self.session.peer_params() else {
            self.fail(Some(ErrorCode::PROTOCOL), "missing parameters".to_owned());
            return;
        };
        let offers_tcp = params.entries().iter().any(|param| {
            matches!(
                param,
                Param::Service(service)
                    if service.service == ServiceId::TCP.to_u64()
                        && service.min_version <= 1
                        && service.max_version >= 1
            )
        });
        let idle = params.idle_timeout_ms().min(DEFAULT_IDLE_TIMEOUT_MS);
        self.ping_after = Duration::from_millis(u64::from(idle / 3));
        self.established = true;
        if !offers_tcp {
            self.fail(
                Some(ErrorCode::UNSUPPORTED),
                "relay does not offer the TCP service".to_owned(),
            );
            return;
        }
        self.events
            .push_back(event(EventKind::Established, 0, Vec::new(), String::new()));
    }

    fn consume(&mut self, length: u64) {
        self.consumed += length;
        self.grant_connection(CONNECTION_CREDIT_THRESHOLD);
    }

    fn grant_connection(&mut self, threshold: u64) {
        if self.consumed < threshold || self.closed {
            return;
        }
        let increment = std::mem::take(&mut self.consumed);
        let result = self.session.grant_data(increment);
        self.check(result);
    }

    fn grant_stream(&mut self, handle: u32, threshold: u64) {
        let Some(stream) = self.streams.get_mut(&handle) else {
            return;
        };
        let Some(id) = stream.id else {
            return;
        };
        if stream.receive_closed || stream.received < threshold || self.closed {
            return;
        }
        let increment = std::mem::take(&mut stream.received);
        let result = self.session.grant_stream_data(id, increment);
        self.check(result);
    }

    fn receive_data(&mut self, stream_id: StreamId, fin: bool, mut payload: Vec<u8>) {
        let length = payload.len() as u64;
        self.consume(length);
        let Some(&handle) = self.handles.get(&stream_id.value()) else {
            return;
        };
        let Some(stream) = self.streams.get_mut(&handle) else {
            return;
        };
        stream.received += length;
        stream.receive_closed |= fin;
        if let Some(buffer) = stream.response.as_mut() {
            buffer.append(&mut payload);
            let parsed = match Response::parse(buffer) {
                Ok(response) if response.status == ResponseStatus::Ok => {
                    Ok(Some(response.payload.to_vec()))
                }
                Ok(response) => Err((response.code, response.detail.to_owned())),
                Err(ServiceError::Truncated) if !fin => Ok(None),
                Err(error) => Err((ErrorCode::PROTOCOL, format!("{error:?}"))),
            };
            match parsed {
                Ok(Some(rest)) => {
                    stream.response = None;
                    payload = rest;
                }
                Ok(None) => return,
                Err((code, detail)) => {
                    self.reset(handle, code, format!("connect failed: {detail}"));
                    return;
                }
            }
        }
        if !payload.is_empty() {
            self.events
                .push_back(event(EventKind::Data, handle, payload, String::new()));
        }
        if fin {
            self.events
                .push_back(event(EventKind::End, handle, Vec::new(), String::new()));
            return;
        }
        self.grant_stream(handle, STREAM_CREDIT_THRESHOLD);
    }
}
