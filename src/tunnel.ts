// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

import init, { EventKind, Tunnel } from './generated/rin_transport.js';
import type { Event } from './generated/rin_transport.js';
import { wasmBase64 } from './generated/wasm.js';

const DEFAULT_SUBPROTOCOL = 'binary';
const RANDOM_LENGTH = 160;
const TICK_INTERVAL_MS = 1000;

export interface RinOptions {
	readonly url: string;
	readonly subprotocol?: string;
	readonly identityKey: string;
	readonly auth?: {
		readonly token: string;
		readonly tokenKey: string;
		readonly signingKey: string;
	};
}

export interface StreamHandlers {
	onData(data: Uint8Array): void;
	onEnd(): void;
	onError(message: string): void;
}

export interface TunnelStream {
	write(data: Uint8Array): void;
	close(): void;
}

let wasm: Promise<unknown> | undefined;

function decodeBase64(text: string): Uint8Array<ArrayBuffer> {
	const binary = atob(text.replaceAll('-', '+').replaceAll('_', '/'));
	return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

export async function loadCore(): Promise<void> {
	wasm ??= init({ module_or_path: decodeBase64(wasmBase64) });
	await wasm;
}

function startTicker(tick: () => void): () => void {
	let interval: ReturnType<typeof setInterval> | undefined;
	let worker: Worker | undefined;
	let url: string | undefined;
	const fallBack = () => {
		worker?.terminate();
		worker = undefined;
		interval ??= setInterval(tick, TICK_INTERVAL_MS);
	};
	try {
		const source = `setInterval(() => postMessage(0), ${TICK_INTERVAL_MS})`;
		url = URL.createObjectURL(new Blob([source], { type: 'text/javascript' }));
		worker = new Worker(url);
		worker.onmessage = tick;
		worker.onerror = fallBack;
	} catch {
		fallBack();
	}
	return () => {
		worker?.terminate();
		clearInterval(interval);
		if (url !== undefined) URL.revokeObjectURL(url);
	};
}

function guard(callback: () => void): void {
	try {
		callback();
	} catch (error) {
		reportError(error);
	}
}

export class RinTunnel {
	readonly ready: Promise<void>;
	private readonly core: Tunnel;
	private readonly socket: WebSocket;
	private readonly streams = new Map<number, StreamHandlers>();
	private readonly stopTicker: () => void;
	private resolveReady!: () => void;
	private rejectReady!: (error: Error) => void;
	private processing = false;
	private draining = false;
	private closing: string | undefined;
	private closed = false;

	constructor(options: RinOptions) {
		const { auth } = options;
		const subprotocol = options.subprotocol ?? DEFAULT_SUBPROTOCOL;
		this.core = new Tunnel(
			decodeBase64(options.identityKey),
			auth && decodeBase64(auth.tokenKey),
			auth && new TextEncoder().encode(auth.token.trim()),
			auth && decodeBase64(auth.signingKey),
			crypto.getRandomValues(new Uint8Array(RANDOM_LENGTH)),
			new URL(options.url, globalThis.location?.href).pathname,
			subprotocol,
		);
		this.ready = new Promise((resolve, reject) => {
			this.resolveReady = resolve;
			this.rejectReady = reject;
		});
		this.ready.catch(() => {});
		this.socket = new WebSocket(options.url, subprotocol);
		this.socket.binaryType = 'arraybuffer';
		this.socket.onopen = () => this.process();
		this.socket.onmessage = ({ data }: MessageEvent<ArrayBuffer | string>) => {
			if (this.closed) return;
			if (typeof data === 'string') {
				this.finish('the relay sent a text message');
				return;
			}
			this.core.receive(new Uint8Array(data));
			this.process();
		};
		this.socket.onclose = () => this.finish('the connection to the relay closed');
		this.stopTicker = startTicker(() => {
			if (this.closed) return;
			this.core.tick();
			this.process();
		});
	}

	get usable(): boolean {
		return !this.closed && !this.draining;
	}

	open(host: string, port: number, handlers: StreamHandlers): TunnelStream {
		if (!this.usable) throw new Error('tunnel is closed');
		const handle = this.core.open(host, port);
		this.streams.set(handle, handlers);
		queueMicrotask(() => this.process());
		return {
			write: (data) => {
				if (this.closed || !this.streams.has(handle)) return;
				this.core.write(handle, data);
				this.process();
			},
			close: () => {
				if (!this.streams.delete(handle)) return;
				this.core.close(handle);
				this.process();
				this.retire();
			},
		};
	}

	shutdown(): void {
		if (this.closed) return;
		this.core.shutdown();
		this.process();
		this.finish('closed by client');
	}

	private retire(): void {
		if (this.draining && this.streams.size === 0) this.shutdown();
	}

	private process(): void {
		if (this.processing || this.closed) return;
		this.processing = true;
		try {
			let progressed = true;
			while (progressed) {
				progressed = false;
				this.transmit();
				for (let event = this.core.pollEvent(); event; event = this.core.pollEvent()) {
					progressed = true;
					this.dispatch(event);
				}
			}
		} finally {
			this.processing = false;
		}
		if (this.closing !== undefined) this.finish(this.closing);
	}

	private transmit(): void {
		if (this.socket.readyState !== WebSocket.OPEN) return;
		for (let record = this.core.pollTransmit(); record; record = this.core.pollTransmit()) {
			this.socket.send(record as Uint8Array<ArrayBuffer>);
		}
	}

	private dispatch(event: Event): void {
		const handlers = this.streams.get(event.stream);
		switch (event.kind) {
			case EventKind.Established:
				this.resolveReady();
				break;
			case EventKind.Data: {
				const data = event.takeData();
				guard(() => handlers?.onData(data));
				break;
			}
			case EventKind.End:
				guard(() => handlers?.onEnd());
				break;
			case EventKind.Reset: {
				this.streams.delete(event.stream);
				const { message } = event;
				guard(() => handlers?.onError(message));
				break;
			}
			case EventKind.Draining:
				this.draining = true;
				break;
			case EventKind.Closed:
				this.closing = event.message;
				break;
		}
		event.free();
	}

	private finish(message: string): void {
		if (this.closed) return;
		this.closed = true;
		const reason = this.closing ?? message;
		this.stopTicker();
		this.socket.close();
		this.rejectReady(new Error(reason));
		const streams = [...this.streams.values()];
		this.streams.clear();
		for (const handlers of streams) guard(() => handlers.onError(reason));
	}
}
