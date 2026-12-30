// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

import type {
	ProxyTransport,
	RawHeaders,
	TransferrableResponse,
	WebSocketDataType,
} from '@mercuryworkshop/proxy-transports';
import { libcurl } from 'libcurl.js/bundled';
import type { CurlWebSocket, HTTPSession } from 'libcurl.js/bundled';

import { createSocketClass, SOCKET_PREFIX } from './socket.js';
import { loadCore, RinTunnel, type RinOptions } from './tunnel.js';

const NORMAL_CLOSURE = 1000;
const ABNORMAL_CLOSURE = 1006;
const SESSION_CLOSE_DELAY_MS = 100;

function loadCurl(): Promise<void> {
	if (libcurl.ready) return Promise.resolve();
	return new Promise((resolve, reject) => {
		libcurl.events.addEventListener('libcurl_load', () => resolve(), { once: true });
		libcurl.events.addEventListener(
			'libcurl_abort',
			() => reject(new Error('libcurl failed to load')),
			{ once: true },
		);
	});
}

function closeSession(session: HTTPSession): void {
	setTimeout(() => {
		clearInterval(session.event_loop ?? undefined);
		session.event_loop = null;
		session.close();
	}, SESSION_CLOSE_DELAY_MS);
}

function mergeHeaders(headers: RawHeaders): Record<string, string> {
	const names = new Map<string, string>();
	const merged: Record<string, string> = {};
	for (const [name, value] of headers) {
		const lower = name.toLowerCase();
		const existing = names.get(lower);
		if (existing === undefined) {
			names.set(lower, name);
			merged[name] = value;
			continue;
		}
		merged[existing] += `${lower === 'cookie' ? '; ' : ', '}${value}`;
	}
	return merged;
}

function createWebSocketClass() {
	return class extends libcurl.CurlWebSocket {
		override cleanup(error: number | boolean = 0): void {
			if (!this.connected && error) this.onerror(error);
			super.cleanup(error);
		}
	};
}

export class RinClient implements ProxyTransport {
	ready = false;
	private session: HTTPSession | undefined;
	private webSocketClass: typeof CurlWebSocket | undefined;
	private tunnel: RinTunnel | undefined;

	constructor(private readonly options: RinOptions) {}

	async init(): Promise<void> {
		await Promise.all([loadCore(), loadCurl()]);
		libcurl.set_websocket(SOCKET_PREFIX);
		libcurl.transport = createSocketClass(() => this.connectTunnel());
		this.session = new libcurl.HTTPSession();
		this.webSocketClass = createWebSocketClass();
		this.ready = true;
	}

	async check(): Promise<void> {
		await loadCore();
		await this.connectTunnel().ready;
	}

	close(): void {
		this.ready = false;
		this.tunnel?.shutdown();
		if (this.session) closeSession(this.session);
		this.session = undefined;
	}

	async request(
		remote: URL,
		method: string,
		body: BodyInit | null,
		headers: RawHeaders,
		signal: AbortSignal | undefined,
	): Promise<TransferrableResponse> {
		if (!this.session) throw new Error('transport is not initialized');
		const response = await this.session.fetch(remote.href, {
			method,
			body,
			headers: mergeHeaders(headers),
			redirect: 'manual',
			signal,
		});
		return {
			body: response.body as ReadableStream,
			headers: response.raw_headers,
			status: response.status,
			statusText: response.statusText,
		};
	}

	connect(
		url: URL,
		protocols: string[],
		requestHeaders: RawHeaders,
		onopen: (protocol: string, extensions: string) => void,
		onmessage: (data: WebSocketDataType) => void,
		onclose: (code: number, reason: string) => void,
		onerror: (error: string) => void,
	): [(data: WebSocketDataType) => void, (code: number, reason: string) => void] {
		if (!this.webSocketClass) throw new Error('transport is not initialized');
		const socket = new this.webSocketClass(url.href, protocols, {
			headers: mergeHeaders(requestHeaders),
		});
		let requested: [number, string] | undefined;
		const deliver = (data: Uint8Array | string) => {
			onmessage(typeof data === 'string' ? data : new Uint8Array(data).buffer);
		};
		socket.onopen = () => {
			if (requested) {
				socket.close();
				return;
			}
			const first = socket.recv();
			if (!socket.connected) return;
			onopen('', '');
			if (first !== null) deliver(first);
		};
		socket.onmessage = deliver;
		socket.onclose = () => onclose(...(requested ?? ([NORMAL_CLOSURE, ''] as const)));
		socket.onerror = (error) => {
			onerror(`WebSocket failed with libcurl error ${error}`);
			onclose(ABNORMAL_CLOSURE, '');
		};
		let pending = Promise.resolve();
		const send = (data: WebSocketDataType) => {
			const payload =
				data instanceof Blob
					? data.arrayBuffer()
					: typeof data === 'string'
						? data
						: data.slice(0);
			pending = pending.then(async () => {
				const value = await payload;
				socket.send(typeof value === 'string' ? value : new Uint8Array(value));
			});
		};
		const close = (code: number, reason: string) => {
			requested = [code, reason];
			pending = pending.then(() => socket.close());
		};
		return [send, close];
	}

	private connectTunnel(): RinTunnel {
		if (!this.tunnel?.usable) this.tunnel = new RinTunnel(this.options);
		return this.tunnel;
	}
}
