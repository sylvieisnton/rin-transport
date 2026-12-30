// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

declare module 'libcurl.js/bundled' {
	export interface CurlResponse extends Response {
		raw_headers: [string, string][];
	}

	export class HTTPSession {
		fetch(url: string, init?: RequestInit): Promise<CurlResponse>;
		close(): void;
		event_loop: ReturnType<typeof setInterval> | null;
	}

	export class CurlWebSocket {
		constructor(
			url: string,
			protocols?: string[],
			options?: { headers?: Record<string, string> },
		);
		connected: boolean;
		recv(): Uint8Array | string | null;
		onopen: () => void;
		onmessage: (data: Uint8Array | string) => void;
		onclose: () => void;
		onerror: (error: number | boolean) => void;
		cleanup(error?: number | boolean): void;
		send(data: Uint8Array | string): void;
		close(): void;
	}

	export const libcurl: {
		readonly ready: boolean;
		readonly events: EventTarget;
		transport: unknown;
		set_websocket(url: string): void;
		HTTPSession: typeof HTTPSession;
		CurlWebSocket: typeof CurlWebSocket;
	};
}
