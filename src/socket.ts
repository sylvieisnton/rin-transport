// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: Apache-2.0

import type { RinTunnel, TunnelStream } from './tunnel.js';

export const SOCKET_PREFIX = 'wss://rin.invalid/';

const CONNECTING = 0;
const OPEN = 1;
const CLOSING = 2;
const CLOSED = 3;

export function createSocketClass(connect: () => RinTunnel): new (url: string) => object {
	return class RinSocket {
		readonly CONNECTING = CONNECTING;
		readonly OPEN = OPEN;
		readonly CLOSING = CLOSING;
		readonly CLOSED = CLOSED;
		binaryType = 'arraybuffer';
		readyState = CONNECTING;
		onopen: (() => void) | null = null;
		onmessage: ((event: { data: ArrayBuffer }) => void) | null = null;
		onclose: (() => void) | null = null;
		onerror: (() => void) | null = null;
		private stream: TunnelStream | undefined;

		constructor(readonly url: string) {
			queueMicrotask(() => this.start());
		}

		send(data: ArrayBuffer | ArrayBufferView): void {
			if (this.readyState !== OPEN) return;
			this.stream?.write(
				ArrayBuffer.isView(data)
					? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
					: new Uint8Array(data),
			);
		}

		close(): void {
			this.finish(false);
		}

		private start(): void {
			if (this.readyState !== CONNECTING) return;
			const address = this.url.slice(SOCKET_PREFIX.length);
			const separator = address.lastIndexOf(':');
			try {
				this.stream = connect().open(
					address.slice(0, separator),
					Number(address.slice(separator + 1)),
					{
						onData: (data) => this.onmessage?.({ data: data.buffer as ArrayBuffer }),
						onEnd: () => this.finish(false),
						onError: () => this.finish(true),
					},
				);
			} catch (error) {
				console.warn('rin:', error);
				this.finish(true);
				return;
			}
			this.readyState = OPEN;
			this.onopen?.();
		}

		private finish(failed: boolean): void {
			if (this.readyState === CLOSED) return;
			this.readyState = CLOSED;
			this.stream?.close();
			queueMicrotask(() => {
				if (failed) this.onerror?.();
				this.onclose?.();
			});
		}
	};
}
