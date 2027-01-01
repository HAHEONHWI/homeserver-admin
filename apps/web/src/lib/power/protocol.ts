import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { PowerHttpError } from "./errors.ts";
import {
  CLOCK_SKEW_SECONDS,
  DEVICE_MIN_POLL_INTERVAL_MS,
  DEVICE_POLL_PATH,
  DEVICE_RATE_LIMIT,
  NONCE_TTL_SECONDS,
  powerKeys,
} from "./keys.ts";
import type { PowerStore } from "./store.ts";

const NONCE = /^[A-Za-z0-9_-]{16,64}$/;
const TIMESTAMP = /^[1-9][0-9]{9}$/;
const SIGNATURE = /^[0-9a-f]{64}$/;

type RateWindow = { count: number; resetAt: number };

const deviceRateWindows = new Map<string, RateWindow>();
const lastAcceptedPollAt = new Map<string, number>();

export function canonicalDeviceMessage(timestamp: string, nonce: string, method: string, path: string, body: Uint8Array): string {
  const bodyHash = createHash("sha256").update(body).digest("hex");
  return `${timestamp}\n${nonce}\n${method}\n${path}\n${bodyHash}`;
}

export function signDeviceRequest(secret: Uint8Array, timestamp: string, nonce: string, body: Uint8Array, path = DEVICE_POLL_PATH): string {
  const message = canonicalDeviceMessage(timestamp, nonce, "POST", path, body);
  return createHmac("sha256", secret).update(message).digest("hex");
}

export function resetDevicePollGuardsForTests(): void {
  deviceRateWindows.clear();
  lastAcceptedPollAt.clear();
}

export function verifyDeviceRequest(input: {
  secret: Uint8Array;
  deviceId: string;
  expectedDeviceId: string;
  timestamp: string;
  nonce: string;
  signature: string;
  body: Uint8Array;
  nowSeconds: number;
}): void {
  if (input.deviceId !== input.expectedDeviceId) throw new PowerHttpError(401, "Invalid device signature");
  if (!TIMESTAMP.test(input.timestamp) || !NONCE.test(input.nonce) || !SIGNATURE.test(input.signature)) {
    throw new PowerHttpError(401, "Invalid device signature");
  }
  const skew = Math.abs(input.nowSeconds - Number(input.timestamp));
  if (skew > CLOCK_SKEW_SECONDS) throw new PowerHttpError(401, "Stale device request");
  const expected = signDeviceRequest(input.secret, input.timestamp, input.nonce, input.body);
  if (!safeEqualHex(expected, input.signature)) throw new PowerHttpError(401, "Invalid device signature");
}

export function assertDeviceRate(deviceId: string, nowMs: number): void {
  const current = deviceRateWindows.get(deviceId);
  if (!current || current.resetAt <= nowMs) {
    deviceRateWindows.set(deviceId, { count: 1, resetAt: nowMs + 60_000 });
    return;
  }
  current.count += 1;
  if (current.count > DEVICE_RATE_LIMIT) throw new PowerHttpError(429, "Device rate limit exceeded");
}

export function assertDevicePollInterval(deviceId: string, nowMs: number): void {
  const previous = lastAcceptedPollAt.get(deviceId) ?? 0;
  if (previous > 0 && nowMs - previous < DEVICE_MIN_POLL_INTERVAL_MS) {
    throw new PowerHttpError(429, "Device poll interval exceeded");
  }
}

export function markDevicePollAccepted(deviceId: string, nowMs: number): void {
  lastAcceptedPollAt.set(deviceId, nowMs);
}

export async function claimDeviceNonce(store: PowerStore, deviceId: string, nonce: string): Promise<void> {
  const nonceStored = await store.set(
    powerKeys.nonce(deviceId, nonce),
    "1",
    { ttlSeconds: NONCE_TTL_SECONDS, nx: true },
  );
  if (nonceStored !== "OK") throw new PowerHttpError(401, "Replay rejected");
}

export async function authenticateDevice(input: {
  store: PowerStore;
  secret: Uint8Array;
  deviceId: string;
  expectedDeviceId: string;
  timestamp: string;
  nonce: string;
  signature: string;
  body: Uint8Array;
  nowSeconds: number;
}): Promise<void> {
  verifyDeviceRequest(input);
  assertDeviceRate(input.expectedDeviceId, input.nowSeconds * 1000);
  await claimDeviceNonce(input.store, input.expectedDeviceId, input.nonce);
}

function safeEqualHex(expected: string, actual: string): boolean {
  const left = Buffer.from(expected, "hex");
  const right = Buffer.from(actual, "hex");
  if (left.length !== right.length) {
    timingSafeEqual(left, left);
    return false;
  }
  return timingSafeEqual(left, right);
}
