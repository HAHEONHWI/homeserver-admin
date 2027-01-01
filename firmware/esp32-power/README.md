# ESP32 power button

Reference firmware for a home-Wi-Fi ESP32 that polls the Vercel app and momentarily closes a relay across the PC power-switch header. Power-on and power-off are the same short pulse a person would make with the case button. The sketch does not hold the button down for a forced power-off.

## Wiring

- Power the ESP32 from a USB supply that stays on when the PC is off.
- Use a relay module. Connect its dry contacts to the two pins of the motherboard power-switch header. Do not connect an ESP32 GPIO directly across that header.
- `POWER_RELAY_PIN` drives the relay input. Set `POWER_RELAY_ACTIVE_HIGH` to match the module. The pin idles in the released state.
- Optional: wire a 3.3V "PC is on" signal, such as a divided power-LED tap, to `POWER_SENSE_PIN`. Leave the pin at `-1` to report `unknown`. The sense pin must never see 5V or 12V.

## Configuration

```sh
cp firmware/esp32-power/config.example.h firmware/esp32-power/config.h
openssl rand -hex 32
```

Put the Wi-Fi name, Wi-Fi password, Vercel origin, device id, and the same 64-character device secret in `config.h`. `config.h` is gitignored. Paste the PEM of the CA that signs the Vercel hostname into `POWER_CA_PEM`. If the hostname is proxied by Cloudflare, that is the Cloudflare edge CA, not the origin certificate.

Open `firmware/esp32-power/esp32-power.ino` in the Arduino IDE or as a PlatformIO Arduino sketch for an ESP32 board. The sketch needs the ESP32 Arduino core, Wi-Fi, NTP, and the core's mbedTLS headers. No extra libraries are required.

## Protocol

Every 25 seconds the device `POST`s `https://<vercel>/api/power/device/poll` with:

- `X-Power-Device-Id`
- `X-Power-Timestamp` as Unix seconds
- `X-Power-Nonce` as 32 lowercase hex characters
- `X-Power-Signature` as HMAC-SHA256, lowercase hex

The HMAC key is the 32 raw bytes decoded from `POWER_DEVICE_SECRET`. The message is UTF-8:

```text
<timestamp>\n<nonce>\nPOST\n/api/power/device/poll\n<sha256 hex of the raw body>
```

The body is JSON: `state` (`on`, `off`, or `unknown`), `firmware`, and `ack` (`null` or `{id,result}`). The server allows a 60-second clock skew, stores the nonce for 120 seconds, and returns at most one command. A command is removed when it is delivered. A second poll does not receive it again. Commands expire after 90 seconds so one missed 25-second poll can still collect them.

The response is `{"ack":"...","command":null,"pollAfterMs":25000}` or the same object with `"command":{"id":"...","action":"power_on"|"power_off","expiresAt":"..."}`. Firmware version 2 waits `pollAfterMs` when that value is between 15 and 60 seconds. The device pulses only for those two actions, skips a pulse when the sense pin already matches the requested state, and sends the result on the next poll.

Idle polls spend two Upstash commands: one `SET NX` for the nonce and one `GETDEL` for a pending command. The heartbeat is rewritten at most every 90 seconds unless the reported state changes or a command is delivered. A 31-day month of 25-second idle polling is about 244,000 commands, under half of the free 500,000-command quota. Power-on latency is one poll interval, about 25 seconds.

**Reflash required.** Version 1 firmware still polls every 3 seconds and ignores `pollAfterMs`. Deploying the Vercel change without reflashing leaves the old interval in place. The server rejects HMAC-valid polls that arrive sooner than 15 seconds on the same instance, which reduces Redis writes only while that instance stays warm. Flash version 2 so the ESP32 itself waits 25 seconds.

The ESP32 does not use Cloudflare Access. The Vercel hostname's Access application needs a bypass only for `POST /api/power/device/poll`. Every other path stays behind Access. The device secret is the only credential on that path.
