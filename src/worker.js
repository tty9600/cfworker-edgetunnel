////////////////////////////////////////////////////////////////////////////////////////////////////

// The edge tunnel implementation based on Cloudflare Worker.
//
// Copyright (C) 2025-2026 - Public Free Software
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

import { connect } from "cloudflare:sockets";

const opt_uuid = "98f475f4-bd96-49f6-98af-9e16103b5ec2";
const opt_dohurl = "https://dns.google/dns-query";
const opt_proxy = "proxyip://172.71.218.190";
const opt_flowu_ctl = "1M";
const opt_flowd_ctl = "1M";

function flow_conv(a) { /* convert to bytes */
  if (Number(a)) return parseInt(a); const q = a.match(/^(\d+)\.?(\d+)?(K|M)?$/);
  if (!q) return 65536; let n = parseInt(q[1]), d = parseInt(q[2]), p;
  p = (q[3] == "K") ? 1024 : ((q[3] == "M") ? 1024 * 1024 : 1); n *= p;
  if (d) { n += d * p / Math.pow(10, q[2].length); } return Math.trunc(n);
}

function flow_step(totals) { /* sleep */
  const default_delay = 300, extra_delay = 500, delay_steps = [
    { size:   1 * 1024 * 1024, delay: 320 },
    { size:  50 * 1024 * 1024, delay: 340 },
    { size: 100 * 1024 * 1024, delay: 360 },
    { size: 200 * 1024 * 1024, delay: 400 } ];
  const delay = () => {
    for (let i = delay_steps.length - 1; i >= 0; i--) {
      if (totals >= delay_steps[i].size) return delay_steps[i].delay + default_delay;
    } return default_delay + extra_delay;
  }; return new Promise(resolve => setTimeout(resolve, delay()));
}

function create_async_microtask_queue(write) { /* chunk merge */
  const chunk_size = 64 * 1024;
  let buffer = new Uint8Array(chunk_size), buffer_length = 0, seq = 0;
  let timerid = null, is_queue = false, is_closed = false, draining = null;
  const flush = async () => {
    if (timerid) { clearTimeout(timerid); timerid = null; }
    is_queue = false;
    if (!buffer_length || draining) return draining;
    draining = write(buffer.slice(0, buffer_length)).finally(() => {
      draining = null; buffer_length = 0;
    }); return draining;
  };
  const sched = async () => {
    if (timerid || is_queue || draining) return draining;
    is_queue = true;
    queueMicrotask(() => {
      is_queue = false;
      if (!buffer_length || timerid || draining) return draining;
      if ((chunk_size - buffer_length) < 512) return flush();
      timerid = setTimeout(() => {
        timerid = null; if (!buffer_length || draining) return;
        void flush();
      }, 3);
    });
  };
  const enqueue = async (chunk) => {
    if (is_closed) throw new Error("queue is closed");
    chunk = new Uint8Array(chunk); seq++;
    try {
      for (let offset = 0; offset < chunk.length; ) {
        if (draining) await draining;
        const rem_length = chunk.length - offset;
        if (!buffer_length && rem_length >= chunk_size) {
          const length = Math.min(chunk_size, chunk.length - offset);
          await write(chunk.slice(offset, offset + length));
          offset += length; continue;
        }
        const length = Math.min(chunk_size - buffer_length, rem_length);
        buffer.set(chunk.slice(offset, offset + length), buffer_length);
        buffer_length += length; offset += length;
        if (buffer_length == chunk_size || (chunk_size - buffer_length) < 512) {
          await flush();
        } else { await sched(); }
      }
    } finally { seq--; }
  };
  const close = async () => {
    if (is_closed) {
      while (seq || draining) {
        if (draining) { await draining; } else { await Promise.resolve(); }
      } return;
    }
    is_closed = true;
    while (seq || draining) {
      if (draining) { await draining; } else { await Promise.resolve(); }
    } await flush();
  }; return { flush: flush, close: close, enqueue: enqueue };
}

async function get_domain_v4(domain) {
  try {
    const resp = await fetch(`https://dns.google/resolve?name=${domain}&type=A`,
      { headers: { "Accept": "applicationdns-json" } });
    const res = await resp.json();
    if (res.Answer && res.Answer.length > 0) {
      const a = res.Answer.find(r => r.type === 1); if (a) return a.data;
    }
  } catch { console.log(`domain query failed: ${domain}`); }
  return null;
}

async function get_proxyip64(prefix64, host, type) { /* nat64 */
  if (!prefix64) return null;
  switch (type) {
    case 2: host = await get_domain_v4(host); if (!host) break;
    case 1: const s = new Uint8Array(host.split('.'));
      const a = Array.from(s).map(byte => byte.toString(16).padStart(2, '0'));
      return `[${prefix64}${a[0]}${a[1]}:${a[2]}${a[3]}]`;
  } return null;
}

function vls_parse(header, uuid) {
  const buf = new Uint8Array(header); if (buf.length < 18) return { more: true };
  let f = 18, y = false, h = null; const v = buf.slice(0, 1)[0]; /* version */
  const u = Array.from(buf.slice(1, 17)).map(byte => /* uuid */
    byte.toString(16).padStart(2, '0')).join('');
  const d = Array.from(uuid).filter(char => char !== '-').join('');
  if (u !== d) return { error: true, message: "invalid userid" }; /* M bytes */
  f += buf.slice(17, 18)[0]; if (buf.length < (f + 5)) return { more: true };
  const c = buf.slice(f, f + 1)[0]; if (c == 2) { y = true } else if (c != 1)
    return { error: true, message: `invalid command: ${c}` }; /* 1:tcp, 2:udp */
  const p = new DataView(buf.slice(f + 1, f + 3).buffer).getUint16(0);
  const t = buf.slice(f + 3, f + 4)[0]; f += 4; if (t == 3) f += 12;
  if ((t == 1 || t == 3) && buf.length < (f + 4)) return { more: true };
  switch (t) {
    case 1: h = buf.slice(f, f + 4).join('.'); f += 4; break; /* ipv4 */
    case 2: const n = buf.slice(f, f + 1)[0]; f += 1; /* domain */
      if (buf.length < (f + n)) return { more: true };
      h = textdecode(buf.slice(f, f + n)); f += n; break;
    case 3: const v6 = new DataView(buf.slice(f - 12, f + 4).buffer); h = [];
      for (let i = 0; i < 8; i++) {
        h.push(v6.getUint16(i * 2).toString(16).padStart(4, '0')); /* ipv6 */
      } h = '[' + h.join(':') + ']'; f += 4; break;
  } if (!h) return { error: true, message: "invalid address" };
  return { version: v, is_udp: y, type: t, host: h, port: p, offset: f };
}

function get_proxy_params(url) {
  if (url) {
    try { const u = new URL(url);
      const params = new Map(); params.set("type", u.protocol.split(":")[0]);
      params.set("host", u.hostname); params.set("port", u.port);
      for (const k of u.pathname.split("/").slice(1)) {
        if (!k) continue; const p = k.match(/^([^=]*)=(.*$)/);
        if (!p?.[1]) continue; params.set(p?.[1], p?.[2]);
      } return params;
    } catch (error) { console.log("proxy params error", error); }
  } return new Map();
}

async function tcpsocket_connect(obj, host, port, type) {
  const params = get_proxy_params(obj.proxy);
  const url_all = params.get("all"), url_prefix64 = params.get("prefix64");
  const tcpsocket = async (host, port) => {
    console.log(`tcpsocket connect to ${host} ${port}`);
    const socket = connect({ hostname: host, port: port });
    await socket.opened; return socket;
  };
  const proxy_connect = async () => {
    const url_host = params.get("host"), url_port = params.get("port");
    const url_user = params.get("user"), url_pass = params.get("pass");
    switch (params.get("type")) {
      case "http": { console.log("http tunnel connection");
        const socket = await tcpsocket(url_host, url_port || "80");
        return await HTTP_Tunnel(socket, host, port, url_user, url_pass);
      }
      case "https": { console.log("https tunnel connection");
        const socket = await tcpsocket(url_host, url_port || "443");
        const tls = new TLS12_Client(socket, { sni: url_host });
        await tls.handshake(); let _is_closed = false;
        const _close = async () => {
          if (!_is_closed) { socket.close(); _is_closed = true; }
        };
        const _readable = new ReadableStream({
          async pull(controller) {
            if (_is_closed) return;
            try {
              const { value, done } = await tls.read();
              if (done) { controller.close(); _close(); return; }
              controller.enqueue(value);
            } catch (error) {
              if (!_is_closed) { controller.error(error); _close(); }
            }
          },
          cancel() { _close(); }
        });
        const _writable = new WritableStream({
          async write(chunk) { await tls.write(chunk); },
          abort() { _close(); }
        });
        const _socket = { readable: _readable, writable: _writable, close: _close };
        return await HTTP_Tunnel(_socket, host, port, url_user, url_pass);
      }
      case "socks5": { console.log("socks5 tunnel connection");
        const socket = await tcpsocket(url_host, url_port);
        return await Socks5_Tunnel(socket, host, port, url_user, url_pass);
      }
      case "proxyip": { console.log("proxyip connection");
        const proxyip64 = await get_proxyip64(url_prefix64, host, type);
        host = proxyip64 || url_host || host;
        if (!proxyip64) port = url_port || port;
        return await tcpsocket(host, port);
      }
    } return null;
  };
  if (url_all == 1) { /* proxy all traffic */
    try { return await proxy_connect(); } catch { return null; }
  } try { return await tcpsocket(host, port); } catch { /* retry */
    try { return await proxy_connect(); } catch { return null; }
  }
}

async function remote_pipe(obj, remote_stream, down_writable, data) {
  const writer = remote_stream.socket.writable.getWriter();
  try { await writer.write(data); } finally { writer.releaseLock(); }
  remote_stream.socket.readable.pipeTo(new WritableStream({
    async write(chunk) { await down_writable.write(chunk); },
    close() { console.log("remote pipe stream close"); down_writable.close(); }
  })).catch((error) => {
    console.log("remote pipe stream error", error); down_writable.close();
  });
}

async function dns_handle(obj, remote_stream, down_writable) {
  let buffer = new Uint8Array(0);
  const transform = new TransformStream({
    transform(chunk, controller) {
      buffer = chunkscat_arr8(buffer, new Uint8Array(chunk));
      while (buffer.length >= 2) {
        const length = new DataView(buffer.buffer).getUint16(0) + 2;
        if (buffer.length < length) break;
        const frame = buffer.slice(2, length); buffer = buffer.slice(length);
        controller.enqueue(frame.buffer);
      }
    } });
  transform.readable.pipeTo(new WritableStream({
    async write(chunk) {
      const resp = await fetch(obj.dohurl, { method: "POST",
        headers: { "content-type": "application/dns-message" }, body: chunk });
      const result = await resp.arrayBuffer(); const size = result.byteLength;
      const sizebuf = new Uint8Array([ (size >> 8) & 0xff, size & 0xff ]);
      console.log(`dns message length: ${size}`);
      chunk = await new Blob([ sizebuf, result ]).arrayBuffer();
      await down_writable.write(chunk);
    },
    close() {
      console.log("readable dns query close"); down_writable.close();
    } })).catch((error) => { console.log("readable dns query error", error); });
  remote_stream.writer = transform.writable.getWriter();
}

async function stream_pipetwo(obj, readable, writable, close_delay) {
  let u_threshold = flow_conv(obj.flowu_ctl), u_totals = 0, u_count = 0;
  let d_threshold = flow_conv(obj.flowd_ctl), d_totals = 0, d_count = 0;
  let buffer = new Uint8Array(0), vls = {}, remote_stream = {}, is_dns = false;
  let down_header = null, down_closed = false, remote_closed = false;
  const remote_close = () => {
    if (remote_closed) { console.log("remote stream is closed"); return; }
    if (remote_stream.writer || remote_stream.socket) {
      try {
        console.log("remote stream close"); remote_closed = true;
        remote_stream?.writer?.close(); remote_stream?.socket?.close();
      } catch (error) { console.log("remote stream close error", error); }
    }
  };
  const down_writer = writable.getWriter(); /* download */
  const down_queue = create_async_microtask_queue(async (chunk) => {
    await down_writer.write(chunk);
    d_totals += chunk.byteLength; if ((d_totals - d_count) > d_threshold) {
      await flow_step(d_totals); d_count = d_totals;
    }
  });
  const down_close = async () => {
    if (down_closed) { console.log("writable pipetwo is closed"); return; }
    console.log("writable pipetwo close"); down_closed = true;
    await down_queue.close(); remote_close(); await down_writer.ready;
    await new Promise(resolve => setTimeout(resolve, close_delay));
    down_writer.close();
  };
  const down_write = async (chunk) => { /* to local */
    try {
      if (down_header) {
        chunk = chunkscat_arr8(down_header, new Uint8Array(chunk)).buffer;
        down_header = null;
      } await down_queue.enqueue(chunk);
    } catch (error) { console.log("writable pipetwo error", error); down_close(); }
  };
  const down_writable = { close: down_close, write: down_write };
  await readable.pipeTo(new WritableStream({ /* upload */
    async write(chunk) {
      if (remote_stream.writer) { /* to remote */
        return remote_stream.writer.write(chunk);
      } else if (remote_stream.socket) {
        const writer = remote_stream.socket.writable.getWriter();
        try { await writer.write(chunk); } finally { writer.releaseLock(); }
        u_totals += chunk.byteLength; if ((u_totals - u_count) > u_threshold) {
          await flow_step(u_totals); u_count = u_totals;
        } return;
      }
      try { /* header parse */
        buffer = chunkscat_arr8(buffer, new Uint8Array(chunk));
        vls = vls_parse(buffer, obj.uuid);
        if (vls.error) throw `VLS error message: ${vls.message}`;
        if (vls.more) return; /* need more */
        console.log("VLS:", vls.host, vls.port, vls.is_udp ? "UDP" : "TCP");
        if (vls.is_udp) {
          if (vls.port !== 53) throw "UDP only support DNS query"; is_dns = true;
        } else { /* tcp socket */
          remote_stream.socket = await tcpsocket_connect(obj, vls.host, vls.port, vls.type);
          if (!remote_stream.socket) throw "tcpsocket connection failed";
        }
      } catch (error) { console.log(error); throw error; }
      buffer = buffer.slice(vls.offset);
      down_header = new Uint8Array([ vls.version, 0 ]);
      if (is_dns) { /* dns */
        dns_handle(obj, remote_stream, down_writable);
        return remote_stream.writer.write(buffer.buffer);
      } /* tcp */
      await remote_pipe(obj, remote_stream, down_writable, buffer.buffer);
    },
    close() {
      console.log("readable pipetwo close"); remote_close();
      if (!(remote_stream.writer || remote_stream.socket)) down_close();
    },
    abort(reason) { console.log("readable pipetwo abort", reason); }
  })).catch((error) => {
    console.log("readable pipetwo error", error); remote_close(); down_close();
  });
}

function ws_close(ws) {
  try { if (ws.readyState === 1 || ws.readyState === 1) ws.close();
  } catch (error) { console.log("websocket close error", error); }
}

function ws_make_readable(ws, request) {
  return new ReadableStream({
    start(controller) {
      ws.addEventListener("message", (event) => controller.enqueue(event.data));
      ws.addEventListener("close", () => {
        console.log("websocket close"); ws_close(ws); controller.close();
      });
      ws.addEventListener("error", (error) => {
        console.log("websocket error"); controller.error(error);
      });
      const ws_sec = request.headers.get("sec-websocket-protocol");
      if (ws_sec) { try {
          const decode = atob(ws_sec.replace(/-/g, '+').replace(/_/g, '/'));
          const array = Array.from(decode, (c) => c.charCodeAt(0));
          controller.enqueue(new Uint8Array(array).buffer);
        } catch(error) { controller.error(error); }
      }
    },
    cancel(reason) { console.log("readable stream canceled", reason); ws_close(ws); }
  });
}

async function ws_handle(obj, request) {
  const ws_pair = new WebSocketPair(); const [ client, ws ] = Object.values(ws_pair);
  ws.binaryType = "arraybuffer"; ws.accept();
  const readable = ws_make_readable(ws, request);
  const writable = new WritableStream({
    async write(chunk) { if (ws.readyState === 1) ws.send(chunk); },
    close() { console.log("writable stream close"); ws_close(ws); }
  });
  stream_pipetwo(obj, readable, writable, 0);
  return new Response(null, { status: 101, webSocket: client });
}

async function xhttp_handle(obj, request, ctx) {
  const bridge = new TransformStream();
  /* When the Cloudflare CDN HTTP stream is shut down, unreceived data (CDN buffer)
   * may be truncated.  Increasing close delay can alleviate the problem. */
  ctx.waitUntil(stream_pipetwo(obj, request.body, bridge.writable, 50));
  return new Response(bridge.readable, { status: 200, headers: {
    "Content-Type": "application/octet-stream",
    "Cache-Control": "no-store", "X-Accel-Buffering": "no" }});
}

function set_params(env, url) {
  const obj = {}, params = url.searchParams;
  obj.uuid = env.opt_uuid || opt_uuid;
  obj.dohurl = env.opt_dohurl || opt_dohurl;
  obj.proxy = env.opt_proxy || opt_proxy;
  obj.flowu_ctl = env.opt_flowu_ctl || opt_flowu_ctl;
  obj.flowd_ctl = env.opt_flowd_ctl || opt_flowd_ctl;
  const proxy = params.get("proxy"); if (proxy != null) {
    console.log("url param proxy:", proxy); obj.proxy = proxy;
  } const flowu_ctl = params.get("flowu_ctl"); if (flowu_ctl != null) {
    console.log("url param flowu_ctl:", flowu_ctl); obj.flowu_ctl = flowu_ctl;
  } const flowd_ctl = params.get("flowd_ctl"); if (flowd_ctl != null) {
    console.log("url param flowd_ctl:", flowd_ctl); obj.flowd_ctl = flowd_ctl;
  } return obj;
}

export default {
  async fetch(request, env, ctx) {
    try {
      let url = new URL(request.url);
      if (url.pathname.startsWith("/xhttp/clash/")) { /* HACK */
        url = new URL(url.origin + decodeURIComponent(url.pathname));
      }
      const obj = set_params(env, url);
      if (request.headers.get("sec-websocket-protocol")) {
        return await ws_handle(obj, request);
      } else if (request.method == "POST") {
        if (!request.body || !url.pathname.startsWith("/xhttp/"))
          return new Response("Not Found", { status: 404 });
        return await xhttp_handle(obj, request, ctx);
      }
      const hostname = request.headers.get("Host");
      switch (url.pathname) {
        case `/${obj.uuid}`:
          return new Response(await get_config(obj.uuid, hostname),
            { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } });
        case "/geoip":
          return new Response(await get_geoip(obj, request),
            { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } });
        default:
          return new Response(JSON.stringify(request.cf, null, 2),
            { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } });
      }
    } catch (error) {
      console.log("fetch error", error); return new Response(error.toString());
    }
  }
};

async function get_config(uuid, hostname) {
  return `${uuid} ${hostname}`;
}

async function get_geoip(obj, request) {
  const http_req = "GET /geoip HTTP/1.1\r\n" + "Host: api.ip.sb\r\n"
    + "Accept: application/json\r\n" + "Connection: close\r\n\r\n";
  const socket = await tcpsocket_connect(obj, "api.ip.sb", 443, 2);
  if (!socket) return JSON.stringify({ cf: request.cf, geoip: {} }, null, 2);
  const tls = new TLS12_Client(socket, { sni: "api.ip.sb" });
  await tls.handshake(); await tls.write(textencode(http_req));
  const chunks = [], http = new HTTP_Reader();
e:
  while (true) {
    const { value, done } = await tls.read(); if (value) http.put(value);
    while (true) {
      const chunk = http.get(); if (!chunk) break;
      chunks.push(chunk.body); if (chunk.done) break e;
    } if (done) break;
  }
  socket.close(); const body = textdecode(chunkscat_arr8(...chunks));
  return JSON.stringify({ cf: request.cf, geoip: JSON.parse(body) }, null, 2);
}

////////////////////////////////////////////////////////////////////////////////////////////////////

// A simple TLSv1.2 client implementation based on NodeJS/JavaScript.
//
// Copyright (C) 2026 - Public Free Software
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

// NOTE: signature verification for Certificates and KeyExchange
//       is not currently supported.
//
// TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256   0xc02f (49199)
// TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384   0xc030 (49200)
// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 0xc02b (49195)
// TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 0xc02c (49196)
// RSA_PSS_RSAE_SHA256    0x0804 (2052)
// RSA_PSS_RSAE_SHA384    0x0805 (2053)
// RSA_PSS_RSAE_SHA512    0x0806 (2054)
// RSA_PKCS1_SHA256       0x0401 (1025)
// RSA_PKCS1_SHA384       0x0501 (1281)
// RSA_PKCS1_SHA512       0x0601 (1537)
// ECDSA_SECP256R1_SHA256 0x0403 (1027)
// ECDSA_SECP384R1_SHA384 0x0503 (1283)
// ECDSA_SECP521R1_SHA512 0x0603 (1539)
// X25519    0x001d (29)
// SECP256R1 0x0017 (23)

const uint24be = (x) => (x&0xff)<<16|(x&0xff00)|(x&0xff0000)>>16;
const uint16be = (x) => (x&0xff)<<8|(x&0xff00)>>8;
const uint16bearr8 = (arr) => new Uint8Array(new Uint16Array(arr).map(uint16be).buffer);
const uint24beget = (arr) => uint24be(arr[0]|arr[1]<<8|arr[2]<<16);
const uint16beget = (arr) => new DataView(arr.buffer).getUint16(0);
const textencode = (str) => new TextEncoder().encode(str);
const textdecode = (str) => new TextDecoder().decode(str);
const get_random = (length) => crypto.getRandomValues(new Uint8Array(length));
const chunkscat_arr8 = (...chunks) => {
  const of_chunks = chunks.filter((chunk) => chunk && chunk.length > 0);
  const length = of_chunks.reduce((total, chunk) => total + chunk.length, 0);
  const buffer = new Uint8Array(length); let offset = 0;
  for (const chunk of of_chunks) {
    buffer.set(chunk, offset); offset += chunk.length;
  } return buffer;
};
const constant_time_eq = (a, b) => {
  if (!a || !b || a.length !== b.length) return false;
  let x = 0; for (let i = 0; i < a.length; i++) x |= a[i] ^ b[i];
  return !!((x - 1) >> 8);
};

function build_client_record(payload, type) {
  let offset = 0; const record = new Uint8Array(payload.length + 5);
  record.set([ type ], offset); offset += 1; /* content type */
  record.set([ 0x03, 0x03 ], offset); offset += 2; /* version tls1.2 */
  record.set(uint16bearr8([ payload.length ]), offset); /* payload length */
  offset += 2; record.set(payload, offset); offset += payload.length;
  return { record: record, payload: payload };
}

function build_client_handshake(body, type) {
  let offset = 0; const handshake = new Uint8Array(body.length + 4);
  handshake.set([ type ], offset); offset += 2; /* handshake type */
  handshake.set(uint16bearr8([ body.length ]), offset); /* body length (3-bytes) */
  offset += 2; handshake.set(body, offset); offset += body.length;
  return handshake;
}

function build_client_hello({ randbyets = null, sni = null, alpn = null }) {
  if (!randbyets) throw new Error("TLS Random Bytes is empty value");
  if (randbyets.length < 32) throw new Error("TLS Random Bytes < 32-bytes");
  let offset = 0; const hello = new Uint8Array(4096);
  hello.set([ 0x03, 0x03 ], offset); offset += 2; /* version tls1.2 */
  hello.set(randbyets.slice(0, 32), offset); offset += 32; /* random bytes */
  hello.set([ 0 ], offset); offset += 1; /* session length */
  hello.set(uint16bearr8([ 8 ]), offset); offset += 2; /* cipher suite list */
  hello.set(uint16bearr8([ 0xc02f, 0xc030, 0xc02b, 0xc02c ]), offset); offset += 8;
  hello.set([ 1, 0 ], offset); offset += 2; /* compression */
  const ext_offset = offset += 2;
  /* Server Name / SNI */
  if (sni) {
    const snibuf = textencode(sni);
    hello.set(uint16bearr8([ 0x00, snibuf.length + 5 ]), offset); offset += 4;
    hello.set(uint16bearr8([ snibuf.length + 3 ]), offset); offset += 2;
    hello.set([ 0x00 ], offset); offset += 1;
    hello.set(uint16bearr8([ snibuf.length ]), offset); offset += 2;
    hello.set(snibuf, offset); offset += snibuf.length;
  }
  /* EC Point Formats */
  hello.set(uint16bearr8([ 0x0b, 2 ]), offset); offset += 4;
  hello.set([ 0x01, 0x00 ], offset); offset += 2;
  /* Supported Groups */
  hello.set(uint16bearr8([ 0x0a, 6 ]), offset); offset += 4;
  hello.set(uint16bearr8([ 4 ]), offset); offset += 2;
  hello.set(uint16bearr8([ 0x1d, 0x17 ]), offset); offset += 4;
  /* Signature Algorithms */
  hello.set(uint16bearr8([ 0x0d, 20 ]), offset); offset += 4;
  hello.set(uint16bearr8([ 18 ]), offset); offset += 2;
  hello.set(uint16bearr8([ 0x0804, 0x0805, 0x0806,
    0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603 ]), offset); offset += 18;
  /* ALPN */
  if (alpn) {
    const alpn_offset = offset += 6;
    if (!Array.isArray(alpn)) alpn = [ alpn ];
    for (const str of alpn) {
      const buf = textencode(str);
      hello.set([ buf.length ], offset); offset += 1;
      hello.set(buf, offset); offset += buf.length;
    }
    hello.set(uint16bearr8([ 0x10, offset - alpn_offset + 2 ]), alpn_offset - 6);
    hello.set(uint16bearr8([ offset - alpn_offset ]), alpn_offset - 2);
  }
  hello.set(uint16bearr8([ offset - ext_offset ]), ext_offset - 2); /* extensions */
  const handshake = build_client_handshake(hello.slice(0, offset), 0x01);
  return build_client_record(handshake, 0x16);
}

function parse_server_handshake(payload) {
  const buffer = new Uint8Array(payload);
  const type = buffer[0]; /* handshake type */
  const length = uint24beget(buffer.slice(1));
  const body = buffer.slice(4, length + 4);
  return { type: type, body: body };
}

function parse_server_hello(body) {
  let offset = 2, alpn = null;
  if (body[0] != 0x03 || body[1] != 0x03) /* version tls1.2 */
    throw new Error("TLS Server Hello version is not tls1.2 error");
  const randbyets = body.slice(offset, offset + 32); offset += 32; /* random bytes */
  offset += body[offset] + 1; /* session length */
  const cipher = uint16beget(body.slice(offset)); offset += 2; /* cipher suite */
  if (!new Map([ [ 0xc02f, 1 ], [ 0xc030, 1 ], [ 0xc02b, 1 ], [ 0xc02c, 1 ] ])
      .get(cipher)) throw new Error("TLS Server cipher suite error");
  if (body[offset++] != 0) throw new Error("TLS Server compression error");
  const ext_length = uint16beget(body.slice(offset)); offset += 2; /* extensions */
  const ext_end = offset + ext_length;
  while ((offset + 4) <= ext_end) {
    const type = uint16beget(body.slice(offset)); offset += 2;
    const length = uint16beget(body.slice(offset)); offset += 2;
    const data = body.slice(offset, offset + length); offset += length;
    if (type == 0x10 && length >= 3) { /* alpn */
      alpn = textdecode(data.slice(3));
    }
  } return { randbyets: randbyets, cipher: cipher, alpn: alpn };
}

function parse_server_certs(body) {
  let offset = 0, certs = [];
  if (body.length >= 3) {
    const cert_length = uint24beget(body.slice(offset)); offset += 3;
    const cert_end = offset + cert_length;
    while ((offset + 3) <= cert_end) {
      const length = uint24beget(body.slice(offset)); offset += 3;
      const data = body.slice(offset, offset + length); offset += length;
      certs.push(data);
    }
  } return { certs: certs };
}

function parse_server_ecdhe(body) {
  let offset = 1;
  const ecdh_alg = uint16beget(body.slice(offset)); offset += 2;
  const ecdh_pub_length = body[offset++];
  const ecdh_pub = body.slice(offset, offset + ecdh_pub_length);
  offset += ecdh_pub_length;
  const sign_alg = uint16beget(body.slice(offset)); offset += 2;
  const sign_length = uint16beget(body.slice(offset)); offset += 2;
  const sign = body.slice(offset, offset + sign_length); offset += sign_length;
  return { ecdh_alg: ecdh_alg, ecdh_pub: ecdh_pub, sign_alg: sign_alg, sign: sign };
}

function tls12_cipher_mapget(cipher) {
  return new Map([
    [ 0xc02f, { id: 0xc02f, keylen: 16, ivlen: 4, hash: "SHA-256" } ],
    [ 0xc030, { id: 0xc030, keylen: 32, ivlen: 4, hash: "SHA-384" } ],
    [ 0xc02b, { id: 0xc02b, keylen: 16, ivlen: 4, hash: "SHA-256" } ],
    [ 0xc02c, { id: 0xc02c, keylen: 32, ivlen: 4, hash: "SHA-384" } ] ]).get(cipher);
}

function tls12_alg_mapget(alg) {
  return new Map([ [ 0x1d, { name: "X25519" } ],
    [ 0x17, { name: "ECDH", namedCurve: "P-256" } ] ]).get(alg);
}

async function tls12_generate_keypair(alg) {
  alg = tls12_alg_mapget(alg);
  if (!alg) throw new Error("TLS generate_keypair() algorithm error");
  const keypair = await crypto.subtle.generateKey(alg, true, [ "deriveBits" ]);
  // @ts-ignore
  const pubraw = await crypto.subtle.exportKey("raw", keypair.publicKey);
  // @ts-ignore
  return { keypair: keypair, pubraw: new Uint8Array(pubraw) };
}

async function tls12_generate_sharedkey(alg, keypair, perr_pubraw) {
  alg = tls12_alg_mapget(alg);
  if (!alg) throw new Error("TLS generate_sharedkey() algorithm error");
  const perr_pub = await crypto.subtle.importKey("raw", perr_pubraw, alg, false, []);
  return new Uint8Array(await crypto.subtle.deriveBits(
    // @ts-ignore
    { name: alg.name, public: perr_pub }, keypair.keypair.privateKey, 256));
}

async function tls12_hmac(key, data, cipher) {
  cipher = tls12_cipher_mapget(cipher);
  if (!cipher) throw new Error("TLS hmac() cipher suite error");
  key = await crypto.subtle.importKey("raw", key,
    { name: "HMAC", hash: cipher.hash }, false, [ "sign" ] );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
}

async function tls12_digest(data, cipher) {
  cipher = tls12_cipher_mapget(cipher);
  if (!cipher) throw new Error("TLS digest() cipher suite error");
  return new Uint8Array(await crypto.subtle.digest(cipher.hash, data));
}

async function tls12_prf(secret, label, seed, length, cipher) {
  const label_seed = chunkscat_arr8(textencode(label), seed);
  let output = new Uint8Array(0), current = label_seed;
  while (output.length < length) {
    current = await tls12_hmac(secret, current, cipher);
    const block = await tls12_hmac(secret, chunkscat_arr8(current, label_seed), cipher);
    output = chunkscat_arr8(output, block);
  } return output.slice(0, length);
}

async function tls12_aesgcm_keypair(encrypt_keyraw, decrypt_keyraw) {
  const encrypt = await crypto.subtle.importKey("raw", encrypt_keyraw,
    { name: "AES-GCM" }, false, [ "encrypt" ]);
  const decrypt = await crypto.subtle.importKey("raw", decrypt_keyraw,
    { name: "AES-GCM" }, false, [ "decrypt" ]);
  return { encrypt: encrypt, decrypt: decrypt };
}

async function tls12_aesgcm_encrypt(keypair, iv, plaintext, aad) {
  return new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv, additionalData: aad, tagLength: 128 },
    keypair.encrypt, plaintext));
}

async function tls12_aesgcm_decrypt(keypair, iv, ciphertext, aad) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv, additionalData: aad, tagLength: 128 },
    keypair.decrypt, ciphertext));
}

class tls12_record_reader {
  constructor() { this.buffer = new Uint8Array(0); }
  put(chunk) {
    this.buffer = chunkscat_arr8(this.buffer, new Uint8Array(chunk));
  }
  get() {
    const buffer = this.buffer; if (buffer.length < 5) return null;
    const type = buffer[0];
    const version = uint16beget(buffer.slice(1));
    const length = uint16beget(buffer.slice(3));
    if (buffer.length < (length + 5)) return null;
    const payload = buffer.slice(5, length + 5);
    this.buffer = buffer.slice(length + 5);
    return { type: type, version: version, payload: payload };
  }
}

export class TLS12_Client {
  constructor(socket, options = {}) {
    this.socket = socket;
    this.sni = options.sni || "";
    this.alpn = options.alpn || "http/1.1";
    this.client_randbyets = get_random(32);
    this.server_hello = null;
    this.server_certs = null;
    this.server_ecdhe = null;
    this.server_done = false;
    this.record_reader = new tls12_record_reader();
    this.handshake_client_hello = null;
    this.handshake_server_hello = null;
    this.handshake_server_certs = null;
    this.handshake_server_ecdhe = null;
    this.handshake_server_done = null;
    this.handshake_client_ecdhe = null;
    this.handshake_client_finished = null;
    this.ecdhe_keypair = null;
    this.crypto_keypair = null;
    this.encrypt_iv = null;
    this.decrypt_iv = null;
    this.client_seq = 0n;
    this.server_seq = 0n;
    this.handshake_ok = true;
  }
  transcript() {
    return chunkscat_arr8(
     this.handshake_client_hello, this.handshake_server_hello,
     this.handshake_server_certs, this.handshake_server_ecdhe,
     this.handshake_server_done, this.handshake_client_ecdhe,
     this.handshake_client_finished);
  }
  async handshake() {
    console.log(`TLS handshake sni:${this.sni} alpn:${this.alpn}`);
    const reader = this.socket.readable.getReader();
    const writer = this.socket.writable.getWriter();
    try {
      const hello = build_client_hello(
        { randbyets: this.client_randbyets, sni: this.sni, alpn: this.alpn });
      this.handshake_client_hello = hello.payload;
      await writer.write(hello.record);
      await this.receive_server_hello(reader);
      await this.tls12_handshake(reader, writer);
    } finally { reader.releaseLock(); writer.releaseLock(); }
  }
  async receive_server_hello(reader) {
    await this.receive_server_until(reader,
      async (record) => {
        const payload = record.payload;
        if (record.type != 0x16)
          throw new Error(`TLS record is not handshake type: ${record.type}`);
        const res = parse_server_handshake(payload);
        if (res.type == 0x02) {
          if (this.handshake_server_hello)
            throw new Error("TLS Server Hello repeated");
          console.log("TLS handshake Server Hello");
          this.server_hello = parse_server_hello(res.body);
          this.handshake_server_hello = payload;
        } else if (res.type == 0x0b) {
          if (this.handshake_server_certs)
            throw new Error("TLS Server Certificate repeated");
          console.log("TLS handshake Server Certificate");
          this.server_certs = parse_server_certs(res.body);
          this.handshake_server_certs = payload;
        } else if (res.type == 0x0c) {
          if (this.handshake_server_ecdhe)
            throw new Error("TLS Server KeyExchange repeated");
          console.log("TLS handshake Server KeyExchange");
          this.server_ecdhe = parse_server_ecdhe(res.body);
          this.handshake_server_ecdhe = payload;
        } else if (res.type == 0x0e) {
          console.log("TLS handshake Server HelloDone");
          this.server_done = true;
          this.handshake_server_done = payload;
          return true;
        } else {
          throw new Error(`TLS unexpected handshake type: ${res.type}`);
        }
      });
    console.log("TLS handshake", `cipher_suite:${this.server_hello.cipher}`,
      `ecdh_alg:${this.server_ecdhe.ecdh_alg}`, `sign_alg:${this.server_ecdhe.sign_alg}`,
      `alpn:${this.server_hello.alpn}`);
  }
  async tls12_handshake(reader, writer) {
    const ecdhe_keypair = await tls12_generate_keypair(this.server_ecdhe.ecdh_alg);
    const sharedkey = await tls12_generate_sharedkey(
      this.server_ecdhe.ecdh_alg, ecdhe_keypair, this.server_ecdhe.ecdh_pub);
    const client_ecdhe = build_client_record(build_client_handshake(chunkscat_arr8(
      [ ecdhe_keypair.pubraw.length ], ecdhe_keypair.pubraw), 0x10), 0x16);
    this.handshake_client_ecdhe = client_ecdhe.payload;
    this.ecdhe_keypair = ecdhe_keypair;
    const cipher = tls12_cipher_mapget(this.server_hello.cipher);
    const master_secret = await tls12_prf(sharedkey, "master secret",
      chunkscat_arr8(this.client_randbyets, this.server_hello.randbyets),
      48, cipher.id);
    const keyblock = await tls12_prf(master_secret, "key expansion",
      chunkscat_arr8(this.server_hello.randbyets, this.client_randbyets),
      cipher.keylen * 2 + cipher.ivlen * 2, cipher.id);
    this.crypto_keypair = await tls12_aesgcm_keypair(keyblock.slice(0, cipher.keylen),
      keyblock.slice(cipher.keylen, cipher.keylen * 2));
    this.encrypt_iv = keyblock.slice(cipher.keylen * 2,
      cipher.keylen * 2 + cipher.ivlen);
    this.decrypt_iv = keyblock.slice(cipher.keylen * 2 + cipher.ivlen,
      cipher.keylen * 2 + cipher.ivlen * 2);
    const client_verify_data = await tls12_prf(master_secret, "client finished",
      await tls12_digest(this.transcript(), cipher.id), 12, cipher.id);
    const client_finished = build_client_handshake(client_verify_data, 0x14);
    this.handshake_client_finished = client_finished;
    console.log("TLS handshake Client KeyExchange");
    await writer.write(client_ecdhe.record);
    console.log("TLS handshake Client CipherSpec");
    await writer.write(build_client_record([ 0x01 ], 0x14).record);
    console.log("TLS handshake Client Finished");
    await writer.write(build_client_record(
      await this.tls12_encrypt(client_finished, 0x16), 0x16).record);
    await this.receive_server_until(reader,
      async (record) => {
        const payload = record.payload;
        if (record.type == 0x14) {
          console.log("TLS handshake Server CipherSpec"); return false;
        }
        if (record.type != 0x16)
          throw new Error(`TLS record is not handshake type: ${record.type}`);
        const plaintext = await this.tls12_decrypt(record.payload, 0x16);
        const res = parse_server_handshake(plaintext);
        if (res.type == 0x14) {
          console.log("TLS handshake Server Finished");
          const server_verify_data = await tls12_prf(master_secret, "server finished",
            await tls12_digest(this.transcript(), cipher.id), 12, cipher.id);
          if (!constant_time_eq(res.body, server_verify_data))
            throw new Error("TLS Server Finished verify failed");
          this.handshake_ok = true; return true;
        } else { throw new Error(`TLS unexpected handshake type: ${res.type}`); }
      });
    console.log("TLS handshake OK!");
  }
  async read_chunk(reader) { return reader.read(); }
  async receive_server_until(reader, predicate) {
    while (true) {
      while (true) {
        const record = this.record_reader.get(); if (!record) break;
        const payload = record.payload;
        if (record.type == 0x15)
          throw new Error(`TLS Alert: ${payload[0]} ${payload[1]}`);
        if (await predicate(record)) return;
      }
      const { value, done } = await this.read_chunk(reader);
      if (done) throw new Error("TLS receive server is closed");
      this.record_reader.put(value);
    }
  }
  async tls12_encrypt(plaintext, type) {
    const seqbuf = new Uint8Array(8);
    new DataView(seqbuf.buffer).setBigUint64(0, this.client_seq++, false);
    const aad = chunkscat_arr8(seqbuf,
      [ type, 0x03, 0x03 ], uint16bearr8([ plaintext.length ]));
    const nonce = get_random(8);
    return chunkscat_arr8(nonce, await tls12_aesgcm_encrypt(this.crypto_keypair,
      chunkscat_arr8(this.encrypt_iv, nonce), plaintext, aad));
  }
  async tls12_decrypt(ciphertext, type) {
    const seqbuf = new Uint8Array(8);
    new DataView(seqbuf.buffer).setBigUint64(0, this.server_seq++, false);
    const aad = chunkscat_arr8(seqbuf,
      [ type, 0x03, 0x03 ], uint16bearr8([ ciphertext.length - 24 ]));
    const nonce = ciphertext.slice(0, 8);
    return await tls12_aesgcm_decrypt(this.crypto_keypair,
      chunkscat_arr8(this.decrypt_iv, nonce), ciphertext.slice(8), aad);
  }
  async write(data) {
    const plaintext = new Uint8Array(data); if (!plaintext.length) return;
    const writer = this.socket.writable.getWriter();
    try {
      for (let offset = 0; offset < plaintext.length; offset += 16384) {
        const chunk = plaintext.slice(offset, offset + 16384);
        const ciphertext = await this.tls12_encrypt(chunk, 0x17);
        await writer.write(build_client_record(ciphertext, 0x17).record);
      }
    } finally { writer.releaseLock(); }
  }
  async read() {
    while (true) {
      while (true) {
        const record = this.record_reader.get(); if (!record) break;
        const payload = record.payload;
        if (record.type == 0x15) {
          const plaintext = await this.tls12_decrypt(payload, 0x15);
          if (plaintext[0] == 1 && plaintext[1] == 0) {
            console.log("TLS alert is server close");
            return { value: null, done: true };
          } throw new Error(`TLS Alert: ${plaintext[0]} ${plaintext[1]}`);
        }
        if (record.type != 0x17)
          throw new Error(`TLS record is not application data: ${record.type}`);
        return { value: await this.tls12_decrypt(payload, 0x17), done: false };
      }
      const reader = this.socket.readable.getReader();
      try {
        const { value, done } = await this.read_chunk(reader);
        if (done) throw new Error("TLS server connection abort");
        this.record_reader.put(value);
      } finally { reader.releaseLock(); }
    }
  }
  close() { this.socket.close(); }
}

export class HTTP_Reader { /* http1.1 response reader */
  constructor() {
    this.buffer = new Uint8Array(0);
    this.status_code = null;
    this.reason_phrase = null;
    this.header = new Map();
    this.content_length = 0;
    this.length = 0;
    this.start_status = false;
  }
  start() {
    const x = textdecode(this.buffer);
    const e = x.match(/\r\n\r\n/); if (!e) return false;
    const y = x.slice(0, e?.index);
    const s = y.split("\r\n")[0].match(/^HTTP\/1.1 (\d+) (.*$)/);
    this.status_code = s?.[1]; this.reason_phrase = s?.[2];
    for (const h of y.split("\r\n").slice(1)) {
      const w = h.match(/: /); const k = h.slice(0, w?.index);
      const v = h.slice(w?.index + 2); this.header.set(k, v);
    }
    // {header}\r\n\r\n{hex}\r\n{body}\r\n...0\r\n\r\n => Transfer-Encoding: chunked
    // {header}\r\n\r\nvvvvvvvcccvvvvvvvvvvvvvvvvvvvvv => Content-Length: {size}
    if (this.header.get("Content-Length")) {
      this.content_length = parseInt(this.header.get("Content-Length"));
      if (Number.isNaN(this.content_length)) throw new Error("content length error");
    }
    this.buffer = this.buffer.slice(e?.[0].length + e?.index); return true;
  }
  put(chunk) {
     this.buffer = chunkscat_arr8(this.buffer, new Uint8Array(chunk));
     if (!this.start_status) this.start_status = this.start();
  }
  get() {
    if (!this.start_status) return null;
    const buffer = this.buffer;
    if (this.header.get("Transfer-Encoding") == "chunked") {
      const x = textdecode(buffer.slice(0, 24));
      const e = x.match(/^([0-9A-Fa-f]+)\r\n(\r\n)?/); if (!e) return null;
      const n = parseInt('0x' + e?.[1]);
      if (Number.isNaN(n)) throw new Error("chunked header length error");
      if (!n) {
        this.buffer = buffer.slice(e?.[0].length + 2);
        return { body: new Uint8Array(0), done: true };
      }
      const body = buffer.slice(e?.[0].length, e?.[0].length + n);
      if (body.length != n) return null;
      this.length += body.length;
      this.buffer = buffer.slice(e?.[0].length + n + 2);
      return { body: body, done: false };
    }
    if (this.header.get("Content-Length")) {
      const n = this.content_length - this.length;
      if (!n) return { body: new Uint8Array(0), done: true };
      if (n > buffer.length) {
        if (!buffer.length) return null;
        this.length += buffer.length;
        this.buffer = buffer.slice(buffer.length);
        return { body: buffer, done: false };
      }
      this.length += n;
      this.buffer = buffer.slice(n);
      return { body: buffer.slice(0, n), done: true };
    }
    this.length += buffer.length;
    this.buffer = buffer.slice(buffer.length);
    return { body: buffer, done: true };
  }
  over() { return this.buffer; };
}

////////////////////////////////////////////////////////////////////////////////////////////////////

// A simple proxy tunnel client implementation based on NodeJS/JavaScript.
//
// Copyright (C) 2026 - Public Free Software
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

export async function HTTP_Tunnel(socket, target_host, target_port, user, pass) {
  const auth = (user && pass) ?
    `Proxy-Authorization: Basic ${btoa(`${user}:${pass}`)}\r\n` : "";
  const req = `CONNECT ${target_host}:${target_port} HTTP/1.1\r\n`
    + `Host: ${target_host}:${target_port}\r\n`
    + `${auth}User-Agent: Mozilla/5.0\r\n` + `Connection: keep-alive\r\n\r\n`;
  const writer = socket.writable.getWriter(), reader = socket.readable.getReader();
  try {
    await writer.write(textencode(req));
    const { done, value } = await reader.read();
    if (done) throw "HTTP connect tunnel close";
    const x = textdecode(new Uint8Array(value));
    const e = x.match(/\r\n\r\n/); if (!e) throw "HTTP response header error";
    const y = x.slice(0, e?.index), s = y.split("\r\n")[0];
    console.log("HTTP response status:", s);
    if (s.split(" ")[1] != "200") throw "HTTP response code != 200 connection failed";
    console.log("HTTP connection OK!"); writer.releaseLock(); reader.releaseLock();
  } catch (error) {
    console.log(error); writer.releaseLock(); reader.releaseLock(); socket.close();
    return null;
  } return socket;
}

export async function Socks5_Tunnel(socket, target_host, target_port, user, pass) {
  const auth_method = (user && pass) ? new Uint8Array([ 0x05, 0x02, 0x00, 0x02 ])
    : new Uint8Array([ 0x05, 0x01, 0x00 ]);
  const writer = socket.writable.getWriter(), reader = socket.readable.getReader();
  const client_request = async () => {
    await writer.write(auth_method);
    const { value, done } = await reader.read();
    if (done) throw "Socks5 connect tunnel close";
    if (value.byteLength < 2) throw "Socks5 response method error";
    return new Uint8Array(value)[1];
  };
  const client_auth = async (method) => {
    if (method == 0x02) {
      if (!user|| !pass) throw "Socks5 requires authentication";
      user = textencode(user); pass = textencode(pass);
      await writer.write(new Uint8Array([ 0x01, user.length, ...user, pass.length, ...pass ]));
      const { value, done } = await reader.read();
      if (done || new Uint8Array(value)[1] !== 0x00) throw "Socks5 authentication failed";
    } else if (method != 0x00) throw `Socks5 authentication method error: ${method}`;
  };
  const client_connect = async () => {
    target_host = textencode(target_host);
    await writer.write(new Uint8Array([ 0x05, 0x01, 0x00, 0x03,
      target_host.length, ...target_host, target_port >> 8, target_port & 0xff ]));
    const { value, done } = await reader.read();
    if (done || new Uint8Array(value)[1] !== 0x00) throw "Socks5 connection failed";
  };
  try {
    await client_auth(await client_request()); await client_connect();
    console.log("Socks5 connection OK!"); writer.releaseLock(); reader.releaseLock();
  } catch (error) {
    console.log(error); writer.releaseLock(); reader.releaseLock(); socket.close();
    return null;
  } return socket;
}

////////////////////////////////////////////////////////////////////////////////////////////////////
