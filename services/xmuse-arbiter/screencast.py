"""Lease-gated Chrome DevTools screencast and its same-origin canvas viewer."""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import math
import os
import select
import socket
import ssl
import struct
import time
import urllib.parse
import urllib.request
from contextlib import closing, contextmanager, suppress
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable, Iterator


_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TIMEOUT = 8
_LEASE_INTERVAL = 0.5


def ws_accept_header(sec_key: str) -> str:
    digest = hashlib.sha1((sec_key + _WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _has_upgrade(headers: Any) -> bool:
    tokens = headers.get("Connection", "").lower().split(",")
    return "upgrade" in map(str.strip, tokens) and headers.get("Upgrade", "").lower().strip() == "websocket"


def _accept_viewer(handler: BaseHTTPRequestHandler) -> bool:
    headers = handler.headers
    key = headers.get("Sec-WebSocket-Key", "").strip()
    try:
        valid_key = len(base64.b64decode(key, validate=True)) == 16
    except ValueError:
        valid_key = False
    if not valid_key or not _has_upgrade(headers) or headers.get("Sec-WebSocket-Version") != "13":
        handler.send_error(400, "Invalid WebSocket handshake")
        return False
    handler.protocol_version = "HTTP/1.1"
    handler.close_connection = True
    handler.send_response(101)
    handler.send_header("Upgrade", "websocket")
    handler.send_header("Connection", "Upgrade")
    handler.send_header("Sec-WebSocket-Accept", ws_accept_header(key))
    handler.end_headers()
    return True


def take_buffered(sock: socket.socket, reader: Any) -> bytes:
    """Drain HTTP read-ahead once, without waiting for the next WebSocket frame."""
    timeout = sock.gettimeout()
    sock.setblocking(False)
    try:
        return reader.read(len(reader.peek(1)))
    except ssl.SSLWantReadError:
        return b""
    finally:
        sock.settimeout(timeout)


def _xor(payload: bytes, mask: bytes) -> bytes:
    return bytes(value ^ mask[i % 4] for i, value in enumerate(payload))


class _WebSocket:
    """Incremental RFC 6455 framing. Either peer can pause mid-frame without blocking the other."""

    def __init__(self, sock: socket.socket, reader: Any, *, client: bool):
        self.sock = sock
        self.client = client
        self.limit = 16 * 1024 * 1024 if client else 1024 * 1024
        self.buffer = bytearray(take_buffered(sock, reader))
        self.fragments = bytearray()
        self.fragment_opcode = 0
        self.closed = False
        sock.settimeout(_TIMEOUT)

    def _write(self, opcode: int, data: bytes) -> None:
        size = len(data)
        mask_bit = 0x80 if self.client else 0
        if size < 126:
            length = bytes([mask_bit | size])
        elif size < 65536:
            length = struct.pack("!BH", mask_bit | 126, size)
        else:
            length = struct.pack("!BQ", mask_bit | 127, size)
        if self.client:
            mask = os.urandom(4)
            data = mask + _xor(data, mask)
        self.sock.sendall(bytes([0x80 | opcode]) + length + data)

    def send(self, message: dict[str, Any]) -> None:
        self._write(1, json.dumps(message, separators=(",", ":"), allow_nan=False).encode())

    def close(self, code: int = 1000) -> None:
        if not self.closed:
            self.closed = True
            with suppress(OSError):
                self._write(8, struct.pack("!H", code))

    def _fail(self, code: int = 1002) -> None:
        self.close(code)
        raise ConnectionError("Invalid WebSocket frame")

    def _frame_size(self, flags: int, offset: int) -> int:
        size = self.buffer[1] & 0x7f
        if offset > 2:
            size = int.from_bytes(self.buffer[2:offset], "big")
            minimum = 126 if offset == 4 else 65536
            if not minimum <= size < 1 << 63:
                self._fail()
        if flags & 8:
            if not flags & 0x80 or size > 125:
                self._fail()
        elif size + len(self.fragments) > self.limit:
            self._fail(1009)
        return size

    def _take_frame(self) -> tuple[int, bytes] | None:
        buf = self.buffer
        if len(buf) < 2:
            return None
        flags, length = buf[0], buf[1]
        if flags & 0x70 or bool(length & 0x80) == self.client:
            self._fail()
        offset = {126: 4, 127: 10}.get(length & 0x7f, 2)
        if len(buf) < offset:
            return None
        size = self._frame_size(flags, offset)
        start = offset if self.client else offset + 4
        end = start + size
        if len(buf) < end:
            return None
        data = bytes(buf[start:end])
        if not self.client:
            data = _xor(data, buf[offset:start])
        del buf[:end]
        return flags, data

    def _validate_close(self, data: bytes) -> None:
        if len(data) == 1:
            self._fail()
        if data:
            code = int.from_bytes(data[:2], "big")
            if not (1000 <= code <= 1014 or 3000 <= code <= 4999) or code in (1004, 1005, 1006):
                self._fail()
            try:
                data[2:].decode("utf-8")
            except UnicodeDecodeError:
                self._fail(1007)

    def _control(self, opcode: int, data: bytes) -> None:
        if opcode == 8:
            self._validate_close(data)
            self.closed = True
            self._write(8, data)
            raise EOFError
        if opcode == 9:
            self._write(10, data)
        elif opcode != 10:
            self._fail()

    def messages(self) -> Iterator[dict[str, Any]]:
        while (frame := self._take_frame()) is not None:
            flags, data = frame
            opcode = flags & 0x0f
            if opcode >= 8:
                self._control(opcode, data)
                continue
            # 分片过程中只接受续帧，控制帧可以穿插。
            allowed = (0,) if self.fragment_opcode else (1, 2)
            if opcode not in allowed:
                self._fail()
            if not flags & 0x80:
                self.fragment_opcode = self.fragment_opcode or opcode
                self.fragments.extend(data)
                continue
            if self.fragment_opcode:
                data = bytes(self.fragments) + data
                self.fragments.clear()
                self.fragment_opcode = 0
            try:
                message = json.loads(data.decode("utf-8"))
            except ValueError:
                self._fail(1007)
            if not isinstance(message, dict):
                self._fail(1003)
            yield message

    def read(self) -> None:
        chunk = self.sock.recv(65536)
        if not chunk:
            self.closed = True
            raise EOFError
        self.buffer.extend(chunk)


def devtools_request(url: str, *, method: str = "GET") -> urllib.request.Request:
    req = urllib.request.Request(url, method=method)
    parts = urllib.parse.urlsplit(url)
    if parts.hostname and parts.hostname != "localhost":
        try:
            ipaddress.ip_address(parts.hostname)
        except ValueError:
            # Chromium accepts only localhost or a literal IP in the DevTools Host header.
            port = parts.port or (443 if parts.scheme == "https" else 80)
            req.add_header("Host", f"localhost:{port}")
    return req


def _discover_cdp(url: str) -> str:
    base = urllib.parse.urlsplit(url)
    request = devtools_request(base._replace(path=base.path.rstrip("/") + "/json/version").geturl())
    with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
        endpoint = urllib.parse.urlsplit(json.load(response)["webSocketDebuggerUrl"])
    # /json/version 会把请求的 Host 写回调试地址，localhost 在容器内指向仲裁器自身。
    if endpoint.hostname == "localhost" and request.get_header("Host"):
        endpoint = endpoint._replace(netloc=base.netloc)
    return endpoint.geturl()


@contextmanager
def _open_chrome(cdp_url: str) -> Iterator[_WebSocket]:
    if cdp_url.startswith(("http://", "https://")):
        cdp_url = _discover_cdp(cdp_url)
    parts = urllib.parse.urlsplit(cdp_url)
    if parts.scheme not in ("ws", "wss") or not parts.hostname:
        raise ValueError("Invalid CDP WebSocket URL")
    connection = http.client.HTTPSConnection if parts.scheme == "wss" else http.client.HTTPConnection
    path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    with closing(connection(parts.hostname, parts.port, timeout=_TIMEOUT)) as conn:
        conn.request("GET", path, headers={
            "Upgrade": "websocket", "Connection": "Upgrade",
            "Sec-WebSocket-Key": key, "Sec-WebSocket-Version": "13",
        })
        with conn.getresponse() as response:
            if (
                response.status != 101 or not _has_upgrade(response.headers) or conn.sock is None
                or response.getheader("Sec-WebSocket-Accept") != ws_accept_header(key)
            ):
                raise ConnectionError("CDP WebSocket upgrade failed")
            chrome = _WebSocket(conn.sock, response.fp, client=True)
            try:
                yield chrome
            finally:
                chrome.close()


_JPEG = {"format": "jpeg", "quality": 75}


def _choose_page(targets: list[dict[str, Any]], preferred_url: str) -> dict[str, Any] | None:
    pages = [
        target for target in targets if target["type"] == "page"
        and not target.get("url", "").startswith(("devtools://", "chrome-extension://"))
    ]
    if not pages:
        return None
    visible = [page for page in pages if page.get("url") not in (None, "", "about:blank")]
    for page in visible:
        if page["url"] == preferred_url:
            return page
    return (visible or pages)[0]


def _key_params(message: dict) -> dict:
    event = message.get("event")
    if event not in ("rawKeyDown", "keyUp", "char"):
        raise ValueError("invalid key event")
    params = {"type": event}
    for field in ("key", "code", "text", "windowsVirtualKeyCode"):
        if field in message:
            expected = int if field == "windowsVirtualKeyCode" else str
            if type(message[field]) is not expected:
                raise ValueError("invalid key field")
            params[field] = message[field]
    return params


def _mouse_params(message: dict) -> dict:
    event = message.get("event")
    if event not in ("mousePressed", "mouseReleased", "mouseMoved"):
        raise ValueError("invalid mouse event")
    button = message.get("button", "none" if event == "mouseMoved" else "left")
    if button not in ("none", "left", "middle", "right", "back", "forward"):
        raise ValueError("invalid mouse button")
    params = {"type": event, "button": button}
    for field in ("buttons", "clickCount"):
        if field in message:
            if type(message[field]) is not int:
                raise ValueError("invalid button state")
            params[field] = message[field]
    return params


def _dispatch_event(message: dict) -> tuple[str, dict]:
    modifiers = message.get("modifiers", 0)
    if type(modifiers) is not int or not 0 <= modifiers <= 15:
        raise ValueError("invalid modifiers")
    if message["type"] == "key":
        return "Input.dispatchKeyEvent", {**_key_params(message), "modifiers": modifiers}
    if message["type"] == "wheel":
        params = {"type": "mouseWheel"}
        coordinates = ("x", "y", "deltaX", "deltaY")
    else:
        params = _mouse_params(message)
        coordinates = ("x", "y")
    for field in coordinates:
        value = message.get(field)
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError("invalid coordinate")
        params[field] = value
    return "Input.dispatchMouseEvent", {**params, "modifiers": modifiers}


def _input_command(message: dict) -> tuple[str, dict]:
    """Allow only viewer controls. Never pass through arbitrary CDP calls."""
    kind = message.get("type")
    if kind in ("mouse", "wheel", "key"):
        return _dispatch_event(message)
    if kind == "text" and isinstance(message.get("text"), str):
        return "Input.insertText", {"text": message["text"]}
    if kind == "reload":
        return "Page.reload", {}
    if kind == "navigate":
        url = message.get("url")
        parts = urllib.parse.urlsplit(url) if isinstance(url, str) else None
        if not parts or parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("invalid URL")
        return "Page.navigate", {"url": url}
    raise ValueError("invalid input")


class _Screencast:
    """One HTTP worker owns both sockets and all CDP request ids for this viewer."""

    def __init__(self, viewer: _WebSocket, chrome: _WebSocket, arbiter: Any, cell: dict[str, Any]):
        self.viewer = viewer
        self.chrome = chrome
        self.arbiter = arbiter
        self.cell_id = cell["cell_id"]
        self.epoch = cell["epoch"]
        self.url = cell["url"]
        self.title = cell["title"]
        self.session_id = ""
        self.request_id = 0
        self.pending: dict[int, Callable] = {}
        self.snapshot_id: int | None = None
        self.masked = False
        self.started = False
        self.deadline = time.monotonic() + _TIMEOUT
        self.last_heartbeat = float("-inf")

    def _call(self, method: str, params: dict | None = None, *, then: Callable | None = None) -> int:
        self.request_id += 1
        command = {"id": self.request_id, "method": method, "params": params or {}}
        if self.session_id:
            command["sessionId"] = self.session_id
        if then:
            self.pending[self.request_id] = then
        self.chrome.send(command)
        return self.request_id

    def _targets(self, result: dict) -> None:
        page = _choose_page(result["targetInfos"], self.url)
        if page:
            self._attach(page)
        else:
            self._call("Target.createTarget", {"url": "about:blank"}, then=self._attach)

    def _attach(self, page: dict) -> None:
        self.url = page.get("url") or "about:blank"
        self.title = page.get("title", "")
        self._call("Target.attachToTarget", {"targetId": page["targetId"], "flatten": True}, then=self._start)

    def _start(self, result: dict) -> None:
        self.session_id = result["sessionId"]
        self._call("Page.enable")
        self._call(
            "Page.startScreencast",
            {**_JPEG, "maxWidth": 1280, "maxHeight": 720, "everyNthFrame": 1},
            then=self._ready,
        )

    def _ready(self, _result: dict) -> None:
        self.started = True
        self._refresh(self.arbiter.get_cell(self.cell_id))

    def _refresh(self, cell: dict) -> None:
        if cell["vault_filled_unsubmitted"]:
            self._publish(cell, "masked")
        else:
            # 静止页面可能一直没有重绘，首次打开和解除遮罩时主动取一帧。
            self.masked = False
            self.deadline = time.monotonic() + _TIMEOUT
            self.snapshot_id = self._call("Page.captureScreenshot", _JPEG)

    def _publish(self, cell: dict, kind: str, **fields: Any) -> None:
        self.epoch = cell["epoch"]
        if cell["vault_filled_unsubmitted"] and kind in ("frame", "meta", "masked"):
            self.masked = True
            self.snapshot_id = None
            kind = "masked"
            fields = {"reason": "vault_filled_unsubmitted"}
        elif kind in ("frame", "meta"):
            fields.update(url=self.url, title=self.title)
        self.viewer.send({"type": kind, "interactive": cell["interactive"], "epoch": self.epoch, **fields})

    def _frame(self, params: dict) -> None:
        metadata = params.get("metadata", {})
        cell = self.arbiter.get_cell(self.cell_id)
        self.masked = cell["vault_filled_unsubmitted"]
        self._publish(
            cell, "frame", data=params["data"],
            width=metadata.get("deviceWidth"), height=metadata.get("deviceHeight"),
        )

    def _reply(self, message: dict) -> None:
        request_id = message["id"]
        callback = self.pending.pop(request_id, None)
        if "error" in message:
            if not self.started or request_id == self.snapshot_id:
                raise ConnectionError("Cannot start CDP screencast")
            self._publish(self.arbiter.get_cell(self.cell_id), "rejected", reason="cdp_error")
        elif callback:
            callback(message["result"])
        elif request_id == self.snapshot_id:
            self.snapshot_id = None
            self._frame(message["result"])

    def _on_chrome(self, message: dict) -> None:
        if message.get("sessionId") and message["sessionId"] != self.session_id:
            return
        if "id" in message:
            self._reply(message)
            return
        method = message.get("method")
        params = message.get("params", {})
        if method == "Page.screencastFrame":
            self._call("Page.screencastFrameAck", {"sessionId": params["sessionId"]})
            self.snapshot_id = None
            self._frame(params)
        elif method == "Page.frameNavigated" and not params["frame"].get("parentId"):
            self.url = params["frame"]["url"]
            self._publish(self.arbiter.get_cell(self.cell_id), "meta")
        elif method == "Inspector.detached" or (
            method == "Target.detachedFromTarget" and params.get("sessionId") == self.session_id
        ):
            raise EOFError

    def _has_control(self, cell: dict, epoch: int | None) -> bool:
        if cell["holder"] != "HUMAN":
            self._publish(cell, "rejected", reason="watch_only")
            return False
        if epoch is not None and cell["epoch"] != epoch:
            self._publish(cell, "rejected", reason="stale_epoch")
            return False
        if not self.started:
            self._publish(cell, "rejected", reason="not_ready")
            return False
        return True

    def _history(self, result: dict, offset: int, epoch: int) -> None:
        # 查询历史与实际跳转之间可能已经交还控制权。
        if not self._has_control(self.arbiter.get_cell(self.cell_id), epoch):
            return
        index = result["currentIndex"] + offset
        entries = result["entries"]
        if 0 <= index < len(entries):
            self._call("Page.navigateToHistoryEntry", {"entryId": entries[index]["id"]})

    def _on_viewer(self, message: dict) -> None:
        cell = self.arbiter.get_cell(self.cell_id)
        kind = message.get("type")
        if kind == "ping" and cell["holder"] != "HUMAN":
            self._publish(cell, "pong")
            return
        if not self._has_control(cell, message.get("epoch")):
            return
        epoch = cell["epoch"]
        now = time.monotonic()
        if now - self.last_heartbeat >= 5:
            cell = self.arbiter.mark_viewer_heartbeat(self.cell_id)
            if not self._has_control(cell, epoch):
                return
            self.last_heartbeat = now
        if kind == "ping":
            self._publish(cell, "pong")
        elif kind in ("back", "forward"):
            offset = -1 if kind == "back" else 1
            self._call("Page.getNavigationHistory", then=lambda result: self._history(result, offset, epoch))
        else:
            try:
                method, params = _input_command(message)
            except (ValueError, OverflowError):
                self._publish(cell, "rejected", reason="invalid_url" if kind == "navigate" else "invalid_input")
                return
            self._call(method, params)

    def _check_lease(self) -> None:
        # 静止页面也要及时撤下像素、恢复画面并切换操作权限。
        cell = self.arbiter.get_cell(self.cell_id)
        if self.masked != cell["vault_filled_unsubmitted"]:
            self._refresh(cell)
        elif self.epoch != cell["epoch"]:
            self._publish(cell, "meta")

    def _relay(self) -> None:
        peers = {self.chrome.sock: self.chrome, self.viewer.sock: self.viewer}
        check_at = time.monotonic() + _LEASE_INTERVAL
        while True:
            for message in self.chrome.messages():
                self._on_chrome(message)
            for message in self.viewer.messages():
                self._on_viewer(message)
            now = time.monotonic()
            if (not self.started or self.snapshot_id is not None) and now > self.deadline:
                raise TimeoutError("CDP screencast startup timed out")
            if self.started and now >= check_at:
                self._check_lease()
                check_at = now + _LEASE_INTERVAL
            upstream = self.chrome.sock
            if isinstance(upstream, ssl.SSLSocket) and upstream.pending():
                self.chrome.read()
                continue
            readable, _, _ = select.select(list(peers), [], [], _LEASE_INTERVAL)
            for sock in readable:
                peers[sock].read()

    def run(self) -> None:
        self._call("Target.getTargets", then=self._targets)
        try:
            self._relay()
        finally:
            if self.session_id and not self.chrome.closed:
                with suppress(OSError):
                    self._call("Page.stopScreencast")


def serve_cdp_screencast_ws(handler: BaseHTTPRequestHandler, arbiter: Any, cell: dict[str, Any]) -> None:
    if not _accept_viewer(handler):
        return
    viewer = _WebSocket(handler.connection, handler.rfile, client=False)
    try:
        with _open_chrome(cell["cdp_url"]) as chrome:
            _Screencast(viewer, chrome, arbiter, cell).run()
    except EOFError:
        pass
    except (OSError, http.client.HTTPException, RuntimeError, KeyError, ValueError, TypeError):
        # 升级完成后只能用关闭码反馈错误，不能向帧流写入 HTTP 错误页或 CDP 内容。
        viewer.close(1011)
    finally:
        viewer.close()


def render_live_player_html(cell: dict[str, Any], public_ws_origin: str) -> str:
    flag = str(cell["interactive"]).lower()
    url = f"{public_ws_origin}/api/browser/cells/{cell['cell_id']}/live/ws?interactive={flag}&epoch={cell['epoch']}"
    # Host 来自 HTTP 请求，不能让它结束内联脚本。
    return _PLAYER.replace("__WS_URL__", json.dumps(url).replace("<", "\\u003c"))


_PLAYER = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Chrome 实时画面</title>
<style>
* { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
body { margin: 0; height: 100dvh; display: grid; grid-template-rows: auto minmax(0, 1fr);
  font: 13px -apple-system, BlinkMacSystemFont, "PingFang SC", system-ui, sans-serif;
  color: #1B1F1A; background: #F3FBF0; }
header { display: flex; align-items: center; gap: 6px; padding: 8px 12px;
  background: #FFFFFF; border-bottom: 1px solid rgba(28,32,27,0.08); }
#status { color: #5B635C; display: flex; align-items: center; gap: 6px; min-width: 56px; }
#status::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: #939B90; }
#status.live::before { background: #3E7E18; }
#mode { background: #EAF7E5; color: #2D6F1B; padding: 4px 9px; border-radius: 99px; font-size: 12px; }
#mode.human { color: #8D3D25; background: #FCF1E8; box-shadow: inset 3px 0 #C96A4B; }
button, input { border: 1px solid rgba(28,32,27,0.08); border-radius: 8px; font: inherit;
  background: #FFFFFF; padding: 6px 9px; color: inherit; }
button:enabled { cursor: pointer; }
button:disabled { color: #838B80; }
@media (hover: hover) { button:enabled:hover { background: #EAF7E5; } }
:focus-visible { outline: 2px solid #3E7E18; outline-offset: 1px; }
input { flex: 1; min-width: 0; color: #424A41; background: #F6F7F5; text-overflow: ellipsis; }
@media (max-width: 500px) {
  header { flex-wrap: wrap; padding: 6px 8px; }
  input { order: 1; flex-basis: 100%; font-size: 16px; }
  #mode { margin-left: auto; }
}
main { position: relative; display: grid; place-items: center; container-type: size; overflow: hidden; }
canvas { width: min(100cqw, calc(100cqh * var(--ratio, 1))); height: auto; touch-action: none; }
#notice { padding: 20px; text-align: center; color: #5B635C; line-height: 1.7; }
#keyboard { position: absolute; top: 0; left: 0; width: 1px; height: 1px; opacity: 0; pointer-events: none; }
</style>
</head>
<body>
<header>
  <span id="status" role="status">连接中</span>
  <button disabled data-action="back">后退</button>
  <button disabled data-action="forward">前进</button>
  <button disabled data-action="reload">刷新</button>
  <input disabled id="address" aria-label="页面地址" type="url" spellcheck="false" autocomplete="off" placeholder="https://">
  <span id="mode">围观只读</span>
</header>
<main>
  <canvas hidden aria-label="Chrome 实时画面"></canvas>
  <textarea disabled id="keyboard" aria-label="远程键盘" autocomplete="off" spellcheck="false"></textarea>
  <div id="notice" role="status">正在连接浏览器</div>
</main>
<script>
const wsUrl = __WS_URL__;
const canvas = document.querySelector('canvas');
const ctx = canvas.getContext('2d');
const address = document.getElementById('address');
const keyboard = document.getElementById('keyboard');
const notice = document.getElementById('notice');
const statusLabel = document.getElementById('status');
const mode = document.getElementById('mode');
const controls = document.querySelectorAll('button, input, textarea');
let socket, retryTimer, epoch, deviceWidth, deviceHeight;
let interactive = false, retry = 500, generation = 0, lastDrawn = 0, sequence = 0;

function setControl(enabled) {
  if (interactive === enabled) return;
  interactive = enabled;
  controls.forEach(el => el.disabled = !enabled);
  mode.textContent = enabled ? '人工接管' : '围观只读';
  mode.classList.toggle('human', enabled);
}
function hideFrame(text) {
  generation++;
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  canvas.hidden = true;
  notice.textContent = text;
  notice.hidden = false;
}
function draw(frame) {
  const image = new Image();
  const id = ++sequence, version = generation;
  image.onload = () => {
    // 过期的解码任务不能覆盖新帧或解除盲填遮罩。
    if (version !== generation || id <= lastDrawn) return;
    lastDrawn = id;
    deviceWidth = frame.width || image.naturalWidth;
    deviceHeight = frame.height || image.naturalHeight;
    if (canvas.hidden || canvas.width !== image.naturalWidth || canvas.height !== image.naturalHeight) {
      canvas.width = image.naturalWidth;
      canvas.height = image.naturalHeight;
      canvas.style.setProperty('--ratio', canvas.width / canvas.height);
    }
    ctx.drawImage(image, 0, 0);
    notice.hidden = true;
    canvas.hidden = false;
  };
  image.onerror = () => {
    if (version === generation && id > lastDrawn) hideFrame('无法显示画面，正在等待下一帧');
  };
  image.src = 'data:image/jpeg;base64,' + frame.data;
}
function connect() {
  socket = new WebSocket(wsUrl);
  socket.onmessage = event => {
    const msg = JSON.parse(event.data);
    retry = 500;
    statusLabel.textContent = '已连接';
    statusLabel.classList.add('live');
    epoch = msg.epoch;
    setControl(msg.interactive === true);
    if (msg.url && document.activeElement !== address) address.value = msg.url;
    if (msg.title) document.title = msg.title;
    if (msg.type === 'masked') hideFrame('凭据已盲填，提交前画面已隐藏');
    if (msg.type === 'frame') draw(msg);
    if (msg.type === 'rejected' && msg.reason === 'invalid_url') {
      address.setCustomValidity('请输入 http:// 或 https:// 网址');
      address.reportValidity();
    }
  };
  socket.onclose = () => {
    setControl(false);
    hideFrame('连接已断开，正在重新连接');
    statusLabel.textContent = '重连中';
    statusLabel.classList.remove('live');
    retryTimer = setTimeout(connect, retry);
    retry = Math.min(retry * 2, 10000);
  };
}
function send(type, fields = {}) {
  if (interactive && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({type, epoch, ...fields}));
}
document.querySelectorAll('button').forEach(button => {
  button.onclick = () => send(button.dataset.action);
});
address.oninput = () => address.setCustomValidity('');
address.onkeydown = e => {
  if (e.key === 'Enter' && !e.isComposing) {
    send('navigate', {url: address.value.trim()});
    address.blur();
  }
};
function modifiers(e) {
  return Number(e.altKey) + 2 * e.ctrlKey + 4 * e.metaKey + 8 * e.shiftKey;
}
function position(e) {
  const rect = canvas.getBoundingClientRect();
  return {x: (e.clientX - rect.left) * deviceWidth / rect.width,
          y: (e.clientY - rect.top) * deviceHeight / rect.height, modifiers: modifiers(e)};
}
const mouseEvents = {pointerdown: 'mousePressed', pointerup: 'mouseReleased', pointermove: 'mouseMoved'};
for (const [name, event] of Object.entries(mouseEvents)) {
  canvas.addEventListener(name, e => {
    if (!interactive) return;
    if (name === 'pointerdown') {
      e.preventDefault();
      canvas.setPointerCapture(e.pointerId);
      keyboard.focus({preventScroll: true});
    }
    const button = ['left', 'middle', 'right', 'back', 'forward'][e.button] || 'none';
    send('mouse', {event, ...position(e), button, buttons: e.buttons, clickCount: name === 'pointermove' ? 0 : 1});
  });
}
canvas.oncontextmenu = e => { if (interactive) e.preventDefault(); };
canvas.addEventListener('wheel', e => {
  if (!interactive) return;
  e.preventDefault();
  send('wheel', {...position(e), deltaX: e.deltaX, deltaY: e.deltaY});
}, {passive: false});
function keyEvent(e) {
  if (!interactive || e.isComposing || e.keyCode === 229) return;
  const fields = {key: e.key, code: e.code, windowsVirtualKeyCode: e.keyCode, modifiers: modifiers(e)};
  send('key', {...fields, event: e.type === 'keydown' ? 'rawKeyDown' : 'keyUp'});
  if (e.type !== 'keydown' || ((e.metaKey || e.ctrlKey) && e.code === 'KeyV')) return;
  e.preventDefault();
  const text = e.key === 'Enter' ? '\\r' : e.key;
  if (text.length === 1 && !e.ctrlKey && !e.metaKey) send('key', {...fields, event: 'char', text});
}
keyboard.onkeydown = keyboard.onkeyup = keyEvent;
keyboard.oninput = keyboard.oncompositionend = e => {
  if (e.isComposing || !keyboard.value) return;
  send('text', {text: keyboard.value});
  keyboard.value = '';
};
window.addEventListener('pagehide', () => {
  clearTimeout(retryTimer);
  socket.onclose = null;
  socket.close();
});
window.addEventListener('pageshow', e => { if (e.persisted) connect(); });
connect();
</script>
</body>
</html>"""
