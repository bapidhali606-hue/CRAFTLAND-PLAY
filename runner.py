# runner.py
import asyncio, secrets, socket, time
import RishuXMaJor as R
from RishuXMaJor import (
    oauth, major_login, get_login_data, patch_account_id,
    tcp_heartbeat_loop, parse_proto, first, to_int, to_str,
    pkt_hello, pkt_ack, pkt_3043, pkt_auth448, pkt_ping,
    decode_header, aes_encrypt, resolve_host_cloudflare
)
from RishuxImp import TCP_HEARTBEAT_INTERVAL, UDP_CLIENT_VERSION, PRESET_53

# ── FIXED IMPORT ──
from craftland import match_start_plain, find_udp_info, room_match_id, big_ints

_PING_BASE = 0xFFFFFFFF
PING_DURATION = 60.0

class AccountBot:
    def __init__(self, uid, password, map_code, target=1000, on_log=None):
        self.uid = str(uid)
        self.password = password
        self.map_code = map_code
        self.target = target
        self.status = "idle"
        self.live_sessions = 0
        self.on_log = on_log or (lambda m: None)
        self._session = None
        self._stop_evt = asyncio.Event()
        self._udp_tasks = set()

    async def _login(self):
        if self._session and time.time() - self._session["t"] < 1500:
            return self._session
        self.on_log(f"[{self.uid}] login…")
        oid, at = oauth(self.uid, self.password)
        jwt, sk, siv, acc_id, kts = major_login(oid, at, "4")
        gld = get_login_data(jwt, oid, "4")
        self._session = {"jwt": jwt, "sk": sk, "siv": siv, "acc_id": acc_id, "kts": kts, "gld": gld, "t": time.time()}
        self.on_log(f"[{self.uid}] login ok · acc_id={acc_id}")
        return self._session

    def _frame(self, opcode_hex, plain, sess):
        enc = aes_encrypt(plain, sess["sk"], sess["siv"])
        return bytes.fromhex(opcode_hex) + len(enc).to_bytes(4, "big") + enc

    async def _play_one(self):
        sess = await self._login()
        ms = match_start_plain(sess["acc_id"], self.map_code)

        host, port = sess["gld"]["online"].rsplit(":", 1)
        ip = await resolve_host_cloudflare(host)
        reader, writer = await asyncio.open_connection(ip, int(port))
        fr = R.FrameReader(reader)
        stop_hb = asyncio.Event()
        hb_task = None
        join_evt = asyncio.Event()

        try:
            auth_enc = aes_encrypt(sess["jwt"].encode(), sess["sk"], sess["siv"])
            writer.write(
                bytes([0x83, R._region_byte(sess["gld"]["region"])])
                + int(sess["acc_id"]).to_bytes(8, "big")
                + int(sess["kts"]).to_bytes(4, "big")
                + bytes(4)
                + len(auth_enc).to_bytes(4, "big") + auth_enc
            )
            await writer.drain()

            # Wait 3s for auth
            t0 = time.time()
            while time.time() - t0 < 3.0:
                await fr.next_frame(timeout=0.5)

            # 1d14
            inner = R._fv(1, 3) + R._fs(2, "2019121269") + R._fv(3, 2) + R._fv(4, 1)
            writer.write(self._frame("1d14", R._fv(1, 6) + bytes([0x12, len(inner)]) + inner, sess))
            await writer.drain()
            await asyncio.sleep(0.4)

            # preload 0e14/0820
            writer.write(self._frame("0e14", bytes.fromhex("0820"), sess))
            await writer.drain()
            t0 = time.time()
            while time.time() - t0 < 10:
                f = await fr.next_frame(timeout=0.5)
                if not f: continue
                op, payload = f
                if op.hex() == "0e00":
                    top = parse_proto(payload)
                    if to_int(first(top, 4)) == 32:
                        break

            # match-start 0e14
            writer.write(self._frame("0e14", ms, sess))
            await writer.drain()

            hb_task = asyncio.create_task(tcp_heartbeat_loop(writer, sess["sk"], sess["siv"], stop_hb, TCP_HEARTBEAT_INTERVAL))

            got = None
            last_payload = b""
            last_op = b""
            t0 = time.time()
            while time.time() - t0 < 90 and not got:
                f = await fr.next_frame(timeout=1.0)
                if not f: continue
                op, payload = f
                if op.hex() in ("0b00", "0c00", "1e00"):
                    raise RuntimeError("server disconnected")
                
                got = find_udp_info(payload, self.map_code)
                if got:
                    last_payload = payload
                    last_op = op
                    break
            
            if not got:
                raise RuntimeError("no UDP info in 90s")

            extra = {"device_fingerprint": self.map_code}
            
            # Extract match_id using craftland helpers
            room_mid = room_match_id(last_payload)
            cands = []
            for path, v in big_ints(last_payload):
                if v not in [c[1] for c in cands]: cands.append((f"{last_op.hex()}:{path}", v))
            
            match_id = got.get("match_id") or room_mid or (cands[0][1] if cands else 0)
            if not match_id: raise RuntimeError("Could not find match_id")

            uh, up = got["server"].rsplit(":", 1)
            udp_task = asyncio.create_task(self._udp_session(
                host=uh, port=int(up), key_hex=got["udp_key"], player_id=sess["acc_id"],
                match_id=match_id, mask=got["mask"], extra448=extra, join_evt=join_evt
            ))
            self._udp_tasks.add(udp_task)
            udp_task.add_done_callback(self._udp_tasks.discard)

            try:
                await asyncio.wait_for(join_evt.wait(), timeout=45)
                self.on_log(f"[{self.uid}] ✓ joined — waiting 3s")
                await asyncio.sleep(3.0)  # The 3-second wait
                return True
            except asyncio.TimeoutError:
                udp_task.cancel()
                return False

        finally:
            stop_hb.set()
            if hb_task:
                try: await asyncio.wait_for(hb_task, timeout=2.0)
                except Exception: pass
            try:
                writer.close()
                await writer.wait_closed()
            except Exception: pass

    async def _udp_session(self, host, port, key_hex, player_id, match_id, mask, extra448, join_evt):
        try: key = bytes.fromhex(key_hex)
        except Exception: return
        if len(key) != 16: return

        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        except OSError: pass
        sock.setblocking(False)
        try: sock.bind(("0.0.0.0", 0))
        except OSError: pass
        resolved = await resolve_host_cloudflare(host)
        try: sock.connect((resolved, port))
        except OSError: return

        self.live_sessions += 1
        stop = asyncio.Event()
        recv_q = asyncio.Queue(maxsize=2000)
        orders = set()
        state = {"ack_next": 0, "ack_sent": 0, "joined": False, "last_game_rx": time.time(), "last_rx": time.time()}

        suffix = str(10000 + secrets.randbelow(90000))
        hello = pkt_hello(str(player_id), suffix, key, mask)
        j1 = pkt_3043(1, player_id, match_id, key, mask, 0, 0x5C)
        j2 = pkt_3043(2, player_id, match_id, key, mask, 1, 0x5E)

        kw = dict(PRESET_53)
        kw.update({k: v for k, v in (extra448 or {}).items() if k != "hot_update_url"})
        a448 = pkt_auth448("", key, mask, player_id, match_id, UDP_CLIENT_VERSION, order_id=2, **kw)

        async def send(pkt):
            try: await loop.sock_sendall(sock, pkt)
            except OSError: pass

        async def recv_loop():
            while not stop.is_set():
                try:
                    pkt, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 65536), timeout=0.5)
                except asyncio.TimeoutError: continue
                except OSError: break
                state["last_rx"] = time.time()
                try: recv_q.put_nowait(pkt)
                except asyncio.QueueFull: pass

        async def handle(pkt):
            h = decode_header(pkt, key, mask)
            if not h: return None
            cmd = h["cmd"]
            oid = h.get("orderId")
            if cmd not in (1, 2, 3): state["last_game_rx"] = time.time()
            if cmd == 4:
                stop.set()
                return cmd
            if oid is not None and cmd != 2 and (h.get("sendOption") == 2 or (h["flags"] & 1)):
                orders.add(oid)
                while state["ack_next"] in orders: state["ack_next"] += 1
                if state["ack_next"] > state["ack_sent"]:
                    state["ack_sent"] = state["ack_next"]
                    await send(pkt_ack(state["ack_next"], key, mask, "regular"))
            if cmd == 1:
                await send(pkt_ack(1, key, mask, "short"))
            elif cmd in (99, 176, 849) and not state["joined"]:
                state["joined"] = True
                join_evt.set()
            return cmd

        async def drain(duration=0.5):
            end = time.time() + duration
            while time.time() < end:
                try:
                    pkt = await asyncio.wait_for(recv_q.get(), timeout=min(0.1, end - time.time()))
                except asyncio.TimeoutError: return
                await handle(pkt)

        recv_task = asyncio.create_task(recv_loop())
        t0 = time.time()
        ping_start = time.time()
        pings_sent = 0
        ping_stop_logged = False

        try:
            await send(hello)
            await drain(1.0)
            await send(j1)
            await drain(2.0)
            await send(j2)
            await drain(2.0)
            for _ in range(3):
                await asyncio.sleep(1.2)
                tick = (_PING_BASE - 2 * int((time.time() - t0) * 1000)) & 0xFFFFFFFF
                await send(pkt_ping(tick, key, mask))
                pings_sent += 1
                await drain(0.2)
            await send(a448)

            while not stop.is_set():
                await asyncio.sleep(1.0)
                now = time.time()
                if now - ping_start <= PING_DURATION:
                    tick = (_PING_BASE - 2 * int((now - t0) * 1000)) & 0xFFFFFFFF
                    await send(pkt_ping(tick, key, mask))
                    pings_sent += 1
                elif not ping_stop_logged:
                    ping_stop_logged = True
                
                await drain(0.3)
                if state["joined"]:
                    if now - state["last_game_rx"] > 30: break
                else:
                    if now - t0 > 60: break
                if now - state["last_rx"] > 60: break
        finally:
            stop.set()
            recv_task.cancel()
            try: sock.close()
            except Exception: pass
            self.live_sessions = max(0, self.live_sessions - 1)

    async def run(self, shared):
        self.status = "running"
        try:
            while shared.total < shared.target and not self._stop_evt.is_set():
                try:
                    self.on_log(f"[{self.uid}] starting match…")
                    ok = await self._play_one()
                    if ok:
                        await shared.increment()
                        self.on_log(f"[{self.uid}] ✓ done! (Global: {shared.total}/{shared.target})")
                    else:
                        self.on_log(f"[{self.uid}] ✗ failed — retrying in 5s")
                        await asyncio.sleep(5)
                except Exception as e:
                    self.on_log(f"[{self.uid}] error: {e}")
                    await asyncio.sleep(10)
            self.status = "done"
            self.on_log(f"[{self.uid}] finished.")
        finally:
            for t in list(self._udp_tasks):
                t.cancel()

    def stop(self):
        self._stop_evt.set()
        self.status = "stopped"