#!/usr/bin/env python3
"""
multi_match.py — multi-account craftland driver (0e14 → 0e00 → UDP)

NEW:
  • CMD 99 & 176  → match joined (callback: on_join)
  • CMD 103       → match finished (callback: on_cmd103) + LIKE
  • LIKE result   → callback: on_like(status)
  • FOLLOW result → callback: on_follow(status)
  • Each spawn    → callback: on_match()
"""
import asyncio, argparse, getpass, sys, time, re, socket, contextvars, json, os

import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

import RishuXMaJor as R
import main as M
import craftland as C
from RishuxImp import TCP_HEARTBEAT_INTERVAL

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_MAP = C.DEFAULT_MAP

# ═══════════════════ HTTP helpers ═══════════════════
LIKE_URL      = "https://client.ind.freefiremobile.com/SendWorkshopLike"
LIKE_BODY_HEX = "336d055f7de035974584ef2c24ee6b9ac4dfba46ffb3add7e688b0bd09ed3436"
FOLLOW_URL    = "https://client.ind.freefiremobile.com/Follow"
FF_AES_KEY = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
FF_AES_IV  = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])


def _varint(value):
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128); value >>= 7
    out.append(value); return bytes(out)


def _send_like_sync(jwt):
    try:
        body = bytes.fromhex(LIKE_BODY_HEX)
        headers = {
            "Host": "client.ind.freefiremobile.com",
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
            "X-GA-SV": str(int(time.time())),
            "Authorization": f"Bearer {jwt}",
            "X-GA": "v1 1", "ReleaseVersion": "OB55",
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1", "Content-Length": "32",
        }
        r = requests.post(LIKE_URL, headers=headers, data=body, timeout=20, verify=False)
        R.ok(f"[LIKE] HTTP {r.status_code}  ({len(r.content)} B)")
        return r.status_code
    except Exception as e:
        R.warn(f"[LIKE] error: {e!r}")
        return None


def _send_follow_sync(jwt, target_uid):
    try:
        payload = _varint(8) + _varint(int(target_uid))
        cipher  = AES.new(FF_AES_KEY, AES.MODE_CBC, FF_AES_IV)
        data    = cipher.encrypt(pad(payload, AES.block_size))
        headers = {
            "User-Agent": "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1", "ReleaseVersion": "OB54",
            "Content-Type": "application/octet-stream",
            "X-Unity-Version": "2022.3.47f1",
            "Authorization": f"Bearer {jwt}",
        }
        r = requests.post(FOLLOW_URL, headers=headers, data=data, timeout=20, verify=False)
        R.ok(f"[FOLLOW] target={target_uid} HTTP {r.status_code} ({len(r.content)} B)")
        return r.status_code
    except Exception as e:
        R.warn(f"[FOLLOW] target={target_uid} error: {e!r}")
        return None


async def _run_sync(func, *args):
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, func, *args)


_like_queue = None


# ── NEW: callbacks registry ─────────────────────────
_on_match_cb   = None
_on_join_cb    = None
_on_cmd103_cb  = None
_on_idle_cb    = None
_on_like_cb    = None
_on_follow_cb  = None


def _fire_match():
    if _on_match_cb:
        try: _on_match_cb()
        except Exception: pass


def _fire_join():
    if _on_join_cb:
        try: _on_join_cb()
        except Exception: pass


def _fire_cmd103():
    if _on_cmd103_cb:
        try: _on_cmd103_cb()
        except Exception: pass


def _fire_idle():
    if _on_idle_cb:
        try: _on_idle_cb()
        except Exception: pass


def _fire_like(status):
    if _on_like_cb:
        try: _on_like_cb(status)
        except Exception: pass


def _fire_follow(status):
    if _on_follow_cb:
        try: _on_follow_cb(status)
        except Exception: pass


async def _like_worker():
    while True:
        try:
            jwt = await _like_queue.get()
            if jwt is None: return
            status = await _run_sync(_send_like_sync, jwt)
            _fire_like(status)          # ── NEW
        except asyncio.CancelledError:
            return
        except Exception as e:
            R.warn(f"like worker: {e!r}")


def _queue_like(jwt):
    if _like_queue is None or not jwt: return
    try: _like_queue.put_nowait(jwt)
    except Exception: pass


# ═══════════════════ Account loader ═══════════════════
_UID_KEYS = ("uid","user","userid","user_id","id","account","account_id","login","email","username","name","acc")
_PW_KEYS  = ("password","pass","pw","pwd","passwd","secret","pass_word")


def _normalize_account(obj):
    if not isinstance(obj, dict): return None
    uid = pw = None
    for k in _UID_KEYS:
        if k in obj and obj[k] not in (None, ""): uid = str(obj[k]).strip(); break
    for k in _PW_KEYS:
        if k in obj and obj[k] not in (None, ""): pw = str(obj[k]).strip(); break
    return (uid, pw) if uid and pw else None


def load_accounts(path):
    if not os.path.isfile(path): raise FileNotFoundError(path)
    with open(path, "r", encoding="utf-8") as f: text = f.read()
    accounts, seen = [], set()
    def add(uid, pw):
        if uid and pw and uid not in seen: seen.add(uid); accounts.append((uid, pw))
    def walk(item, depth=0):
        if depth > 8: return
        if isinstance(item, str):
            s = item.strip()
            if not s: return
            for sep in (":","|","\t",",",";"):
                if sep in s:
                    p = [x.strip() for x in s.split(sep,1)]
                    if len(p) == 2 and p[0] and p[1]: add(p[0], p[1]); return
            p = s.split()
            if len(p) >= 2: add(p[0], p[1])
            return
        if isinstance(item, dict):
            acc = _normalize_account(item)
            if acc: add(*acc); return
            sv = [(k,v) for k,v in item.items() if isinstance(v,str) and isinstance(k,str)]
            if sv and len(sv) == len(item):
                added = False
                for k,v in sv:
                    if k.strip() and v.strip() and k.lower() not in _PW_KEYS:
                        add(k.strip(), v.strip()); added = True
                if added: return
            for v in item.values():
                if isinstance(v,(list,dict)): walk(v, depth+1)
            return
        if isinstance(item, list):
            for sub in item: walk(sub, depth+1)
    try: walk(json.loads(text))
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line: continue
            try: walk(json.loads(line))
            except json.JSONDecodeError: walk(line)
    if not accounts:
        for line in text.splitlines(): walk(line)
    return accounts


# ═══════════════════ CMD detection ═══════════════════
_CMD99  = 99          # ── NEW: match joined
_CMD103 = 103
_CMD176 = 176
_CMD849_PATTERNS = (b'\x51\x03', b'\x03\x51')

_udp_session_ctx = contextvars.ContextVar("udp_session_ctx", default=None)
_udp_state_ctx   = contextvars.ContextVar("udp_state_ctx",   default=None)
_cmd103_patch_done = False


def _is_cmd_99(data):  return len(data) >= 1 and data[0] == _CMD99     # ── NEW
def _is_cmd_176(data): return len(data) >= 1 and data[0] == _CMD176
def _is_cmd_849(data):
    if len(data) < 2: return False
    return data[0:2] in _CMD849_PATTERNS


def _decode_cmd(data, state):
    key  = state.get('key')  if state else None
    mask = state.get('mask') if state else None
    if key and mask:
        try:
            h = R.decode_header(data, key, mask)
            if h: return h['cmd']
        except Exception: pass
    if _is_cmd_176(data): return _CMD176
    if _is_cmd_99(data):  return _CMD99       # ── NEW
    if _is_cmd_849(data): return 849
    if data and data[0] == _CMD103: return _CMD103
    return None


def _on_udp_recv(data):
    if not data: return
    now   = time.time()
    state = _udp_state_ctx.get()
    if state is None: return
    state['last_traffic_at'] = now
    cmd = _decode_cmd(data, state)

    # ── NEW: CMD 99 and CMD 176 both mean "match joined / playing" ──
    if cmd == _CMD176 or cmd == _CMD99:
        state['last_176_at'] = now
        state['saw_176'] = True
        if not state.get('join_printed'):
            state['join_printed'] = True
            R.ok(f"[{state.get('uid','?')}] JOIN CONFIRMED (cmd {cmd})")
            _fire_join()

    elif cmd == 849:
        state['last_849_at'] = now
        state['saw_849'] = True
        if not state.get('join_printed'):
            state['join_printed'] = True
            R.ok(f"[{state.get('uid','?')}] JOIN CONFIRMED (cmd 849)")
            _fire_join()

    elif cmd == _CMD103:
        uid = state.get('uid','?')
        R.warn(f"[{uid}] CMD 103 — MATCH FINISHED")
        jwt = state.get('jwt')
        if jwt: _queue_like(jwt)
        task = _udp_session_ctx.get()
        if task is not None and not task.done():
            try: task.cancel()
            except Exception as e: R.warn(f"[{uid}] cancel error: {e!r}")
        _fire_cmd103()


def _install_cmd103_patch():
    global _cmd103_patch_done
    if _cmd103_patch_done: return
    _cmd103_patch_done = True

    try:
        _orig = socket.socket.recvfrom
        if not getattr(_orig, "_cmd103_patched", False):
            def _patched(self, *a, **kw):
                r = _orig(self, *a, **kw)
                try:
                    if isinstance(r, tuple) and r: _on_udp_recv(r[0])
                except Exception: pass
                return r
            _patched._cmd103_patched = True
            socket.socket.recvfrom = _patched
            R.info("CMD patch: socket.recvfrom")
    except Exception as e: R.warn(f"recvfrom patch failed: {e}")

    try:
        _orig = asyncio.BaseEventLoop.sock_recvfrom
        if not getattr(_orig, "_cmd103_patched", False):
            async def _patched(self, sock, n):
                r = await _orig(self, sock, n)
                try:
                    if isinstance(r, tuple) and r: _on_udp_recv(r[0])
                except Exception: pass
                return r
            _patched._cmd103_patched = True
            asyncio.BaseEventLoop.sock_recvfrom = _patched
            R.info("CMD patch: loop.sock_recvfrom")
    except Exception as e: R.warn(f"sock_recvfrom patch failed: {e}")

    try:
        _orig = asyncio.BaseEventLoop.create_datagram_endpoint
        if not getattr(_orig, "_cmd103_patched", False):
            async def _patched(self, factory, *a, **kw):
                def _wrap():
                    proto = factory()
                    odr = getattr(proto, "datagram_received", None)
                    if odr is not None:
                        def _dr(data, addr):
                            try: _on_udp_recv(data)
                            except Exception: pass
                            return odr(data, addr)
                        proto.datagram_received = _dr
                    return proto
                return await _orig(self, _wrap, *a, **kw)
            _patched._cmd103_patched = True
            asyncio.BaseEventLoop.create_datagram_endpoint = _patched
            R.info("CMD patch: loop.create_datagram_endpoint")
    except Exception as e: R.warn(f"create_datagram_endpoint patch failed: {e}")


# ═══════════════════ Idle watchdog ═══════════════════
async def _udp_idle_watchdog(task, state, timeout):
    try:
        while not task.done():
            try: await asyncio.sleep(1.0)
            except asyncio.CancelledError: return
            if task.done(): return
            now = time.time()
            idle     = now - state['last_traffic_at']
            since176 = now - state['last_176_at']
            since849 = now - state['last_849_at']
            if idle >= timeout and since176 >= timeout and since849 >= timeout:
                R.warn(f"[{state.get('uid','?')}] idle watchdog fired after {timeout:.0f}s")
                _fire_idle()
                try: task.cancel()
                except Exception: pass
                return
    except asyncio.CancelledError:
        pass


# ═══════════════════ Login ═══════════════════
async def _login(uid, password):
    R.hdr(f"LOGIN · {uid}")
    oid, at = R.oauth(uid, password)
    jwt, sk, siv, acc_id, kts = R.major_login(oid, at, "4")
    R.ok(f"[{uid}] account_id={acc_id}  kts={kts}")
    gld = R.get_login_data(jwt, oid, "4")
    R.ok(f"[{uid}] online={gld['online']}  region={gld['region']}  nick={gld.get('nickname','-')}")
    return dict(jwt=jwt, sk=sk, siv=siv, acc_id=acc_id, kts=kts, gld=gld, login_uid=uid)


async def _udp_session_with_cmd103(jwt, uid, idle_timeout=15.0, **udp_kwargs):
    task = asyncio.current_task()
    tok_sess = _udp_session_ctx.set(task)
    try: key_bytes = bytes.fromhex(udp_kwargs["key_hex"])
    except Exception: key_bytes = b""
    state = {
        'last_traffic_at': time.time(), 'last_176_at': 0.0, 'last_849_at': 0.0,
        'saw_176': False, 'saw_849': False, 'join_printed': False,
        'key': key_bytes, 'mask': udp_kwargs.get("mask",""),
        'jwt': jwt, 'uid': uid,
    }
    tok_state = _udp_state_ctx.set(state)
    watchdog = None
    try:
        if idle_timeout and idle_timeout > 0:
            watchdog = asyncio.create_task(_udp_idle_watchdog(task, state, float(idle_timeout)))
        await M.udp_session(**udp_kwargs)
    except asyncio.CancelledError:
        R.info(f"[{uid}] UDP session cancelled"); raise
    finally:
        if watchdog is not None and not watchdog.done(): watchdog.cancel()
        _udp_state_ctx.reset(tok_state)
        _udp_session_ctx.reset(tok_sess)


async def run_one_match(ctx, map_code, active_tasks, cfg, prefix):
    uid = ctx.get("login_uid", ctx["acc_id"])
    ms_plain = C.match_start_plain(ctx["acc_id"], map_code)
    R.info(f"{prefix} 0e14 match-start built ({len(ms_plain)} B) map=#{map_code}")

    writer, fr = await R.tcp_open_and_auth(
        ctx["gld"]["online"], ctx["sk"], ctx["siv"],
        ctx["jwt"], ctx["acc_id"], ctx["kts"],
        ctx["gld"]["region"], ms_plain, start_opcode="0e14",
    )
    if not writer:
        R.warn(f"{prefix} TCP auth failed"); return False

    stop_hb = asyncio.Event()
    hb_task = asyncio.create_task(
        R.tcp_heartbeat_loop(writer, ctx["sk"], ctx["siv"], stop_hb, TCP_HEARTBEAT_INTERVAL))
    found = None; room_mid = 0
    try:
        t0 = time.time()
        while not found and time.time() - t0 < cfg["wait_0e00"]:
            fm = await fr.next_frame(timeout=2)
            if not fm: continue
            op, payload = fm
            hex_op = op.hex()
            if hex_op in ("0b00","0c00","1e00"):
                R.warn(f"{prefix} disconnect frame {hex_op}"); break
            info_pkt = C.find_udp_info(payload, map_code)
            if info_pkt:
                found = info_pkt
                room_mid = C.room_match_id(payload) or found.get("match_id", 0)
                R.ok(f"{prefix} < tcp {hex_op} {len(payload)} B (UDP info)")
                R.ok(f"{prefix}    udp_server  : {found['server']}")
                R.ok(f"{prefix}    udp_key     : {found['udp_key']}")
                R.ok(f"{prefix}    mask        : {found['mask']}")
                break
    finally:
        stop_hb.set()
        if hb_task and not hb_task.done():
            try: await asyncio.wait_for(hb_task, timeout=2.0)
            except Exception: hb_task.cancel()
        try: writer.close()
        except Exception: pass

    if not found:
        R.warn(f"{prefix} no 0e00 within {cfg['wait_0e00']:.0f}s"); return False

    host, port = M.parse_addr(found["server"])
    if not port: port = 10018
    match_id = cfg["match_override"] or room_mid or found.get("match_id") or 0
    if not match_id:
        R.err(f"{prefix} craftland match_id missing"); return False

    extra448 = {"device_fingerprint": map_code}
    if ctx["gld"].get("nickname"): extra448["player_name"] = ctx["gld"]["nickname"]

    udp_task = asyncio.create_task(_udp_session_with_cmd103(
        jwt=ctx["jwt"], uid=uid, idle_timeout=cfg.get("idle_timeout", 15.0),
        host=host, port=port, key_hex=found["udp_key"], token="",
        player_id=int(ctx["acc_id"]), match_id=int(match_id),
        mask=found["mask"], extra448=extra448,
        mode_override=cfg["mode_override"], variant53=True,
    ))
    active_tasks.append(udp_task)
    R.ok(f"{prefix} UDP launched ({host}:{port})")
    return True


async def _account_loop(login_uid, password, cfg, idx, total):
    prefix = f"[ACC {idx+1}/{total} {login_uid}]"
    try:
        ctx = await _login(login_uid, password)
    except Exception as e:
        R.err(f"{prefix} login failed: {e!r}")
        return {"uid": login_uid, "ok": 0, "spawned": 0, "reason": "login_fail"}

    active_tasks = []; match_no = 0; ok_count = 0
    try:
        while cfg["num_matches"] == 0 or match_no < cfg["num_matches"]:
            if cfg.get("stop_event") is not None and cfg["stop_event"].is_set():
                break
            active_tasks = [t for t in active_tasks if not t.done()]
            while cfg["max_parallel"] and len(active_tasks) >= cfg["max_parallel"]:
                try:
                    await asyncio.wait(active_tasks, return_when=asyncio.FIRST_COMPLETED, timeout=60.0)
                except Exception: pass
                active_tasks = [t for t in active_tasks if not t.done()]

            match_no += 1
            R.hdr(f"{prefix} MATCH #{match_no}")
            try:
                if await run_one_match(ctx, cfg["map_code"], active_tasks, cfg, prefix):
                    ok_count += 1
                    _fire_match()                        # ── NEW
                    await asyncio.sleep(cfg["join_wait"])
                    await asyncio.sleep(cfg["cycle_interval"])
                    # Follow after every match if target_uid set ── NEW
                    if cfg.get("target_uid"):
                        status = await _run_sync(_send_follow_sync, ctx["jwt"], int(cfg["target_uid"]))
                        _fire_follow(status)             # ── NEW
                else:
                    await asyncio.sleep(1.0)
            except Exception as e:
                R.warn(f"{prefix} cycle error: {e!r}")
                await asyncio.sleep(1.0)
    except (KeyboardInterrupt, asyncio.CancelledError):
        R.info(f"{prefix} stopping…"); raise
    finally:
        for t in active_tasks:
            if not t.done():
                try: t.cancel()
                except Exception: pass
        try: await asyncio.wait(active_tasks, timeout=cfg.get("shutdown_timeout", 5.0))
        except BaseException: pass

    R.ok(f"{prefix} DONE — spawned={match_no} ok={ok_count}")
    return {"uid": login_uid, "ok": ok_count, "spawned": match_no, "reason": "done"}


async def main_loop(account_or_uid, password_or_cfg, cfg=None):
    """
    Accepts either:
      • main_loop(uid, password, cfg)   — single account (web.py)
      • main_loop([(uid,pw), ...], cfg) — multi account  (CLI)
    """
    global _on_match_cb, _on_join_cb, _on_cmd103_cb, _on_idle_cb, _on_like_cb, _on_follow_cb, _like_queue

    if isinstance(account_or_uid, str):
        accounts = [(account_or_uid, password_or_cfg)]
        real_cfg = cfg
    else:
        accounts = list(account_or_uid)
        real_cfg = password_or_cfg

    cfg = real_cfg
    R.hdr("Craftland driver")
    print(f"  accounts          : {len(accounts)}")
    print(f"  map               : #{cfg['map_code']}")
    print(f"  matches/account   : {'∞' if cfg['num_matches']==0 else cfg['num_matches']}")
    print(f"  target uid (follow): {cfg.get('target_uid') or '-'}")
    print(f"  CMD 103 auto-close: {'ON' if cfg.get('enable_cmd103', True) else 'OFF'}")
    print(f"  idle timeout      : {cfg.get('idle_timeout', 15.0):.0f}s\n")

    # install callbacks from cfg
    _on_match_cb   = cfg.get("on_match")
    _on_join_cb    = cfg.get("on_join")
    _on_cmd103_cb  = cfg.get("on_cmd103")
    _on_idle_cb    = cfg.get("on_idle")
    _on_like_cb    = cfg.get("on_like")
    _on_follow_cb  = cfg.get("on_follow")

    if cfg.get("enable_cmd103", True) or cfg.get("idle_timeout", 15.0) > 0:
        _install_cmd103_patch()

    _like_queue = asyncio.Queue()
    like_task = asyncio.create_task(_like_worker())

    tasks = [
        asyncio.create_task(_account_loop(uid, pw, cfg, i, len(accounts)))
        for i, (uid, pw) in enumerate(accounts)
    ]
    results = []
    try:
        results = await asyncio.gather(*tasks, return_exceptions=True)
    except (KeyboardInterrupt, asyncio.CancelledError):
        for t in tasks:
            if not t.done():
                try: t.cancel()
                except Exception: pass
        try: await asyncio.wait(tasks, timeout=cfg.get("shutdown_timeout", 10.0))
        except BaseException: pass
    finally:
        if _like_queue is not None:
            try: _like_queue.put_nowait(None)
            except Exception: pass
        try: await asyncio.wait_for(like_task, timeout=5.0)
        except Exception: like_task.cancel()

    R.hdr("SUMMARY")
    total_spawned = total_ok = 0
    for r in results:
        if isinstance(r, dict):
            total_spawned += r.get("spawned", 0); total_ok += r.get("ok", 0)
            R.ok(f"  {r.get('uid')}  spawned={r.get('spawned',0)}  ok={r.get('ok',0)}  reason={r.get('reason','?')}")
        elif isinstance(r, Exception):
            R.warn(f"  account task raised: {r!r}")
    R.ok(f"TOTAL  accounts={len(accounts)}  spawned={total_spawned}  ok={total_ok}")
    return {"accounts": len(accounts), "spawned": total_spawned, "ok": total_ok}


def _prompt(a):
    path = a.accounts or input("[+] Accounts JSON path : ").strip()
    if not path or not os.path.isfile(path): sys.exit(1)
    accounts = load_accounts(path)
    if not accounts: sys.exit(1)
    print(f"[+] loaded {len(accounts)} account(s)")
    code = a.map or input(f"[+] Map Code [{DEFAULT_MAP}] : ").strip() or DEFAULT_MAP
    code = re.sub(r"(?i)^#?FREEFIRE", "", code).split("/")[0].strip()
    if not re.fullmatch(r"[0-9A-Za-z]{36}", code): sys.exit(1)
    target = a.target_uid
    if target is None:
        s = input("[+] Follow target UID (blank to skip): ").strip()
        target = int(s) if s.isdigit() else 0
    return accounts, code, target


def main():
    ap = argparse.ArgumentParser(description="Multi-account craftland driver")
    ap.add_argument("--accounts", default="")
    ap.add_argument("--map", default="")
    ap.add_argument("--target-uid", type=int, default=None)
    ap.add_argument("--mode", default=None)
    ap.add_argument("--match", type=int, default=0)
    ap.add_argument("--matches", type=int, default=20)
    ap.add_argument("--interval", type=float, default=3.0)
    ap.add_argument("--join-wait", type=float, default=8.0)
    ap.add_argument("--parallel", type=int, default=5)
    ap.add_argument("--wait-0e00", type=float, default=90.0)
    ap.add_argument("--no-cmd103", action="store_true")
    ap.add_argument("--idle-timeout", type=float, default=15.0)
    a = ap.parse_args()

    accounts, code, target = _prompt(a)
    cfg = dict(
        map_code=code,
        mode_override=int(a.mode, 0) & 0xFF if a.mode else None,
        match_override=a.match, num_matches=a.matches,
        cycle_interval=a.interval, join_wait=a.join_wait,
        max_parallel=a.parallel, wait_0e00=a.wait_0e00,
        enable_cmd103=not a.no_cmd103,
        idle_timeout=max(0.0, a.idle_timeout),
        target_uid=target or 0, shutdown_timeout=10.0,
    )
    try: asyncio.run(main_loop(accounts, cfg))
    except KeyboardInterrupt: print("\n[!] interrupted")


if __name__ == "__main__":
    main()