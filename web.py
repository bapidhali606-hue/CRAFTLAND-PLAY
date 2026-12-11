# RuN____Me.py
import asyncio, json, os, re, sys, threading, time, hashlib, signal, traceback, secrets
from functools import wraps
from pathlib import Path
from flask import Flask, request, jsonify, session, redirect, render_template, url_for
from datetime import timedelta

from multi_match import main_loop as mm_main_loop

BASE               = Path(__file__).parent
TEMPLATES          = BASE / "templates"
USERS_FILE         = BASE / "users.json"
ACCOUNTS_FILE      = BASE / "accounts.json"
USER_ACCOUNTS_FILE = BASE / "user_accounts.json"
STATE_FILE         = BASE / "state.json"

_USERS_LOCK = threading.Lock()
_STATE_LOCK = threading.Lock()
_UACC_LOCK  = threading.Lock()

ADMIN_FILE = BASE / "admin_data.json"
_ADMIN_LOCK = threading.RLock()
_ADMIN_OPS  = threading.Lock()
# Users that are always admins (cannot be demoted / banned / deleted).
ENV_ADMINS = {x.strip() for x in os.environ.get("ADMIN_USERS", "admin").split(",") if x.strip()}


def _load_secret():
    """Random per-install secret (a path-derived key could be guessed → forged admin sessions)."""
    env = os.environ.get("SECRET_KEY")
    if env: return env
    f = BASE / ".secret_key"
    try:
        if f.exists():
            k = f.read_text().strip()
            if len(k) >= 32: return k
        k = secrets.token_hex(32)
        f.write_text(k)
        try: os.chmod(f, 0o600)
        except Exception: pass
        return k
    except Exception:
        return secrets.token_hex(32)


app = Flask(__name__)
app.secret_key = _load_secret()
app.permanent_session_lifetime = timedelta(days=7)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


@app.errorhandler(404)
def not_found(e): return "", 404


@app.errorhandler(Exception)
def _err(e):
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException): return e
    tb = traceback.format_exc()
    print("\n[500]", tb, file=sys.stderr, flush=True)
    return f"<pre style='color:red'>{tb}</pre>", 500


_loop = None
def get_loop():
    global _loop
    if _loop is None:
        _loop = asyncio.new_event_loop()
        threading.Thread(target=_loop.run_forever, daemon=True).start()
    return _loop


# ═════════ users.json ═════════
def load_users():
    with _USERS_LOCK:
        if not USERS_FILE.exists(): return {}
        try: return json.loads(USERS_FILE.read_text())
        except Exception: return {}


def save_users(u):
    with _USERS_LOCK:
        USERS_FILE.write_text(json.dumps(u, indent=2))


def hash_pw(p): return hashlib.sha256(p.encode()).hexdigest()


def _ensure_default_admin():
    users = load_users()
    if not users:
        users["admin"] = hash_pw("admin")
        save_users(users)
        print("[web] created default user admin / admin — change it!", flush=True)


# ═════════ account parsing ═════════
UID_KEYS = ("uid","user","username","account","id","user_id","userid","user-id","acc")
PW_KEYS  = ("password","pass","pw","passwd","pwd","pass_word")


def _extract_uid_pw(item):
    if isinstance(item, str):
        for sep in (":","|",",",";"):
            if sep in item:
                u,p = item.split(sep,1); u,p = u.strip(),p.strip()
                if u and p: return u,p
        return None
    if isinstance(item,(list,tuple)) and len(item) >= 2:
        u,p = str(item[0]).strip(), str(item[1]).strip()
        return (u,p) if u and p else None
    if isinstance(item, dict):
        uid = pw = None
        for k in item.keys():
            kl = str(k).lower().strip()
            if uid is None and kl in UID_KEYS: uid = str(item[k]).strip()
            if pw  is None and kl in PW_KEYS:  pw  = str(item[k]).strip()
        return (uid,pw) if uid and pw else None
    return None


def load_accounts_from_file(path: Path):
    if not path.exists(): return []
    try: data = json.loads(path.read_text())
    except Exception: return []
    if isinstance(data, dict):
        for key in ("accounts","users","data","list","userlist"):
            if key in data and isinstance(data[key],(list,dict)):
                data = data[key]; break
    out, seen = [], set()
    def _add(u,p):
        u,p = str(u).strip(), str(p).strip()
        if u and p and u not in seen: seen.add(u); out.append({"uid":u,"password":p})
    if isinstance(data, dict):
        for k,v in data.items():
            if isinstance(v,str): _add(k,v)
            elif isinstance(v,dict):
                ext = _extract_uid_pw({"uid":k,**v})
                if ext: _add(*ext)
            elif isinstance(v,(list,tuple)) and len(v) >= 1: _add(k,v[0])
    elif isinstance(data, list):
        for it in data:
            ext = _extract_uid_pw(it)
            if ext: _add(*ext)
    return out


def load_accounts(): return load_accounts_from_file(ACCOUNTS_FILE)


def load_user_accounts_all():
    with _UACC_LOCK:
        if not USER_ACCOUNTS_FILE.exists(): return {}
        try: return json.loads(USER_ACCOUNTS_FILE.read_text())
        except Exception: return {}


def save_user_accounts_all(d):
    with _UACC_LOCK: USER_ACCOUNTS_FILE.write_text(json.dumps(d, indent=2))


def get_accounts_for_user(username):
    if not username: return load_accounts()
    own = load_user_accounts_all().get(username) or []
    norm = []
    for a in own:
        ext = _extract_uid_pw(a)
        if ext: norm.append({"uid":ext[0],"password":ext[1]})
    return norm if norm else load_accounts()


# ═════════ state.json ═════════
def load_state():
    with _STATE_LOCK:
        if not STATE_FILE.exists(): return {}
        try: return json.loads(STATE_FILE.read_text())
        except Exception: return {}


def save_state(s):
    with _STATE_LOCK: STATE_FILE.write_text(json.dumps(s, indent=2))


# ═════════ AccountRunner ═════════
class AccountRunner:
    def __init__(self, uid, password, cfg, callbacks, log):
        self.uid       = uid
        self.password  = password
        self.cfg       = cfg
        self.cb        = callbacks
        self.log       = log
        self.stop_event = None
        self.task      = None
        self.status    = "queued"
        self.spawned   = 0
        self.joined    = 0        # CMD 99 / 176 — match playing
        self.completed = 0        # CMD 103 — match finished
        self.cmd103_closes = 0
        self.idle_closes   = 0
        self.likes_sent    = 0
        self.likes_ok      = 0
        self.follows_sent  = 0
        self.follows_ok    = 0

    def _call(self, name, *args):
        cb = self.cb.get(name)
        if cb:
            try: cb(*args)
            except Exception as e: self.log(f"{self.uid}: {name} cb err {e!r}")

    def _on_match(self):    self.spawned += 1;   self._call('match', self.uid)
    def _on_join(self):     self.joined  += 1;   self._call('join',  self.uid)
    def _on_cmd103(self):   self.cmd103_closes += 1; self.completed += 1; self._call('cmd103', self.uid)
    def _on_idle(self):     self.idle_closes += 1; self._call('idle', self.uid)

    def _on_like(self, status):
        self.likes_sent += 1
        if status == 200: self.likes_ok += 1
        self._call('like', self.uid, status)

    def _on_follow(self, status):
        self.follows_sent += 1
        if status == 200: self.follows_ok += 1
        self._call('follow', self.uid, status)

    async def run(self):
        self.stop_event = asyncio.Event()
        self.status = "running"
        self.log(f"{self.uid}: start")
        cfg = dict(self.cfg)
        cfg["stop_event"] = self.stop_event
        cfg["on_match"]   = self._on_match
        cfg["on_join"]    = self._on_join
        cfg["on_cmd103"]  = self._on_cmd103
        cfg["on_idle"]    = self._on_idle
        cfg["on_like"]    = self._on_like
        cfg["on_follow"]  = self._on_follow
        try:
            await mm_main_loop(self.uid, self.password, cfg)
            self.status = "done"
        except asyncio.CancelledError:
            self.status = "cancelled"; raise
        except Exception as e:
            self.status = f"error: {e!r}"
            self.log(f"{self.uid}: error {e!r}")
        finally:
            if self.status == "running": self.status = "done"
            self.log(
                f"{self.uid}: {self.status} "
                f"(spawned={self.spawned}, joined={self.joined}, "
                f"completed={self.completed}, cmd103={self.cmd103_closes}, "
                f"idle={self.idle_closes}, likes={self.likes_ok}/{self.likes_sent}, "
                f"follows={self.follows_ok}/{self.follows_sent})"
            )

    def stop(self):
        if self.stop_event is not None:
            try: self.stop_event.set()
            except Exception: pass
        if self.task is not None and not self.task.done():
            try: self.task.cancel()
            except Exception: pass


# ═════════ BotManager ═════════
class BotManager:
    def __init__(self):
        self.runners = {}
        self.tasks   = []
        self.map_code = ""
        self.target   = 1000
        self.follow_target_uid = 0
        self.total_spawned = 0
        self.total_joined  = 0
        self.total_completed = 0
        self.total_cmd103  = 0
        self.total_idle    = 0
        self.total_likes_sent = 0
        self.total_likes_ok   = 0
        self.total_follows_sent = 0
        self.total_follows_ok   = 0
        self.running = False
        self.logs    = []
        self.lock    = threading.Lock()
        self.started_by = None

    def log(self, msg):
        ts   = time.strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        with self.lock:
            self.logs.append(line)
            if len(self.logs) > 1000:
                self.logs = self.logs[-1000:]
        print(line, flush=True)

    def _on_match(self, uid):
        with self.lock: self.total_spawned += 1

    def _on_join(self, uid):
        with self.lock: self.total_joined += 1

    def _on_cmd103(self, uid):
        with self.lock:
            self.total_cmd103  += 1
            self.total_completed += 1
            total = self.total_completed
            target = self.target
            running = self.running
            should_save = (total % 5 == 0) or (total >= target)
            should_stop = (total >= target) and running
        self.log(f"✅ CMD 103 — match finished on {uid} (completed={total})")
        if should_save:
            try: st = load_state(); st["total_completed"] = total; save_state(st)
            except Exception: pass
        if should_stop:
            self.log(f"🎯 target {target} reached — stopping all accounts")
            with self.lock:
                self.running = False
                runners = list(self.runners.values())
            for r in runners: r.stop()

    def _on_idle(self, uid):
        with self.lock: self.total_idle += 1; n = self.total_idle
        self.log(f"⚠️  idle watchdog closed session on {uid} (total={n})")

    def _on_like(self, uid, status):
        with self.lock:
            self.total_likes_sent += 1
            if status == 200: self.total_likes_ok += 1
            ok = self.total_likes_ok; sent = self.total_likes_sent
        tag = "HTTP 200 ✅" if status == 200 else f"HTTP {status}"
        self.log(f"👍 LIKE sent ({uid}) · {tag} · total={ok}/{sent}")

    def _on_follow(self, uid, status):
        with self.lock:
            self.total_follows_sent += 1
            if status == 200: self.total_follows_ok += 1
            ok = self.total_follows_ok; sent = self.total_follows_sent
        tag = "HTTP 200 ✅" if status == 200 else f"HTTP {status}"
        self.log(f"➕ FOLLOW sent ({uid}) · {tag} · total={ok}/{sent}")

    def status(self):
        with self.lock:
            accounts = [{
                "uid": r.uid,
                "status": r.status,
                "spawned": r.spawned,
                "joined":  r.joined,
                "completed": r.completed,
                "cmd103_closes": r.cmd103_closes,
                "idle_closes":   r.idle_closes,
                "likes_sent":    r.likes_sent,
                "likes_ok":      r.likes_ok,
                "follows_sent":  r.follows_sent,
                "follows_ok":    r.follows_ok,
            } for r in self.runners.values()]
            return {
                "running": self.running,
                "map_code": self.map_code,
                "target": self.target,
                "follow_target_uid": self.follow_target_uid,
                "started_by": self.started_by,
                "total_spawned":   self.total_spawned,
                "total_joined":    self.total_joined,
                "total_completed": self.total_completed,
                "total_cmd103":    self.total_cmd103,
                "total_idle":      self.total_idle,
                "total_likes_sent": self.total_likes_sent,
                "total_likes_ok":   self.total_likes_ok,
                "total_follows_sent": self.total_follows_sent,
                "total_follows_ok":   self.total_follows_ok,
                "accounts": accounts,
                "logs": self.logs[-300:],
            }

    def start(self, map_code, target=1000, follow_target_uid=0, username=None):
        with self.lock:
            if self.running: return {"ok": False, "error": "Already running"}
            accounts = get_accounts_for_user(username)
            if not accounts:
                return {"ok": False,
                        "error": "No game accounts — upload a JSON file first"}
            if len(map_code) != 36:
                return {"ok": False, "error": "Map code must be 36 chars"}
            self.map_code = map_code
            self.target   = target
            self.follow_target_uid = int(follow_target_uid or 0)
            self.running  = True
            self.runners  = {}
            self.tasks    = []
            self.started_by = username
            self.total_spawned = 0
            self.total_joined  = 0
            self.total_completed = 0
            self.total_cmd103  = 0
            self.total_idle    = 0
            self.total_likes_sent = 0
            self.total_likes_ok   = 0
            self.total_follows_sent = 0
            self.total_follows_ok   = 0

        loop = get_loop()
        asyncio.run_coroutine_threadsafe(
            self._start_async(accounts, map_code, target), loop
        )
        self.log(f"START · user={username} · {len(accounts)} account(s) · "
                 f"target={target} · follow_uid={self.follow_target_uid or '-'}")
        return {"ok": True}

    async def _start_async(self, accounts, map_code, target):
        cfg = {
            "map_code":         map_code,
            "mode_override":    None,
            "match_override":   0,
            "num_matches":      0,       # infinite — global target handles stop
            "cycle_interval":   3.0,
            "join_wait":        8.0,
            "max_parallel":     20,
            "wait_0e00":        90.0,
            "shutdown_timeout": 5.0,
            "enable_cmd103":    True,
            "idle_timeout":     15.0,
            "target_uid":       self.follow_target_uid,
        }
        callbacks = {
            "match":  self._on_match,
            "join":   self._on_join,
            "cmd103": self._on_cmd103,
            "idle":   self._on_idle,
            "like":   self._on_like,
            "follow": self._on_follow,
        }
        for acc in accounts:
            runner = AccountRunner(acc["uid"], acc["password"], cfg, callbacks, self.log)
            self.runners[acc["uid"]] = runner
            runner.task = asyncio.create_task(runner.run())
            self.tasks.append(runner.task)

    def stop(self):
        with self.lock:
            if not self.running: return {"ok": False, "error": "Not running"}
            runners = list(self.runners.values())
            self.running = False
        loop = get_loop()
        loop.call_soon_threadsafe(lambda: [r.stop() for r in runners])
        self.log("STOP requested")
        return {"ok": True}

    def reset(self):
        with self.lock:
            if self.running: return {"ok": False, "error": "Stop first"}
            self.runners = {}
            self.tasks   = []
            for attr in ("total_spawned","total_joined","total_completed",
                         "total_cmd103","total_idle","total_likes_sent",
                         "total_likes_ok","total_follows_sent","total_follows_ok"):
                setattr(self, attr, 0)
            self.started_by = None
        save_state({})
        self.log("state reset")
        return {"ok": True}


manager = BotManager()


# ═════════ Routes ═════════
@app.route("/")
def index():
    if "user" in session: return redirect(url_for("dashboard"))
    return render_template("index.html", page="landing")


@app.route("/login", methods=["GET","POST"])
def login():
    if "user" in session: return redirect(url_for("dashboard"))
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        users = load_users()
        if u in users and users[u] == hash_pw(p):
            if u in load_admin_data()["banned"]:
                return render_template("index.html", page="login", error="This account has been disabled by an admin")
            session.permanent = True
            session["user"] = u
            return redirect(url_for("dashboard"))
        return render_template("index.html", page="login", error="Invalid username or password")
    return render_template("index.html", page="login", error=None)


@app.route("/register", methods=["GET","POST"])
def register():
    if "user" in session: return redirect(url_for("dashboard"))
    if not load_admin_data()["registration_open"]:
        return render_template("index.html", page="register", error="Registration is currently closed by the admin")
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        if not u or not p:
            return render_template("index.html", page="register", error="Both fields required")
        if len(u) < 3:
            return render_template("index.html", page="register", error="Username must be ≥ 3 chars")
        if len(p) < 6:
            return render_template("index.html", page="register", error="Password must be ≥ 6 chars")
        users = load_users()
        if u in users or u in ENV_ADMINS:
            return render_template("index.html", page="register", error="Username taken")
        users[u] = hash_pw(p); save_users(users)
        session.permanent = True
        session["user"] = u
        return redirect(url_for("dashboard"))
    return render_template("index.html", page="register", error=None)


@app.route("/favicon.ico")
def favicon(): return "", 204


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("index"))


@app.route("/dashboard")
def dashboard():
    if "user" not in session: return redirect(url_for("login"))
    return render_template("index.html", page="dashboard", username=session["user"])


@app.route("/api/status")
def api_status():
    if "user" not in session:
        return jsonify({"error": "unauthorized"}), 401
    d = manager.status()
    d.pop("logs", None)          # ← keep status small; logs live on /api/logs
    return jsonify(d)
@app.route("/api/logs")
def api_logs():
    """Cursor-based log fetch.
       GET /api/logs?after=<cursor>&limit=500
       First call → omit `after` (defaults 0) → gets everything (capped by limit).
       Subsequent calls → send last returned `cursor` → gets only new lines.
       If logs were truncated while user was away, `after > total` resets to 0.
    """
    if "user" not in session:
        return jsonify({"error": "unauthorized"}), 401

    try:
        after = int(request.args.get("after", 0))
    except (TypeError, ValueError):
        after = 0
    try:
        limit = min(max(int(request.args.get("limit", 500)), 1), 2000)
    except (TypeError, ValueError):
        limit = 500

    with manager.lock:
        total = len(manager.logs)
        if after < 0 or after > total:
            after = 0                          # buffer was trimmed → restart
        chunk = manager.logs[after:]
        if len(chunk) > limit:
            chunk = chunk[-limit:]

    return jsonify({
        "ok":     True,
        "total":  total,
        "cursor": total,        # client passes this back as `after`
        "logs":   chunk,
    })

@app.route("/api/start", methods=["POST"])
def api_start():
    if "user" not in session: return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    map_code = re.sub(r"(?i)^#?FREEFIRE", "", (data.get("map_code") or "").strip()).split("/")[0].strip()
    try: target = int(data.get("target", 1000))
    except Exception: target = 1000
    try: follow_uid = int(data.get("follow_target_uid", 0) or 0)
    except Exception: follow_uid = 0
    return jsonify(manager.start(map_code, target, follow_uid, username=session["user"]))


@app.route("/api/stop", methods=["POST"])
def api_stop():
    if "user" not in session: return jsonify({"error": "unauthorized"}), 401
    return jsonify(manager.stop())


@app.route("/api/reset", methods=["POST"])
def api_reset():
    if "user" not in session: return jsonify({"error": "unauthorized"}), 401
    return jsonify(manager.reset())


# ═════════ Account management ═════════
def _mask(p):
    p = str(p)
    return "***" if len(p) <= 2 else "***" + p[-2:]


@app.route("/api/accounts", methods=["GET"])
def api_accounts_list():
    if "user" not in session: return jsonify({"error": "unauthorized"}), 401
    own = load_user_accounts_all().get(session["user"], [])
    norm = []
    for a in own:
        ext = _extract_uid_pw(a)
        if ext: norm.append({"uid": ext[0], "password": _mask(ext[1])})
    return jsonify({"ok": True, "accounts": norm, "using_shared": len(norm) == 0})


@app.route("/api/accounts", methods=["POST"])
def api_accounts_add():
    if "user" not in session: return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    uid = str(data.get("uid","")).strip()
    pw  = str(data.get("password","")).strip()
    if not uid or not pw: return jsonify({"ok": False, "error": "uid and password required"})
    uname = session["user"]
    all_accs = load_user_accounts_all()
    own = [a for a in all_accs.get(uname, [])
           if _extract_uid_pw(a) and _extract_uid_pw(a)[0] != uid]
    own.append({"uid": uid, "password": pw})
    all_accs[uname] = own; save_user_accounts_all(all_accs)
    return jsonify({"ok": True, "count": len(own)})


@app.route("/api/accounts/<path:uid>", methods=["DELETE"])
def api_accounts_delete(uid):
    if "user" not in session: return jsonify({"error": "unauthorized"}), 401
    uname = session["user"]
    all_accs = load_user_accounts_all()
    own = [a for a in all_accs.get(uname, [])
           if not (_extract_uid_pw(a) and _extract_uid_pw(a)[0] == uid)]
    all_accs[uname] = own; save_user_accounts_all(all_accs)
    return jsonify({"ok": True, "count": len(own)})


@app.route("/api/accounts/import", methods=["POST"])
def api_accounts_import():
    if "user" not in session: return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    text = str(data.get("text",""))
    uname = session["user"]
    all_accs = load_user_accounts_all()
    own = list(all_accs.get(uname, []))
    existing = set()
    for a in own:
        ext = _extract_uid_pw(a)
        if ext: existing.add(ext[0])
    added = 0
    for line in text.splitlines():
        ext = _extract_uid_pw(line.strip())
        if ext and ext[0] not in existing:
            own.append({"uid": ext[0], "password": ext[1]})
            existing.add(ext[0]); added += 1
    all_accs[uname] = own; save_user_accounts_all(all_accs)
    return jsonify({"ok": True, "added": added, "total": len(own)})


@app.route("/api/accounts/upload", methods=["POST"])
def api_accounts_upload():
    """Upload a JSON / JSONL / text file of game accounts."""
    if "user" not in session: return jsonify({"error": "unauthorized"}), 401
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "no file uploaded"})
    f = request.files["file"]
    try: raw = f.read().decode("utf-8", errors="replace")
    except Exception as e: return jsonify({"ok": False, "error": f"read failed: {e}"})

    accounts = []
    seen = set()
    def add(u,p):
        u,p = str(u).strip(), str(p).strip()
        if u and p and u not in seen: seen.add(u); accounts.append({"uid":u,"password":p})
    def walk(item, depth=0):
        if depth > 8: return
        if isinstance(item, str):
            ext = _extract_uid_pw(item)
            if ext: add(*ext)
            return
        if isinstance(item, dict):
            ext = _extract_uid_pw(item)
            if ext: add(*ext); return
            str_vals = [(k,v) for k,v in item.items() if isinstance(v,str)]
            if str_vals and len(str_vals) == len(item):
                for k,v in str_vals:
                    if k.strip() and v.strip(): add(k.strip(), v.strip())
                return
            for v in item.values():
                if isinstance(v,(list,dict)): walk(v, depth+1)
            return
        if isinstance(item, list):
            for sub in item: walk(sub, depth+1)

    try: walk(json.loads(raw))
    except json.JSONDecodeError:
        for line in raw.splitlines():
            line = line.strip()
            if not line: continue
            try: walk(json.loads(line))
            except json.JSONDecodeError: walk(line)

    if not accounts:
        return jsonify({"ok": False, "error": "no accounts found in file"})

    uname = session["user"]
    all_accs = load_user_accounts_all()
    own = list(all_accs.get(uname, []))
    existing = set()
    for a in own:
        ext = _extract_uid_pw(a)
        if ext: existing.add(ext[0])
    added = 0
    for a in accounts:
        if a["uid"] not in existing:
            own.append(a); existing.add(a["uid"]); added += 1
    all_accs[uname] = own; save_user_accounts_all(all_accs)
    return jsonify({"ok": True, "added": added, "total": len(own), "parsed": len(accounts)})


@app.route("/api/accounts/all", methods=["DELETE"])
def api_accounts_clear():
    if "user" not in session: return jsonify({"error": "unauthorized"}), 401
    all_accs = load_user_accounts_all()
    all_accs[session["user"]] = []
    save_user_accounts_all(all_accs)
    return jsonify({"ok": True})


# ═════════ Admin data (admin_data.json) ═════════
def _admin_defaults():
    return {"admins": [], "banned": [], "registration_open": True, "announcement": "", "audit": []}


def load_admin_data():
    with _ADMIN_LOCK:
        d = _admin_defaults()
        if ADMIN_FILE.exists():
            try: d.update(json.loads(ADMIN_FILE.read_text()))
            except Exception: pass
        return d


def save_admin_data(d):
    with _ADMIN_LOCK: ADMIN_FILE.write_text(json.dumps(d, indent=2))


def update_admin_data(fn):
    with _ADMIN_LOCK:
        d = load_admin_data(); r = fn(d); save_admin_data(d); return r


def is_admin(u):
    # The built-in "admin" account is always an administrator.
    # ADMIN_USERS may add more protected administrator usernames.
    return bool(u) and (u == "admin" or u in ENV_ADMINS or u in load_admin_data()["admins"])


def audit(action, target="", detail=""):
    me = session.get("user", "?")
    def _f(d):
        d["audit"].append({"t": time.strftime("%Y-%m-%d %H:%M:%S"), "by": me,
                           "action": action, "target": target, "detail": detail})
        d["audit"] = d["audit"][-300:]
    update_admin_data(_f)


def _count_accounts(items):
    n = 0
    for a in items or []:
        if _extract_uid_pw(a): n += 1
    return n


def admin_required(f):
    @wraps(f)
    def w(*a, **k):
        api = request.path.startswith("/api/")
        u = session.get("user")
        if not u:
            return (jsonify({"error": "unauthorized"}), 401) if api else redirect(url_for("login"))
        if not is_admin(u):
            return (jsonify({"error": "forbidden"}), 403) if api else ("", 404)
        return f(*a, **k)
    return w


@app.before_request
def _guard_session():
    """Kick out deleted / banned users immediately."""
    u = session.get("user")
    if not u: return
    if u not in load_users() or u in load_admin_data()["banned"]:
        session.pop("user", None)
        if request.path.startswith("/api/"): return jsonify({"error": "unauthorized"}), 401
        return redirect(url_for("login"))


@app.context_processor
def _inject_globals():
    u = session.get("user")
    return {"is_admin": is_admin(u), "announcement": load_admin_data().get("announcement", "")}


# ═════════ Admin routes ═════════
@app.route("/admin")
@admin_required
def admin_panel():
    return render_template("index.html", page="admin", username=session["user"])


@app.route("/api/admin/overview")
@admin_required
def api_admin_overview():
    users = load_users(); data = load_admin_data(); uacc = load_user_accounts_all()
    st = manager.status()
    weak = sorted(u for u, h in users.items() if h == hash_pw("admin"))
    return jsonify({
        "ok": True,
        "users": len(users),
        "admins": sum(1 for u in users if is_admin(u)),
        "banned": sum(1 for u in users if u in data["banned"]),
        "user_accounts": sum(_count_accounts(v) for v in uacc.values()),
        "shared_accounts": len(load_accounts()),
        "registration_open": data["registration_open"],
        "announcement": data["announcement"],
        "weak_password_users": weak,
        "bot": {k: st[k] for k in ("running", "started_by", "map_code", "target", "total_spawned",
                                   "total_joined", "total_completed", "total_likes_ok",
                                   "total_likes_sent", "total_follows_ok", "total_follows_sent")}
               | {"runners": len(st["accounts"])},
        "server_time": time.strftime("%Y-%m-%d %H:%M:%S"),
    })


@app.route("/api/admin/users", methods=["GET"])
@admin_required
def api_admin_users():
    users = load_users(); banned = set(load_admin_data()["banned"]); uacc = load_user_accounts_all()
    me = session["user"]
    with manager.lock: owner = manager.started_by if manager.running else None
    rows = [{
        "username": u, "is_admin": is_admin(u), "protected": u in ENV_ADMINS,
        "banned": u in banned, "accounts": _count_accounts(uacc.get(u)),
        "is_self": u == me, "running": u == owner,
    } for u in sorted(users, key=str.lower)]
    return jsonify({"ok": True, "users": rows})


@app.route("/api/admin/users", methods=["POST"])
@admin_required
def api_admin_users_create():
    data = request.get_json(silent=True) or {}
    u = str(data.get("username", "")).strip(); p = str(data.get("password", ""))
    if not re.fullmatch(r"[\w.@-]{3,32}", u):
        return jsonify({"ok": False, "error": "Username: 3-32 chars (letters, numbers, _ . - @)"}), 400
    if len(p) < 6: return jsonify({"ok": False, "error": "Password must be at least 6 characters"}), 400
    with _ADMIN_OPS:
        users = load_users()
        if u in users or u in ENV_ADMINS:
            return jsonify({"ok": False, "error": "Username already exists"}), 400
        users[u] = hash_pw(p); save_users(users)
        if data.get("is_admin"):
            update_admin_data(lambda d: d["admins"].append(u) if u not in d["admins"] else None)
    audit("create_user", u, "admin" if data.get("is_admin") else "")
    return jsonify({"ok": True, "message": f"User {u} created"})


@app.route("/api/admin/user-action", methods=["POST"])
@admin_required
def api_admin_user_action():
    data = request.get_json(silent=True) or {}
    t = str(data.get("username", "")); act = str(data.get("action", ""))
    me = session["user"]
    def bad(msg, code=400): return jsonify({"ok": False, "error": msg}), code
    with _ADMIN_OPS:
        users = load_users()
        if t not in users: return bad("User not found", 404)
        risky = act in ("ban", "delete", "remove_admin")
        if risky and t == me: return bad("You can't do this to your own account")
        if risky and t in ENV_ADMINS: return bad("This is a protected admin account")

        def stop_bot_if_owner():
            with manager.lock: own = manager.running and manager.started_by == t
            if own: manager.stop()

        if act == "password":
            p = str(data.get("password", ""))
            if len(p) < 6: return bad("Password must be at least 6 characters")
            users[t] = hash_pw(p); save_users(users); msg = f"Password updated for {t}"
        elif act == "ban":
            update_admin_data(lambda d: d["banned"].append(t) if t not in d["banned"] else None)
            stop_bot_if_owner(); msg = f"{t} banned"
        elif act == "unban":
            update_admin_data(lambda d: d.__setitem__("banned", [x for x in d["banned"] if x != t]))
            msg = f"{t} unbanned"
        elif act == "make_admin":
            update_admin_data(lambda d: d["admins"].append(t) if t not in d["admins"] else None)
            msg = f"{t} is now an admin"
        elif act == "remove_admin":
            update_admin_data(lambda d: d.__setitem__("admins", [x for x in d["admins"] if x != t]))
            msg = f"{t} is no longer an admin"
        elif act == "clear_accounts":
            a = load_user_accounts_all(); a[t] = []; save_user_accounts_all(a)
            msg = f"Cleared game accounts of {t}"
        elif act == "delete":
            stop_bot_if_owner()
            del users[t]; save_users(users)
            a = load_user_accounts_all(); a.pop(t, None); save_user_accounts_all(a)
            def _f(d):
                d["admins"] = [x for x in d["admins"] if x != t]
                d["banned"] = [x for x in d["banned"] if x != t]
            update_admin_data(_f); msg = f"{t} deleted"
        else:
            return bad("Unknown action")
    audit(act, t)
    return jsonify({"ok": True, "message": msg})


@app.route("/api/admin/user-accounts")
@admin_required
def api_admin_user_accounts():
    u = request.args.get("u", "")
    if u not in load_users(): return jsonify({"ok": False, "error": "User not found"}), 404
    out = []
    for a in load_user_accounts_all().get(u, []):
        ext = _extract_uid_pw(a)
        if ext: out.append({"uid": ext[0], "password": _mask(ext[1])})
    return jsonify({"ok": True, "accounts": out})


@app.route("/api/admin/settings", methods=["POST"])
@admin_required
def api_admin_settings():
    data = request.get_json(silent=True) or {}
    changed = []
    def _f(d):
        if "registration_open" in data:
            d["registration_open"] = bool(data["registration_open"]); changed.append(f"registration={'open' if d['registration_open'] else 'closed'}")
        if "announcement" in data:
            d["announcement"] = str(data["announcement"]).strip()[:300]; changed.append("announcement")
    update_admin_data(_f)
    audit("settings", "", ", ".join(changed))
    return jsonify({"ok": True, "message": "Settings saved"})


@app.route("/api/admin/bot", methods=["GET"])
@admin_required
def api_admin_bot():
    st = manager.status(); st.pop("logs", None)
    return jsonify({"ok": True, **st})


@app.route("/api/admin/bot", methods=["POST"])
@admin_required
def api_admin_bot_action():
    act = str((request.get_json(silent=True) or {}).get("action", ""))
    if act == "stop": r = manager.stop()
    elif act == "reset": r = manager.reset()
    elif act == "stop_reset":
        manager.stop(); r = manager.reset()
    else: return jsonify({"ok": False, "error": "Unknown action"}), 400
    audit("bot_" + act)
    return jsonify(r)


@app.route("/api/admin/audit")
@admin_required
def api_admin_audit():
    return jsonify({"ok": True, "audit": list(reversed(load_admin_data()["audit"]))[:100]})


_ensure_default_admin()

if __name__ == "__main__":
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    app.run(host="0.0.0.0", port=5090, threaded=True)