"""Runtime configuration for mamtamobile — the dynamic mobile-testing service.

Everything is environment-driven. The agent layer (explorer/orchestrator/analyst)
points at the same local Anthropic-format proxy Scout uses, so a single proxy
serves static + dynamic. The device, proxy-capture, and scan-storage knobs are
grouped below. Mirrors the ``Config`` dataclass style of ``scout/scout/config.py``.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _strip_v1(url: str) -> str:
    return url.rstrip("/").removesuffix("/v1")


def _load_dotenv() -> None:
    """Load a ``.env`` (walking up from CWD, then the package dir) into ``os.environ``
    without overriding already-set vars. Dependency-free — mirrors how Scout
    auto-loads its ``.env`` so the same proxy creds work here."""
    seen: set[str] = set()
    candidates = []
    cur = Path.cwd()
    for d in [cur, *cur.parents]:
        candidates.append(d / ".env")
    candidates.append(Path(__file__).resolve().parent.parent / ".env")
    for env_path in candidates:
        key = str(env_path)
        if key in seen or not env_path.is_file():
            continue
        seen.add(key)
        try:
            for line in env_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip().strip('"').strip("'")
                if k and k not in os.environ:
                    os.environ[k] = v
        except OSError:
            pass
        return  # first .env found wins


@dataclass
class Config:
    # --- Agent LLM (Anthropic-format /v1/messages route on the local proxy) ---
    anthropic_base_url: str = field(
        default_factory=lambda: os.environ.get("ANTHROPIC_BASE_URL", "http://100.119.38.8:4000")
    )
    anthropic_api_key: str = field(
        default_factory=lambda: os.environ.get("ANTHROPIC_API_KEY", "sk-local-no-auth")
    )
    model: str = field(
        default_factory=lambda: os.environ.get(
            "ANTHROPIC_MODEL",
            os.environ.get("LITELLM_MODEL", "local-qwen3.6-35b-a3b-q8"),
        )
    )
    max_tokens: int = field(default_factory=lambda: int(os.environ.get("MM_MAX_TOKENS", "8192")))
    temperature: float = field(default_factory=lambda: float(os.environ.get("MM_TEMPERATURE", "0")))
    # Optional stronger model for the hard reasoning phases (business-logic domain model +
    # abuse cases, agentic active scan). Unset → those phases use the default model.
    reasoning_model: str | None = field(default_factory=lambda: os.environ.get("MM_REASONING_MODEL") or None)
    # The local proxy/model occasionally returns a 200 with EMPTY content (no text, no tool
    # call) — the "empty response" failure. That's not an HTTP error, so it isn't covered by
    # the client's normal retry; we re-request up to this many times.
    empty_retries: int = field(default_factory=lambda: int(os.environ.get("MM_EMPTY_RETRIES", "2")))

    # Optional vision-capable model (SAME proxy) used to judge a screenshot during
    # PoC validation — "did the exploit visibly work". Unset → fall back to the
    # accessibility tree (ui_state) + logcat. Point at e.g. a Qwen-VL.
    vision_model: str | None = field(default_factory=lambda: os.environ.get("MM_VISION_MODEL") or None)

    # --- Device control (MobileRun Portal + raw ADB) -------------------------
    # There is exactly ONE target device/emulator per scan, addressed by serial.
    device_serial: str | None = field(
        default_factory=lambda: os.environ.get("MM_DEVICE_SERIAL") or os.environ.get("ANDROID_SERIAL") or None
    )

    # --- Exploration coverage ------------------------------------------------
    # MobileRun's AgentConfig.max_steps defaults to a hardcoded 15 — far too few to
    # cover a real app. We drive exploration to CONVERGENCE instead: run the agent
    # in rounds, each round steered toward screens not yet seen, stopping only when
    # `explore_patience` consecutive rounds discover NO new screens (or the round /
    # step ceilings are hit). This is "explore until all screens are covered", with
    # bounded fallbacks so a broken app can't loop forever.
    explore_max_steps: int = field(default_factory=lambda: int(os.environ.get("MM_EXPLORE_MAX_STEPS", "80")))
    explore_max_rounds: int = field(default_factory=lambda: int(os.environ.get("MM_EXPLORE_MAX_ROUNDS", "8")))
    explore_patience: int = field(default_factory=lambda: int(os.environ.get("MM_EXPLORE_PATIENCE", "2")))
    # Manager-plans-then-Executor loop (reasoning=True) covers more thoroughly than
    # direct mode; on by default for exploration.
    explore_reasoning: bool = field(
        default_factory=lambda: os.environ.get("MM_EXPLORE_REASONING", "1").lower() in ("1", "true", "yes", "on")
    )
    explore_round_timeout: int = field(default_factory=lambda: int(os.environ.get("MM_EXPLORE_ROUND_TIMEOUT", "1200")))
    # Planner→executor exploration: a planner agent decomposes coverage into subgoals and
    # delegates each to an executor subagent that drives the device. Opt-in — the default
    # single-agent explorer is proven; enable to trial deeper, more deliberate coverage.
    explore_subagents: bool = field(
        default_factory=lambda: os.environ.get("MM_EXPLORE_SUBAGENTS", "0").lower() in ("1", "true", "yes", "on")
    )

    # --- Traffic capture (mitmproxy) -----------------------------------------
    # The device is routed through mitmproxy at proxy_host:proxy_port. proxy_host
    # must be an address the DEVICE can reach (host LAN IP, or 10.0.2.2 for an
    # emulator's host loopback). CA path is the mitmproxy CA cert pushed to the
    # device so TLS can be intercepted.
    proxy_host: str = field(default_factory=lambda: os.environ.get("MM_PROXY_HOST", "10.0.2.2"))
    proxy_port: int = field(default_factory=lambda: int(os.environ.get("MM_PROXY_PORT", "18080")))
    mitm_ca_path: str = field(
        default_factory=lambda: os.environ.get(
            "MM_MITM_CA_PATH", os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.pem")
        )
    )

    # --- Frida SSL-pinning bypass (Java/Kotlin apps) -------------------------
    # A universal unpinning script is injected into the target with Frida so the
    # mitmproxy CA is accepted and HTTPS is interceptable. ON by default — the
    # script no-ops harmlessly on apps that don't pin. Needs frida-server running
    # on the device (frida-python is the host side). ``frida_spawn`` launches the
    # app under Frida (hooks in place before the first connection); set it False to
    # attach to an already-running app instead.
    frida_enabled: bool = field(
        default_factory=lambda: os.environ.get("MM_FRIDA_ENABLED", "1").lower() in ("1", "true", "yes", "on")
    )
    frida_script: str = field(
        default_factory=lambda: os.environ.get(
            "MM_FRIDA_SCRIPT",
            str(Path(__file__).resolve().parent / "instrument" / "ssl-bypass.js"),
        )
    )
    frida_spawn: bool = field(
        default_factory=lambda: os.environ.get("MM_FRIDA_SPAWN", "1").lower() in ("1", "true", "yes", "on")
    )

    # --- Active scan gate ----------------------------------------------------
    # Active scan (request replay/mutation) and on-device PoC firing MUTATE the
    # target, so they are OFF unless explicitly enabled AND authorized. Mirrors
    # Mamta's active-sweep gate.
    active_scan_enabled: bool = field(
        default_factory=lambda: os.environ.get("MM_ACTIVE_SCAN_ENABLED", "0").lower() in ("1", "true", "yes", "on")
    )
    # How the (gated) active phase probes: "agentic" = LLM reads traffic, crafts
    # modified requests, resends, and judges (the closed loop); "rules" = the
    # deterministic replay/mutation engine; "both" = rules first, then agentic.
    active_mode: str = field(default_factory=lambda: os.environ.get("MM_ACTIVE_MODE", "agentic").lower())
    # Deterministic BOLA/BFLA auth-matrix sweep — replays every auth-bearing endpoint
    # with no/garbage/victim credentials. Runs alongside the active scan (same gate);
    # complements the agentic/rules probes. On by default when active is authorized.
    authmatrix_enabled: bool = field(
        default_factory=lambda: os.environ.get("MM_AUTHMATRIX_ENABLED", "1").lower() in ("1", "true", "yes", "on")
    )
    passive_scan_workers: int = field(default_factory=lambda: int(os.environ.get("MM_PASSIVE_SCAN_WORKERS", "4")))

    # --- On-device storage forensics (Insecure Data Storage) -----------------
    # Read-only inspection of what the app persists (shared_prefs, SQLite, files,
    # external storage, logcat, allowBackup). NOT mutating, so it runs ungated like
    # validation; degrades to a note-finding when the device/app data is unreadable.
    forensics_enabled: bool = field(
        default_factory=lambda: os.environ.get("MM_FORENSICS_ENABLED", "1").lower() in ("1", "true", "yes", "on")
    )

    # --- Business-logic testing (Phase 4c) -----------------------------------
    # Semantic domain-model + abuse-case testing. Runs when the active scan is
    # authorized. Destructive abuse (real transfers/purchases) is a SEPARATE gate.
    bizlogic_enabled: bool = field(
        default_factory=lambda: os.environ.get("MM_BIZLOGIC_ENABLED", "1").lower() in ("1", "true", "yes", "on")
    )
    bizlogic_destructive: bool = field(
        default_factory=lambda: os.environ.get("MM_BIZLOGIC_DESTRUCTIVE", "0").lower() in ("1", "true", "yes", "on")
    )
    bizlogic_max_cases: int = field(default_factory=lambda: int(os.environ.get("MM_BIZLOGIC_MAX_CASES", "40")))
    # Second identity (victim) for cross-account business flaws — JSON dict or a
    # path to a JSON file of login-field overrides, e.g. {"email":"v@x","password":"p"}.
    victim_credentials: str | None = field(default_factory=lambda: os.environ.get("MM_VICTIM_CREDENTIALS") or None)
    # N accounts for multi-account AuthN/AuthZ testing — a JSON list (or path to a JSON
    # file) of login-field dicts, e.g. [{"label":"user-a","email":"a@x","password":"p"},
    # {"label":"admin","email":"admin@x","password":"p"}]. When 2+ identities are present
    # the explorer logs in as EACH (pm-clear reset between them, traffic tagged per
    # identity) and the cross-user correlation engine swaps their tokens/object-ids to
    # find BOLA/IDOR/privilege escalation. Falls back to the single attacker/victim pair.
    credentials_list: str | None = field(default_factory=lambda: os.environ.get("MM_CREDENTIALS") or None)
    # Cross-user AuthZ correlation (deterministic token/object-id swapping across the
    # captured identities). Runs in the active-scan phase; same authorization gate.
    crossuser_enabled: bool = field(
        default_factory=lambda: os.environ.get("MM_CROSSUSER_ENABLED", "1").lower() in ("1", "true", "yes", "on")
    )
    # UI in-flight request rewriting (client-side-validation bypass). The addon only
    # applies armed rules when this is on; auto-enabled for the proxy when bizlogic runs.
    proxy_rewrite: bool = field(
        default_factory=lambda: os.environ.get("MM_PROXY_REWRITE", "0").lower() in ("1", "true", "yes", "on")
    )

    # --- Scan storage --------------------------------------------------------
    report_dir: str = field(default_factory=lambda: os.path.abspath(os.environ.get("MM_REPORT_DIR", "reports")))
    upload_dir: str = field(default_factory=lambda: os.path.abspath(os.environ.get("MM_UPLOAD_DIR", "uploads")))
    # Optional path to a Scout static report (final_report.json) to seed Phase-1
    # recon + drive the PoC validator. Linked by scanId.
    scout_report_dir: str | None = field(default_factory=lambda: os.environ.get("MM_SCOUT_REPORT_DIR") or None)

    # Live-event bus for the web UI (redis://…). Unset → no streaming; report/status
    # always come from disk so a Redis outage never breaks a scan.
    redis_url: str | None = field(default_factory=lambda: os.environ.get("MM_REDIS_URL") or None)

    pinned_scan_id: str | None = field(default_factory=lambda: os.environ.get("MM_SCAN_ID") or None)
    no_gui_launch: bool = field(default_factory=lambda: bool(os.environ.get("MM_NO_GUI_LAUNCH")))

    # --- Live device mirror (ws-scrcpy) --------------------------------------
    # Embed the device screen in the scan view via a ws-scrcpy instance (run it
    # separately: `cd ws-scrcpy && node dist/index.js`). H264 is decoded in the
    # browser. Great for watching the HITL login. The iframe targets the SAME
    # host the UI is served from, on this port.
    scrcpy_enabled: bool = field(
        default_factory=lambda: os.environ.get("MM_SCRCPY_ENABLED", "1").lower() in ("1", "true", "yes", "on")
    )
    scrcpy_port: int = field(default_factory=lambda: int(os.environ.get("MM_SCRCPY_PORT", "8000")))

    def report_path(self, scan_id: str) -> str:
        """Canonical absolute report dir for a scan — every stage writes here."""
        return os.path.abspath(os.path.join(self.report_dir, scan_id))

    def chat_base_url(self) -> str:
        """OpenAI-compatible endpoint for any chat-over-report use."""
        return os.environ.get("LITELLM_BASE_URL", f"{_strip_v1(self.anthropic_base_url)}/v1")

    def chat_api_key(self) -> str:
        return os.environ.get("LITELLM_API_KEY") or self.anthropic_api_key


def load_config() -> Config:
    # Load .env first (does not override real env vars), then build the config.
    _load_dotenv()
    # ANTHROPIC_BASE_URL must NOT carry a /v1 suffix (the proxy exposes
    # /v1/messages); normalise defensively so a pasted /v1 URL still works.
    cfg = Config()
    cfg.anthropic_base_url = _strip_v1(cfg.anthropic_base_url)
    Path(cfg.report_dir).mkdir(parents=True, exist_ok=True)
    Path(cfg.upload_dir).mkdir(parents=True, exist_ok=True)
    return cfg
