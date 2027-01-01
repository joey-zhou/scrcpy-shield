<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { ScrcpyWebCodecsPlayer } from "./decoder";
import type {
  AdbDevice,
  AuditEntry,
  PendingApprovalView,
  PrunedUiTree,
  ServerWsEvent,
  StatusResponse,
  TouchVisualEvent,
  UiNode,
  VaultState,
} from "./types";

interface ActiveTouch {
  id: string;
  kind: "tap" | "long_press" | "swipe";
  phase: "down" | "up";
  x: number;
  y: number;
  x2: number | null;
  y2: number | null;
  screenWidth: number;
  screenHeight: number;
  downPerf: number;
  upPerf: number | null;
  durationMs: number;
  holdVisibleMs: number;
  label: string | null;
}

const TOUCH_FADE_MS = 650;
const MIN_TOUCH_HOLD_MS = 250;
const RULER_SCALE_MS = 1000;

const TOKEN_STORAGE_KEY = "scrcpy_shield_bearer_token";

const token = ref<string>("");
const tokenInput = ref<string>("");
const authError = ref<string>("");
const authenticated = ref<boolean>(false);

const status = ref<StatusResponse | null>(null);
const vault = ref<VaultState>({
  blocked: true,
  foreground_package: null,
  foreground_activity: null,
  matched_rule: null,
  reason: "unknown_foreground_package",
});
const uiTree = ref<PrunedUiTree | null>(null);
const showOverlay = ref<boolean>(true);
const showTouchTrace = ref<boolean>(true);
const activeTouches = ref<ActiveTouch[]>([]);
const animNowPerf = ref<number>(performance.now());
const pendingApprovals = ref<PendingApprovalView[]>([]);
const auditEntries = ref<AuditEntry[]>([]);

const liveFps = ref<number>(0);
const streamWidth = ref<number>(1080);
const streamHeight = ref<number>(1920);
const streamCodec = ref<string>("h264");
const videoConnected = ref<boolean>(false);
const eventsConnected = ref<boolean>(false);
const decoderError = ref<string>("");
const actionFeedback = ref<string>("");
const urlInput = ref<string>("https://github.com/joey-zhou/scrcpy-shield");
const loadingTree = ref<boolean>(false);
const devices = ref<AdbDevice[]>([]);
const selectedSerial = ref<string>("");
const wirelessInput = ref<string>("");
const switchingDevice = ref<boolean>(false);
const connectingWireless = ref<boolean>(false);
const exportingAudit = ref<boolean>(false);
const deviceFeedback = ref<string>("");
const nowMs = ref<number>(Date.now());

const canvasRef = ref<HTMLCanvasElement | null>(null);
let player: ScrcpyWebCodecsPlayer | null = null;
let videoWs: WebSocket | null = null;
let eventsWs: WebSocket | null = null;
let reconnectTimer: number | null = null;
let clockTimer: number | null = null;
let touchRafId: number | null = null;

const selectedDeviceObj = computed<AdbDevice | null>(
  () => devices.value.find((d) => d.serial === selectedSerial.value) ?? null,
);

const webCodecsSupported = ScrcpyWebCodecsPlayer.isSupported();

const activeApproval = computed<PendingApprovalView | null>(
  () => pendingApprovals.value[0] ?? null,
);

const approvalRemainingSec = computed<number>(() => {
  if (!activeApproval.value) return 0;
  return Math.max(0, Math.ceil((activeApproval.value.expires_at_ms - nowMs.value) / 1000));
});

const approvalProgressPct = computed<number>(() => {
  const apr = activeApproval.value;
  if (!apr) return 0;
  const total = Math.max(1, apr.expires_at_ms - apr.created_at_ms);
  const rem = Math.max(0, apr.expires_at_ms - nowMs.value);
  return Math.min(100, (rem / total) * 100);
});

const crosshairPos = computed(() => {
  const apr = activeApproval.value;
  if (!apr || apr.screen_width <= 0 || apr.screen_height <= 0) return null;
  const xPct = Math.min(100, Math.max(0, (apr.x / apr.screen_width) * 100));
  const yPct = Math.min(100, Math.max(0, (apr.y / apr.screen_height) * 100));
  return { xPct, yPct };
});

function readTokenFromHash(): string {
  const hash = window.location.hash;
  if (hash.startsWith("#token=")) {
    const extracted = decodeURIComponent(hash.slice("#token=".length)).trim();
    // Strip bearer token from the address bar immediately to avoid accidental leakage.
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    return extracted;
  }
  return sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? "";
}

async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers ?? {});
  headers.set("Authorization", `Bearer ${token.value}`);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  return fetch(path, { ...init, headers });
}

async function unlockWithToken(rawToken: string): Promise<void> {
  const clean = rawToken.trim();
  if (!clean) {
    authError.value = "Bearer token is required.";
    return;
  }
  authError.value = "";
  token.value = clean;
  try {
    const resp = await apiFetch("/api/status");
    if (resp.status === 401) {
      authError.value = "Invalid Bearer token. Copy the token printed by `scrcpy-shield serve`.";
      authenticated.value = false;
      return;
    }
    const data = (await resp.json()) as StatusResponse;
    applyStatus(data);
    sessionStorage.setItem(TOKEN_STORAGE_KEY, clean);
    authenticated.value = true;
    void refreshDevices();
    connectSockets();
  } catch (err) {
    authError.value = `Failed to reach gateway: ${String(err)}`;
  }
}

function applyStatus(data: StatusResponse): void {
  status.value = data;
  if (data.session) {
    vault.value = data.session.vault;
    if (!selectedSerial.value) {
      selectedSerial.value = data.session.serial;
    }
    if (data.session.width > 0 && data.session.height > 0) {
      streamWidth.value = data.session.width;
      streamHeight.value = data.session.height;
    }
    if (data.session.codec) {
      streamCodec.value = data.session.codec;
    }
  }
  pendingApprovals.value = data.pending_approvals;
  auditEntries.value = [...data.recent_audit].reverse();
}

function wsOrigin(): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}`;
}

function initPlayer(): void {
  if (!canvasRef.value) return;
  if (player) {
    player.destroy();
  }
  player = new ScrcpyWebCodecsPlayer(canvasRef.value, {
    onMeta(codec, width, height) {
      streamCodec.value = codec;
      streamWidth.value = width;
      streamHeight.value = height;
    },
    onFps(fps) {
      liveFps.value = fps;
    },
    onVaultBlank() {
      liveFps.value = 0;
    },
    onError(msg) {
      decoderError.value = msg;
    },
  });
}

function connectSockets(): void {
  closeSockets();
  setTimeout(() => {
    initPlayer();
    openEventsWs();
    openVideoWs();
  }, 30);
}

function openEventsWs(): void {
  const url = `${wsOrigin()}/ws/events?token=${encodeURIComponent(token.value)}`;
  const ws = new WebSocket(url);
  eventsWs = ws;
  ws.onopen = () => {
    if (eventsWs === ws) eventsConnected.value = true;
  };
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data as string) as ServerWsEvent;
      handleServerEvent(msg);
    } catch {
      // Ignore malformed frames.
    }
  };
  ws.onclose = () => {
    if (eventsWs !== ws) return;
    eventsConnected.value = false;
    scheduleReconnect();
  };
}

function openVideoWs(): void {
  const url = `${wsOrigin()}/ws/video?token=${encodeURIComponent(token.value)}`;
  const ws = new WebSocket(url);
  videoWs = ws;
  ws.binaryType = "arraybuffer";
  ws.onopen = () => {
    if (videoWs === ws) {
      videoConnected.value = true;
      decoderError.value = "";
    }
  };
  ws.onmessage = (ev) => {
    if (videoWs === ws && ev.data instanceof ArrayBuffer) {
      player?.handleBinaryFrame(ev.data);
    }
  };
  ws.onclose = () => {
    if (videoWs !== ws) return;
    videoConnected.value = false;
    liveFps.value = 0;
    scheduleReconnect();
  };
}

function reconnectVideoStream(): void {
  const prev = videoWs;
  videoWs = null;
  prev?.close();
  videoConnected.value = false;
  liveFps.value = 0;
  initPlayer();
  openVideoWs();
}

function scheduleReconnect(): void {
  if (!authenticated.value || reconnectTimer !== null) return;
  reconnectTimer = window.setTimeout(() => {
    reconnectTimer = null;
    if (authenticated.value && (!eventsConnected.value || !videoConnected.value)) {
      connectSockets();
    }
  }, 1500);
}

function closeSockets(): void {
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  eventsWs?.close();
  videoWs?.close();
  eventsWs = null;
  videoWs = null;
}

function handleServerEvent(ev: ServerWsEvent): void {
  if (ev.type === "init") {
    applyStatus(ev.status);
    uiTree.value = ev.ui_tree;
  } else if (ev.type === "session_changed") {
    applyStatus(ev.status);
    if (ev.status.session?.serial) {
      selectedSerial.value = ev.status.session.serial;
    }
    uiTree.value = null;
    clearTouchMarkers();
    player?.clearCanvas();
    reconnectVideoStream();
    void refreshDevices();
  } else if (ev.type === "vault_changed") {
    vault.value = ev.vault;
    if (ev.vault.blocked) {
      uiTree.value = null;
      clearTouchMarkers();
      player?.clearCanvas();
    }
  } else if (ev.type === "approval") {
    if (ev.event.kind === "requested") {
      pendingApprovals.value = [
        ...pendingApprovals.value.filter((a) => a.id !== ev.event.approval.id),
        ev.event.approval,
      ];
    } else {
      const resolvedId = ev.event.id;
      pendingApprovals.value = pendingApprovals.value.filter((a) => a.id !== resolvedId);
    }
  } else if (ev.type === "audit") {
    auditEntries.value = [ev.entry, ...auditEntries.value].slice(0, 120);
  } else if (ev.type === "ui_tree_updated") {
    uiTree.value = ev.ui_tree;
  } else if (ev.type === "touch") {
    ingestTouchEvent(ev.event);
  }
}

function ingestTouchEvent(ev: TouchVisualEvent): void {
  if (vault.value.blocked) return;
  const perfNow = performance.now();
  const idx = activeTouches.value.findIndex((t) => t.id === ev.id);
  const entry: ActiveTouch =
    idx >= 0
      ? {
          ...activeTouches.value[idx],
          phase: ev.phase,
          upPerf: ev.phase === "up" ? perfNow : null,
          durationMs: ev.duration_ms,
          holdVisibleMs: Math.max(MIN_TOUCH_HOLD_MS, ev.hold_visible_ms || ev.duration_ms),
        }
      : {
          id: ev.id,
          kind: ev.kind,
          phase: ev.phase,
          x: ev.x,
          y: ev.y,
          x2: ev.x2,
          y2: ev.y2,
          screenWidth: ev.screen_width > 0 ? ev.screen_width : streamWidth.value,
          screenHeight: ev.screen_height > 0 ? ev.screen_height : streamHeight.value,
          downPerf: perfNow,
          upPerf: ev.phase === "up" ? perfNow : null,
          durationMs: ev.duration_ms,
          holdVisibleMs: Math.max(MIN_TOUCH_HOLD_MS, ev.hold_visible_ms || ev.duration_ms),
          label: ev.label,
        };

  if (idx >= 0) {
    const next = [...activeTouches.value];
    next[idx] = entry;
    activeTouches.value = next;
  } else {
    activeTouches.value = [...activeTouches.value.slice(-11), entry];
  }
  ensureTouchRaf();
}

function clearTouchMarkers(): void {
  activeTouches.value = [];
  if (touchRafId !== null) {
    cancelAnimationFrame(touchRafId);
    touchRafId = null;
  }
}

function ensureTouchRaf(): void {
  if (touchRafId !== null) return;
  const step = (now: number) => {
    animNowPerf.value = now;
    const kept = activeTouches.value.filter((t) => {
      if (t.phase === "down") {
        // Failsafe expiry in case an up event is lost on reconnect.
        return now - t.downPerf < 6500;
      }
      const ageMs = now - t.downPerf;
      return ageMs < t.holdVisibleMs + TOUCH_FADE_MS;
    });
    activeTouches.value = kept;
    if (kept.length > 0) {
      touchRafId = requestAnimationFrame(step);
    } else {
      touchRafId = null;
    }
  };
  touchRafId = requestAnimationFrame(step);
}

function touchOpacity(t: ActiveTouch): number {
  if (t.phase === "down") return 1;
  const age = animNowPerf.value - t.downPerf;
  if (age <= t.holdVisibleMs) return 1;
  const progress = Math.min(1, (age - t.holdVisibleMs) / TOUCH_FADE_MS);
  return Math.max(0, 1 - progress * progress);
}

function touchElapsedMs(t: ActiveTouch): number {
  if (t.phase === "down") {
    return Math.max(0, Math.round(animNowPerf.value - t.downPerf));
  }
  return Math.max(0, Math.round(t.durationMs));
}

function touchRingScale(t: ActiveTouch): number {
  const age = animNowPerf.value - t.downPerf;
  if (t.phase === "down") {
    if (t.kind === "long_press") {
      return 1 + 0.14 * Math.sin(age / 90);
    }
    return 0.88 + Math.min(0.24, age / 250);
  }
  const fadeProgress = Math.min(1, Math.max(0, age - t.holdVisibleMs) / TOUCH_FADE_MS);
  return 1 + fadeProgress * 0.65;
}

function touchPct(val: number, maxVal: number): number {
  return Math.min(100, Math.max(0, (val / Math.max(1, maxVal)) * 100));
}

function touchRulerPct(t: ActiveTouch): number {
  return Math.min(100, (touchElapsedMs(t) / RULER_SCALE_MS) * 100);
}

function touchBadgeText(t: ActiveTouch): string {
  const ms = touchElapsedMs(t);
  if (t.kind === "swipe") return `SWIPE · ${ms}ms`;
  if (t.kind === "long_press") return `HOLD · ${ms}ms`;
  return `TAP · ${ms}ms`;
}

function touchBadgeStyle(t: ActiveTouch) {
  const x = t.kind === "swipe" && t.x2 !== null ? (t.x + t.x2) / 2 : t.x;
  const y = t.kind === "swipe" && t.y2 !== null ? (t.y + t.y2) / 2 : t.y;
  const xPct = touchPct(x, t.screenWidth);
  const yPct = touchPct(y, t.screenHeight);
  const alignLeft = xPct > 68;
  const placeBelow = yPct < 14;
  return {
    left: `${xPct}%`,
    top: `${yPct}%`,
    transform: `translate(${alignLeft ? "calc(-100% - 14px)" : "14px"}, ${
      placeBelow ? "14px" : "calc(-100% - 14px)"
    })`,
  };
}

function swipeDotPos(t: ActiveTouch) {
  const x2 = t.x2 ?? t.x;
  const y2 = t.y2 ?? t.y;
  const dur = Math.max(120, t.durationMs || 280);
  const ratio = t.phase === "down" ? Math.min(1, (animNowPerf.value - t.downPerf) / dur) : 1;
  return {
    x: t.x + (x2 - t.x) * ratio,
    y: t.y + (y2 - t.y) * ratio,
  };
}

function swipeArrowPoints(t: ActiveTouch): string {
  const x2 = t.x2 ?? t.x;
  const y2 = t.y2 ?? t.y;
  const dx = x2 - t.x;
  const dy = y2 - t.y;
  const len = Math.hypot(dx, dy);
  if (len < 1) return "";
  const ux = dx / len;
  const uy = dy / len;
  const head = Math.max(14, Math.min(34, t.screenWidth * 0.032));
  const wing = head * 0.52;
  const bx = x2 - ux * head;
  const by = y2 - uy * head;
  const p1x = bx - uy * wing;
  const p1y = by + ux * wing;
  const p2x = bx + uy * wing;
  const p2y = by - ux * wing;
  return `${x2},${y2} ${p1x},${p1y} ${p2x},${p2y}`;
}

async function resolveApproval(decision: "allow" | "deny"): Promise<void> {
  const current = activeApproval.value;
  if (!current) return;
  try {
    await apiFetch(`/api/approvals/${encodeURIComponent(current.id)}`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    });
  } catch (err) {
    actionFeedback.value = `Approval error: ${String(err)}`;
  }
}

async function refreshUiTree(): Promise<void> {
  loadingTree.value = true;
  actionFeedback.value = "";
  try {
    const resp = await apiFetch("/api/ui-tree");
    const data = await resp.json();
    if (!resp.ok) {
      actionFeedback.value = data.error ?? "Failed to capture UI tree";
    } else {
      uiTree.value = data.ui_tree as PrunedUiTree;
    }
  } catch (err) {
    actionFeedback.value = String(err);
  } finally {
    loadingTree.value = false;
  }
}

async function tapNode(node: UiNode): Promise<void> {
  actionFeedback.value = "";
  try {
    const resp = await apiFetch("/api/actions/tap", {
      method: "POST",
      body: JSON.stringify({ node_id: node.id }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      actionFeedback.value = `${data.code ?? "BLOCKED"}: ${data.error ?? "rejected"}`;
    }
  } catch (err) {
    actionFeedback.value = String(err);
  }
}

async function onCanvasClick(ev: MouseEvent): Promise<void> {
  if (vault.value.blocked || !canvasRef.value) return;
  const rect = canvasRef.value.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return;
  const x = Math.round(((ev.clientX - rect.left) / rect.width) * streamWidth.value);
  const y = Math.round(((ev.clientY - rect.top) / rect.height) * streamHeight.value);
  await triggerCoordinateTap(x, y, "Manual Canvas Tap", false);
}

async function triggerDemoCrosshair(): Promise<void> {
  const x = Math.round(streamWidth.value / 2);
  const y = Math.round(streamHeight.value * 0.72);
  await triggerCoordinateTap(x, y, "模拟高危按钮：确认支付 / Send", true);
}

async function triggerCoordinateTap(
  x: number,
  y: number,
  label: string,
  forceApproval: boolean,
): Promise<void> {
  actionFeedback.value = "";
  try {
    const resp = await apiFetch("/api/actions/tap", {
      method: "POST",
      body: JSON.stringify({ x, y, label, force_approval: forceApproval }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      actionFeedback.value = `${data.code ?? "BLOCKED"}: ${data.error ?? "rejected"}`;
    }
  } catch (err) {
    actionFeedback.value = String(err);
  }
}

async function sendKey(keycode: number): Promise<void> {
  actionFeedback.value = "";
  try {
    const resp = await apiFetch("/api/actions/key", {
      method: "POST",
      body: JSON.stringify({ keycode }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      actionFeedback.value = `${data.code ?? "BLOCKED"}: ${data.error ?? "rejected"}`;
    }
  } catch (err) {
    actionFeedback.value = String(err);
  }
}

async function refreshDevices(): Promise<void> {
  try {
    const resp = await apiFetch("/api/devices");
    const data = await resp.json();
    if (!resp.ok) {
      deviceFeedback.value = data.error ?? "Failed to list ADB devices";
      return;
    }
    devices.value = (data.devices ?? []) as AdbDevice[];
    const active = (data.active_serial as string | null) ?? status.value?.session?.serial ?? "";
    if (active && (!selectedSerial.value || !devices.value.some((d) => d.serial === selectedSerial.value))) {
      selectedSerial.value = active;
    } else if (!selectedSerial.value && devices.value.length > 0) {
      selectedSerial.value = devices.value[0].serial;
    }
  } catch (err) {
    deviceFeedback.value = String(err);
  }
}

async function switchSelectedDevice(): Promise<void> {
  const serial = selectedSerial.value.trim();
  if (!serial) return;
  switchingDevice.value = true;
  deviceFeedback.value = "";
  try {
    const resp = await apiFetch("/api/devices/switch", {
      method: "POST",
      body: JSON.stringify({ serial }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      deviceFeedback.value = `${data.code ?? "ERROR"}: ${data.error ?? "switch failed"}`;
    } else {
      deviceFeedback.value = `Switched to ${serial}`;
    }
  } catch (err) {
    deviceFeedback.value = String(err);
  } finally {
    switchingDevice.value = false;
  }
}

async function connectWirelessAdb(): Promise<void> {
  const address = wirelessInput.value.trim();
  if (!address) return;
  connectingWireless.value = true;
  deviceFeedback.value = "";
  try {
    const resp = await apiFetch("/api/devices/connect", {
      method: "POST",
      body: JSON.stringify({ address }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      deviceFeedback.value = `${data.code ?? "ERROR"}: ${data.error ?? "connect failed"}`;
    } else {
      devices.value = (data.devices ?? []) as AdbDevice[];
      selectedSerial.value = address;
      wirelessInput.value = "";
      deviceFeedback.value = data.message ?? `Connected ${address}`;
    }
  } catch (err) {
    deviceFeedback.value = String(err);
  } finally {
    connectingWireless.value = false;
  }
}

async function submitOpenUrl(): Promise<void> {
  actionFeedback.value = "";
  try {
    const resp = await apiFetch("/api/actions/open-url", {
      method: "POST",
      body: JSON.stringify({ url: urlInput.value }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      actionFeedback.value = `${data.code ?? "BLOCKED"}: ${data.error ?? "rejected"}`;
    } else {
      actionFeedback.value = `Opened ${data.url}`;
    }
  } catch (err) {
    actionFeedback.value = String(err);
  }
}

async function exportAuditJson(): Promise<void> {
  exportingAudit.value = true;
  try {
    const resp = await apiFetch("/api/audit/export");
    if (!resp.ok) {
      actionFeedback.value = `Audit export failed (HTTP ${resp.status})`;
      return;
    }
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `scrcpy-shield-audit-${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    actionFeedback.value = `Audit export failed: ${String(err)}`;
  } finally {
    exportingAudit.value = false;
  }
}

function boxStyle(b: { x: number; y: number; width: number; height: number }) {
  const w = Math.max(1, streamWidth.value);
  const h = Math.max(1, streamHeight.value);
  return {
    left: `${(b.x / w) * 100}%`,
    top: `${(b.y / h) * 100}%`,
    width: `${(b.width / w) * 100}%`,
    height: `${(b.height / h) * 100}%`,
  };
}

function formatTime(ms: number): string {
  return new Date(ms).toLocaleTimeString([], { hour12: false });
}

function onKeyDown(ev: KeyboardEvent): void {
  if (!activeApproval.value) return;
  const tag = (ev.target as HTMLElement | null)?.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA") return;
  if (ev.code === "Space") {
    ev.preventDefault();
    void resolveApproval("allow");
  } else if (ev.code === "Escape") {
    ev.preventDefault();
    void resolveApproval("deny");
  }
}

onMounted(() => {
  window.addEventListener("keydown", onKeyDown);
  clockTimer = window.setInterval(() => {
    nowMs.value = Date.now();
  }, 120);

  const initialToken = readTokenFromHash();
  if (initialToken) {
    tokenInput.value = initialToken;
    void unlockWithToken(initialToken);
  }
});

onBeforeUnmount(() => {
  window.removeEventListener("keydown", onKeyDown);
  if (clockTimer !== null) clearInterval(clockTimer);
  clearTouchMarkers();
  closeSockets();
  player?.destroy();
});
</script>

<template>
  <div v-if="!authenticated" class="auth-gate">
    <div class="auth-card">
      <h1>scrcpy-shield HUD</h1>
      <p>
        Loopback security gateway requires your 32-byte session Bearer Token. Open the
        <code>HUD URL</code> printed by <code>scrcpy-shield serve</code> or paste the token below.
      </p>
      <form class="auth-form" @submit.prevent="unlockWithToken(tokenInput)">
        <input
          v-model="tokenInput"
          type="password"
          placeholder="Paste 64-char Bearer Token..."
          autocomplete="off"
        />
        <button class="primary" type="submit">Unlock</button>
      </form>
      <p v-if="authError" class="toast">{{ authError }}</p>
    </div>
  </div>

  <div v-else class="hud-layout">
    <main class="stage-col">
      <header class="topbar">
        <div class="brand">
          <span
            class="shield-dot"
            :class="{ blocked: vault.blocked, pending: !vault.blocked && !!activeApproval }"
          />
          <span>scrcpy-shield</span>
          <span class="pill">{{ status?.version ?? "0.4.0" }}</span>
        </div>
        <div class="pill-row">
          <span v-if="status?.session?.virtual_display" class="pill isolated">
            Virtual Display Isolated{{
              status.session.display_id ? ` · #${status.session.display_id}` : ""
            }}
          </span>
          <span class="pill" :class="vault.blocked ? 'danger' : 'safe'">
            {{
              vault.blocked
                ? `VAULT BLOCKED · ${vault.foreground_package ?? "UNKNOWN"}`
                : `PROTECTED · ${vault.foreground_package ?? "READY"}`
            }}
          </span>
          <span class="pill">{{ streamCodec.toUpperCase() }} {{ streamWidth }}x{{ streamHeight }}</span>
          <span class="pill safe">{{ liveFps }} FPS</span>
          <span class="pill">WS {{ videoConnected && eventsConnected ? "LIVE" : "SYNCING" }}</span>
        </div>
      </header>

      <div v-if="uiTree && !uiTree.injection_scan.safe" class="injection-banner">
        <div>
          <strong>ON-SCREEN INJECTION BLOCKED</strong> ·
          {{ uiTree.injection_scan.flagged_reason ?? "Suspicious prompt injection redacted from UI tree" }}
        </div>
        <span class="pill danger">{{ uiTree.injection_scan.engine }}</span>
      </div>

      <div v-if="activeApproval" class="approval-banner">
        <div class="approval-row">
          <div class="approval-info">
            <div class="approval-title">
              RED-CROSSHAIR APPROVAL · {{ activeApproval.label ?? activeApproval.action }}
            </div>
            <div class="approval-meta">
              {{ activeApproval.serial ? `${activeApproval.serial} · ` : "" }}({{ activeApproval.x }},
              {{ activeApproval.y }}) · {{ activeApproval.reason }} · Auto-DENY in
              {{ approvalRemainingSec }}s
            </div>
          </div>
          <div class="approval-actions">
            <button class="primary" @click="resolveApproval('allow')">Space · Allow Once</button>
            <button class="danger" @click="resolveApproval('deny')">Esc · Deny</button>
          </div>
        </div>
        <div class="approval-bar-track">
          <div class="approval-bar-fill" :style="{ width: `${approvalProgressPct}%` }" />
        </div>
      </div>

      <section class="viewport-wrap">
        <div
          class="phone-frame"
          :class="{ 'vault-active': vault.blocked, 'approval-active': !!activeApproval }"
        >
          <canvas ref="canvasRef" class="phone-canvas" @click="onCanvasClick" />

          <!-- Compressed Accessibility Tree Green/Amber Numbered Boxes -->
          <div v-if="showOverlay && !vault.blocked && uiTree" class="overlay-layer">
            <div
              v-for="node in uiTree.nodes"
              :key="node.id"
              class="ui-box"
              :class="{ risky: node.requires_approval, injected: node.injection_blocked }"
              :style="boxStyle(node.bounds)"
              :title="`[${node.id}] ${node.label}`"
              @click.stop="tapNode(node)"
            >
              <span class="ui-badge">[{{ node.id }}]</span>
            </div>
          </div>

          <!-- Real-Time Touch Crosshair, Ripple Ring, Swipe Trajectory & Duration Ruler -->
          <div
            v-if="showTouchTrace && !vault.blocked && activeTouches.length > 0"
            class="touch-layer"
          >
            <div
              v-for="t in activeTouches"
              :key="t.id"
              class="touch-marker"
              :class="[t.kind, t.phase]"
              :style="{ opacity: touchOpacity(t) }"
            >
              <svg
                v-if="t.kind === 'swipe' && t.x2 !== null && t.y2 !== null"
                class="touch-swipe-svg"
                :viewBox="`0 0 ${t.screenWidth} ${t.screenHeight}`"
                preserveAspectRatio="xMidYMid meet"
              >
                <line
                  class="touch-swipe-line-glow"
                  :x1="t.x"
                  :y1="t.y"
                  :x2="t.x2"
                  :y2="t.y2"
                  :stroke-width="Math.max(8, t.screenWidth * 0.018)"
                />
                <line
                  class="touch-swipe-line"
                  :x1="t.x"
                  :y1="t.y"
                  :x2="t.x2"
                  :y2="t.y2"
                  :stroke-width="Math.max(3, t.screenWidth * 0.008)"
                />
                <polygon
                  v-if="swipeArrowPoints(t)"
                  class="touch-swipe-arrow"
                  :points="swipeArrowPoints(t)"
                />
                <circle
                  class="touch-swipe-start"
                  :cx="t.x"
                  :cy="t.y"
                  :r="Math.max(6, t.screenWidth * 0.012)"
                />
                <circle
                  class="touch-swipe-bead"
                  :cx="swipeDotPos(t).x"
                  :cy="swipeDotPos(t).y"
                  :r="Math.max(8, t.screenWidth * 0.017)"
                />
              </svg>

              <template v-else>
                <div
                  class="touch-cross-h"
                  :style="{
                    left: `${touchPct(t.x, t.screenWidth)}%`,
                    top: `${touchPct(t.y, t.screenHeight)}%`,
                  }"
                />
                <div
                  class="touch-cross-v"
                  :style="{
                    left: `${touchPct(t.x, t.screenWidth)}%`,
                    top: `${touchPct(t.y, t.screenHeight)}%`,
                  }"
                />
                <div
                  class="touch-ring"
                  :class="{ hold: t.kind === 'long_press' }"
                  :style="{
                    left: `${touchPct(t.x, t.screenWidth)}%`,
                    top: `${touchPct(t.y, t.screenHeight)}%`,
                    transform: `translate(-50%, -50%) scale(${touchRingScale(t)})`,
                  }"
                />
                <div
                  class="touch-dot"
                  :style="{
                    left: `${touchPct(t.x, t.screenWidth)}%`,
                    top: `${touchPct(t.y, t.screenHeight)}%`,
                  }"
                />
              </template>

              <div class="touch-pill" :style="touchBadgeStyle(t)">
                <div class="touch-pill-head">
                  <span>{{ touchBadgeText(t) }}</span>
                  <span class="touch-pill-xy">({{ t.x }},{{ t.y }})</span>
                </div>
                <div class="touch-ruler-track">
                  <div class="touch-ruler-fill" :style="{ width: `${touchRulerPct(t)}%` }" />
                  <span class="touch-ruler-tick" style="left: 25%" />
                  <span class="touch-ruler-tick" style="left: 50%" />
                  <span class="touch-ruler-tick" style="left: 75%" />
                </div>
              </div>
            </div>
          </div>

          <!-- Red Crosshair Approval Reticle -->
          <div v-if="activeApproval && crosshairPos && !vault.blocked" class="crosshair-layer">
            <div class="crosshair-h" :style="{ top: `${crosshairPos.yPct}%` }" />
            <div class="crosshair-v" :style="{ left: `${crosshairPos.xPct}%` }" />
            <div
              class="crosshair-reticle"
              :style="{ left: `${crosshairPos.xPct}%`, top: `${crosshairPos.yPct}%` }"
            />
            <div
              v-if="activeApproval.bounds"
              class="crosshair-box"
              :style="boxStyle(activeApproval.bounds)"
            />
          </div>

          <!-- Fail-Closed Protected App Vault Blackout Mask -->
          <div v-if="vault.blocked" class="vault-mask">
            <div class="vault-icon">&#x1F6E1;</div>
            <h2>PROTECTED APP VAULT ACTIVE</h2>
            <code>{{ vault.foreground_package ?? "UNKNOWN FOREGROUND (FAIL-CLOSED)" }}</code>
            <p v-if="vault.matched_rule">Matched vault rule: {{ vault.matched_rule }}</p>
            <p>
              Video frames are blanked before transport and all agent taps, text input, UI-tree
              reads, and intents are hard-blocked.
            </p>
          </div>
        </div>
      </section>

      <div v-if="!webCodecsSupported" class="toast">
        Browser WebCodecs VideoDecoder is unavailable. Open in Chrome/Edge on http://127.0.0.1.
      </div>
      <div v-else-if="decoderError" class="toast">{{ decoderError }}</div>
    </main>

    <aside class="side-col">
      <div class="card">
        <div class="card-head">
          <span class="card-title">Security &amp; Device</span>
          <span class="pill">{{ status?.vault_rules ?? 0 }} vault rules</span>
        </div>
        <div class="kv-grid">
          <span class="kv-k">Serial</span>
          <span class="kv-v">{{ status?.session?.serial ?? "-" }}</span>
          <span class="kv-k">Model</span>
          <span class="kv-v">{{ status?.session?.device_name ?? status?.session?.model ?? "-" }}</span>
          <span class="kv-k">Foreground</span>
          <span class="kv-v">{{ vault.foreground_package ?? "<unknown>" }}</span>
          <span class="kv-k">Display</span>
          <span class="kv-v">{{
            status?.session?.virtual_display
              ? `Isolated ${status.session.display_id ? `#${status.session.display_id}` : "(pending)"}${status.session.virtual_display_spec ? ` · ${status.session.virtual_display_spec}` : ""}`
              : "Main Display #0"
          }}</span>
          <span class="kv-k">Server</span>
          <span class="kv-v">scrcpy-server v{{ status?.session?.scrcpy_version ?? "5.2" }}</span>
          <span class="kv-k">Allowlist</span>
          <span class="kv-v">{{
            (status?.allowed_serials?.length ?? 0) > 0
              ? `Locked (${status?.allowed_serials?.length})`
              : "Open (any)"
          }}</span>
          <span class="kv-k">Device Policy</span>
          <span class="kv-v">{{
            status?.active_device_policy?.read_only
              ? "Read-Only"
              : status?.active_device_policy?.has_override
                ? `Scoped${status.active_device_policy.label ? ` · ${status.active_device_policy.label}` : ""}`
                : "Default"
          }}</span>
          <span class="kv-k">ONNX Slot</span>
          <span class="kv-v">{{ status?.scanner_model_id ?? "zzq980308/shield-onnx-bi" }}</span>
          <span class="kv-k">MCP Gateway</span>
          <span class="kv-v">POST /mcp &amp; stdio (11 tools)</span>
        </div>

        <div class="device-controls">
          <div class="device-row">
            <select v-model="selectedSerial" class="device-select" aria-label="Target Android device">
              <option v-if="devices.length === 0" value="">No ADB devices found</option>
              <option v-for="dev in devices" :key="dev.serial" :value="dev.serial">
                {{ dev.serial }}{{ dev.model ? ` · ${dev.model}` : "" }} ({{ dev.state }}){{
                  dev.allowed === false ? " [BLOCKED]" : dev.read_only ? " [RO]" : ""
                }}
              </option>
            </select>
            <button type="button" title="Refresh ADB devices" @click="refreshDevices">↻</button>
            <button
              type="button"
              class="primary"
              :disabled="
                switchingDevice ||
                !selectedSerial ||
                selectedSerial === status?.session?.serial ||
                selectedDeviceObj?.allowed === false
              "
              @click="switchSelectedDevice"
            >
              {{ switchingDevice ? "..." : "Switch" }}
            </button>
          </div>
          <form class="url-row" @submit.prevent="connectWirelessAdb">
            <input
              v-model="wirelessInput"
              type="text"
              placeholder="Wi-Fi ADB host:port (e.g. 192.168.1.25:5555)"
            />
            <button type="submit" :disabled="connectingWireless || !wirelessInput.trim()">
              {{ connectingWireless ? "..." : "Connect" }}
            </button>
          </form>
          <div v-if="deviceFeedback" class="toast">{{ deviceFeedback }}</div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <span class="card-title">Firewall &amp; Device Controls</span>
        </div>
        <div class="btn-grid">
          <button class="primary" :disabled="loadingTree || vault.blocked" @click="refreshUiTree">
            {{ loadingTree ? "Scanning..." : "Scan UI Tree" }}
          </button>
          <button @click="showOverlay = !showOverlay">
            {{ showOverlay ? "Hide Boxes" : "Show Boxes" }}
          </button>
          <button @click="showTouchTrace = !showTouchTrace">
            {{ showTouchTrace ? "Touch Trace: ON" : "Touch Trace: OFF" }}
          </button>
          <button class="warn" :disabled="vault.blocked" @click="triggerDemoCrosshair">
            Test Red Crosshair
          </button>
          <button :disabled="vault.blocked" @click="sendKey(4)">Back (Key 4)</button>
          <button :disabled="vault.blocked" @click="sendKey(3)">Home (Key 3)</button>
          <button :disabled="vault.blocked" @click="sendKey(187)">Recents</button>
        </div>

        <form class="url-row" @submit.prevent="submitOpenUrl">
          <input v-model="urlInput" type="text" placeholder="https://... or try tel:*#06#" />
          <button type="submit">Open URL</button>
        </form>
        <div v-if="actionFeedback" class="toast">{{ actionFeedback }}</div>
      </div>

      <div class="card">
        <div class="card-head">
          <span class="card-title">Compressed UI Tree</span>
          <span v-if="uiTree" class="pill safe">
            {{ uiTree.kept_nodes }}/{{ uiTree.total_raw_nodes }} (-{{ uiTree.reduction_percent }}%)
          </span>
        </div>
        <div v-if="uiTree && uiTree.nodes.length > 0" class="tree-list">
          <div
            v-for="node in uiTree.nodes"
            :key="node.id"
            class="tree-item"
            :class="{ risky: node.requires_approval }"
            @click="tapNode(node)"
          >
            <span class="tree-label">
              <span class="tree-id">[{{ node.id }}]</span>{{ node.label }}
            </span>
            <span class="pill" :class="node.injection_blocked ? 'danger' : ''">
              {{ node.injection_blocked ? "INJECT" : node.requires_approval ? "GATE" : "SAFE" }}
            </span>
          </div>
        </div>
        <div v-else style="font-size: 12px; color: var(--muted)">
          Click "Scan UI Tree" to extract numbered interactive nodes and overlay them on the live
          60fps stream.
        </div>
      </div>

      <div class="card" style="flex: 1; min-height: 180px">
        <div class="card-head">
          <span class="card-title">Live Audit Timeline</span>
          <div style="display: flex; align-items: center; gap: 6px">
            <span class="pill">{{ auditEntries.length }}</span>
            <button
              type="button"
              style="padding: 4px 8px; font-size: 11px"
              :disabled="exportingAudit"
              @click="exportAuditJson"
            >
              {{ exportingAudit ? "..." : "Export JSON" }}
            </button>
          </div>
        </div>
        <div class="audit-list">
          <div
            v-for="entry in auditEntries"
            :key="entry.id"
            class="audit-row"
            :class="[entry.severity, entry.category === 'mcp' ? 'mcp' : '']"
          >
            <div class="audit-head">
              <span>{{ entry.category.toUpperCase() }}</span>
              <span>{{ formatTime(entry.timestamp_ms) }}</span>
            </div>
            <div>{{ entry.message }}</div>
          </div>
        </div>
      </div>
    </aside>
  </div>
</template>
