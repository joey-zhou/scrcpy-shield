const WS_FRAME_META = 0x01;
const WS_FRAME_VIDEO = 0x02;
const WS_FRAME_VAULT_BLANK = 0x03;

const FLAG_CONFIG = 0x01;
const FLAG_KEY_FRAME = 0x02;

export interface DecoderCallbacks {
  onMeta: (codec: string, width: number, height: number) => void;
  onFps: (fps: number) => void;
  onVaultBlank: () => void;
  onError: (msg: string) => void;
}

/**
 * Hardware-accelerated WebCodecs Annex-B H.264/H.265 decoder for scrcpy-server passthrough frames.
 */
export class ScrcpyWebCodecsPlayer {
  private canvas: HTMLCanvasElement;
  private ctx: CanvasRenderingContext2D | null;
  private callbacks: DecoderCallbacks;
  private decoder: VideoDecoder | null = null;
  private codecKind: "h264" | "h265" = "h264";
  private codecString = "avc1.42e01f";
  private width = 0;
  private height = 0;
  private configData: Uint8Array | null = null;
  private awaitingKeyFrame = true;
  private frameCounter = 0;
  private lastFpsTick = performance.now();

  constructor(canvas: HTMLCanvasElement, callbacks: DecoderCallbacks) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d", { alpha: false });
    this.callbacks = callbacks;
  }

  public static isSupported(): boolean {
    return typeof window !== "undefined" && "VideoDecoder" in window && "EncodedVideoChunk" in window;
  }

  public handleBinaryFrame(buffer: ArrayBuffer): void {
    const bytes = new Uint8Array(buffer);
    if (bytes.length === 0) return;

    const kind = bytes[0];
    if (kind === WS_FRAME_META) {
      this.handleMeta(bytes);
    } else if (kind === WS_FRAME_VIDEO) {
      this.handleVideoPacket(bytes);
    } else if (kind === WS_FRAME_VAULT_BLANK) {
      this.awaitingKeyFrame = true;
      this.clearCanvas();
      this.callbacks.onVaultBlank();
    }
  }

  public clearCanvas(): void {
    if (!this.ctx) return;
    this.ctx.fillStyle = "#05070c";
    this.ctx.fillRect(0, 0, this.canvas.width, this.canvas.height);
  }

  public destroy(): void {
    if (this.decoder) {
      try {
        if (this.decoder.state !== "closed") {
          this.decoder.close();
        }
      } catch {
        // Ignore teardown errors on already-closed decoders.
      }
      this.decoder = null;
    }
  }

  private handleMeta(bytes: Uint8Array): void {
    if (bytes.length < 10) return;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const codecCode = bytes[1];
    const width = view.getUint32(2, false);
    const height = view.getUint32(6, false);

    this.codecKind = codecCode === 2 ? "h265" : "h264";
    this.width = width;
    this.height = height;
    if (width > 0 && height > 0) {
      this.canvas.width = width;
      this.canvas.height = height;
    }
    this.callbacks.onMeta(this.codecKind, width, height);
  }

  private handleVideoPacket(bytes: Uint8Array): void {
    if (!ScrcpyWebCodecsPlayer.isSupported() || bytes.length <= 10) return;

    const flags = bytes[1];
    const isConfig = (flags & FLAG_CONFIG) !== 0;
    const isKeyFrame = (flags & FLAG_KEY_FRAME) !== 0;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const ptsHi = view.getUint32(2, false);
    const ptsLo = view.getUint32(6, false);
    const timestamp = ptsHi * 0x100000000 + ptsLo;
    const payload = bytes.subarray(10);

    if (isConfig) {
      this.configData = new Uint8Array(payload);
      const detected = this.detectCodecString(payload);
      if (detected) {
        this.codecString = detected;
      }
      this.configureDecoder();
      return;
    }

    if (!this.decoder || this.decoder.state !== "configured") {
      this.configureDecoder();
    }
    if (!this.decoder || this.decoder.state !== "configured") {
      return;
    }

    if (this.awaitingKeyFrame) {
      if (!isKeyFrame) {
        return;
      }
      this.awaitingKeyFrame = false;
    }

    // Drop excessive queue buildup to preserve sub-35ms interactive glass latency.
    if (this.decoder.decodeQueueSize > 8 && !isKeyFrame) {
      return;
    }

    let chunkBytes = payload;
    if (isKeyFrame && this.configData && !startsWithSps(payload, this.codecKind)) {
      const merged = new Uint8Array(this.configData.length + payload.length);
      merged.set(this.configData, 0);
      merged.set(payload, this.configData.length);
      chunkBytes = merged;
    }

    try {
      const chunk = new EncodedVideoChunk({
        type: isKeyFrame ? "key" : "delta",
        timestamp,
        data: chunkBytes,
      });
      this.decoder.decode(chunk);
    } catch (err) {
      this.awaitingKeyFrame = true;
      this.callbacks.onError(`WebCodecs decode error: ${String(err)}`);
    }
  }

  private configureDecoder(): void {
    if (!ScrcpyWebCodecsPlayer.isSupported()) return;

    if (!this.decoder || this.decoder.state === "closed") {
      this.decoder = new VideoDecoder({
        output: (frame: VideoFrame) => {
          this.renderFrame(frame);
        },
        error: (err: DOMException) => {
          this.awaitingKeyFrame = true;
          this.callbacks.onError(`VideoDecoder fault: ${err.message}`);
        },
      });
    }

    try {
      this.decoder.configure({
        codec: this.codecString,
        optimizeForLatency: true,
      });
      this.awaitingKeyFrame = true;
    } catch (err) {
      this.callbacks.onError(`Decoder configure(${this.codecString}) failed: ${String(err)}`);
    }
  }

  private renderFrame(frame: VideoFrame): void {
    try {
      if (
        frame.displayWidth > 0 &&
        frame.displayHeight > 0 &&
        (this.canvas.width !== frame.displayWidth || this.canvas.height !== frame.displayHeight)
      ) {
        this.canvas.width = frame.displayWidth;
        this.canvas.height = frame.displayHeight;
        this.width = frame.displayWidth;
        this.height = frame.displayHeight;
        this.callbacks.onMeta(this.codecKind, this.width, this.height);
      }
      if (this.ctx) {
        this.ctx.drawImage(frame, 0, 0, this.canvas.width, this.canvas.height);
      }
      this.frameCounter += 1;
      const now = performance.now();
      if (now - this.lastFpsTick >= 1000) {
        const fps = Math.round((this.frameCounter * 1000) / (now - this.lastFpsTick));
        this.callbacks.onFps(fps);
        this.frameCounter = 0;
        this.lastFpsTick = now;
      }
    } finally {
      frame.close();
    }
  }

  private detectCodecString(annexb: Uint8Array): string | null {
    if (this.codecKind === "h265") {
      return "hev1.1.6.L93.B0";
    }
    for (let i = 0; i + 4 < annexb.length; i++) {
      let startLen = 0;
      if (
        annexb[i] === 0 &&
        annexb[i + 1] === 0 &&
        annexb[i + 2] === 0 &&
        annexb[i + 3] === 1
      ) {
        startLen = 4;
      } else if (annexb[i] === 0 && annexb[i + 1] === 0 && annexb[i + 2] === 1) {
        startLen = 3;
      }
      if (startLen > 0) {
        const idx = i + startLen;
        if (idx + 3 < annexb.length && (annexb[idx] & 0x1f) === 7) {
          const p = annexb[idx + 1].toString(16).padStart(2, "0");
          const c = annexb[idx + 2].toString(16).padStart(2, "0");
          const l = annexb[idx + 3].toString(16).padStart(2, "0");
          return `avc1.${p}${c}${l}`;
        }
      }
    }
    return null;
  }
}

function startsWithSps(data: Uint8Array, codec: "h264" | "h265"): boolean {
  if (data.length < 5) return false;
  let offset = 0;
  if (data[0] === 0 && data[1] === 0 && data[2] === 0 && data[3] === 1) {
    offset = 4;
  } else if (data[0] === 0 && data[1] === 0 && data[2] === 1) {
    offset = 3;
  } else {
    return false;
  }
  if (codec === "h265") {
    const naluType = (data[offset] >> 1) & 0x3f;
    return naluType === 32 || naluType === 33;
  }
  return (data[offset] & 0x1f) === 7;
}
