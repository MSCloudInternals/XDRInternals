import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import type { Operation } from "./outputs.js";

export const knownErrors = new Set(["access_denied", "invalid_request", "invalid_arguments", "operation_not_allowed", "not_connected", "not_found", "invalid_response", "upstream_failed", "operation_failed", "session_lost", "session_timed_out", "server_busy", "request_cancelled"]);

type Response = { id: string; ok: boolean; data?: unknown; error?: string };

export class BridgeError extends Error {
    constructor(readonly code: string) {
        super(code);
    }
}

export class ReadOnlyBridge {
    private child?: ChildProcessWithoutNullStreams;
    private childClosed?: Promise<void>;
    private closed = false;

    private nextId = 0;
    private waiting = new Map<string, () => void>();
    private pending = new Map<string, { resolve: (response: Response) => void; reject: (error: Error) => void; timer: NodeJS.Timeout }>();

    constructor(private readonly childEnv: NodeJS.ProcessEnv = process.env) { }

    private start(): ChildProcessWithoutNullStreams {
        if (this.closed) throw new BridgeError("session_lost");
        if (this.child) return this.child;
        const host = fileURLToPath(new URL("../bridge/ReadOnlyHost.ps1", import.meta.url));
        const browserTemp = this.childEnv.XDR_MCP_AUTH === "browser" ? mkdtempSync(join(tmpdir(), "xdr-mcp-auth-")) : undefined;
        const env = browserTemp ? { ...this.childEnv, TMPDIR: browserTemp, TMP: browserTemp, TEMP: browserTemp } : this.childEnv;
        const child = spawn("pwsh", ["-NoProfile", "-NonInteractive", "-File", host], {
            stdio: ["pipe", "pipe", "pipe"],
            windowsHide: true,
            detached: process.platform !== "win32",
            env,
        });
        this.child = child;
        this.childClosed = new Promise<void>((resolve) => {
            child.once("close", () => {
                if (browserTemp) {
                    try { rmSync(browserTemp, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 }); }
                    catch { console.error("Temporary browser profile cleanup failed."); }
                }
                resolve();
            });
        });
        let buffer = "";
        const handleLine = (line: string) => {
            let response: Response;
            try { response = JSON.parse(line); }
            catch { return this.stop(child); }
            const pending = this.pending.get(response?.id);
            if (!pending || typeof response.id !== "string" || Object.keys(response).length !== 3 ||
                !(response.ok === true && Object.hasOwn(response, "data") ||
                  response.ok === false && typeof response.error === "string" && knownErrors.has(response.error))) {
                return this.stop(child);
            }
            this.pending.delete(response.id);
            pending.resolve(response);
        };
        child.stdout.setEncoding("utf8");
        child.stdout.on("data", (chunk: string) => {
            buffer += chunk;
            if (Buffer.byteLength(buffer) > 256 * 1024) return this.stop(child);
            const newline = buffer.indexOf("\n");
            if (newline === -1) return;
            // Exactly one outstanding request can produce output.
            if (newline !== buffer.length - 1) return this.stop(child);
            handleLine(buffer.slice(0, newline));
            buffer = "";
        });
        child.stderr.resume();
        child.stdin.on("error", () => this.stop(child));
        child.on("error", () => this.stop(child));
        child.on("exit", () => this.stop(child));
        return child;
    }

    private stop(child: ChildProcessWithoutNullStreams): void {
        if (this.child !== child) return;
        this.closed = true;
        this.child = undefined;
        if (child.pid) {
            if (process.platform === "win32") {
                const result = spawnSync("taskkill", ["/pid", String(child.pid), "/t", "/f"], { stdio: "ignore", windowsHide: true, timeout: 5000 });
                if (result.status !== 0) child.kill("SIGKILL");
            } else {
                try { process.kill(-child.pid, "SIGKILL"); }
                catch { child.kill("SIGKILL"); }
            }
        } else {
            child.kill("SIGKILL");
        }
        for (const pending of this.pending.values()) {
            clearTimeout(pending.timer);
            pending.reject(new BridgeError("session_lost"));
        }
        this.pending.clear();
        for (const rejectWaiting of this.waiting.values()) rejectWaiting();
    }

    private dispatch() {
        if (this.closed || this.pending.size) return;
        this.waiting.values().next().value?.();
    }

    async invoke(operation: Operation, args: Record<string, number | string>, signal?: AbortSignal): Promise<unknown> {
        if (this.closed) throw new BridgeError("session_lost");
        if (signal?.aborted) throw new BridgeError("request_cancelled");
        if (this.waiting.size + this.pending.size >= 8) throw new BridgeError("server_busy");
        const login = !this.child && ["browser", "software-passkey"].includes(this.childEnv.XDR_MCP_AUTH ?? "");
        const id = String(++this.nextId);
        const response = await new Promise<Response>((resolve, reject) => {
            const finish = () => {
                clearTimeout(timer);
                signal?.removeEventListener("abort", cancel);
                this.waiting.delete(id);
                this.pending.delete(id);
            };
            const fail = (error: Error) => { finish(); reject(error); };
            const expire = (code: string) => {
                const active = this.pending.has(id);
                fail(new BridgeError(code));
                if (active && this.child) this.stop(this.child);
            };
            const cancel = () => expire(this.pending.has(id) ? "session_lost" : "request_cancelled");
            const timer = setTimeout(() => expire("session_timed_out"), login ? 360_000 : 60_000);
            signal?.addEventListener("abort", cancel, { once: true });
            this.waiting.set(id, () => {
                this.waiting.delete(id);
                if (this.closed) return fail(new BridgeError("session_lost"));
                this.pending.set(id, { timer, reject: fail, resolve: value => {
                    finish();
                    resolve(value);
                    this.dispatch();
                } });
                try {
                    const child = this.start();
                    child.stdin.write(JSON.stringify({ id, operation, args }) + "\n", error => {
                        if (error) this.stop(child);
                    });
                } catch {
                    fail(new BridgeError("session_lost"));
                    void this.close();
                }
            });
            this.dispatch();
        });
        if (!response.ok) throw new BridgeError(response.error ?? "operation_failed");
        return response.data;
    }

    close(): Promise<void> {
        this.closed = true;
        const childClosed = this.childClosed ?? Promise.resolve();
        if (this.child) this.stop(this.child);
        return childClosed;
    }
}