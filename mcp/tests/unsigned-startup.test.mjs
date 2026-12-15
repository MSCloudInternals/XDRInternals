import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const sourceBridge = fileURLToPath(new URL("../bridge/", import.meta.url));
const timeout = ms => new Promise(resolve => setTimeout(() => resolve({ timeout: true }), ms));

test("unsigned host validates requests without importing the sibling module", async () => {
    const scratch = mkdtempSync(join(tmpdir(), "xdr-unsigned-startup-"));
    const checkout = join(scratch, "checkout");
    const bridge = join(checkout, "mcp", "bridge");
    const sibling = join(checkout, "XDRInternals");
    const marker = join(scratch, "module-imported.marker");
    mkdirSync(bridge, { recursive: true });
    mkdirSync(sibling, { recursive: true });
    for (const file of ["ReadOnlyHost.ps1", "Connection.ps1", "Operations.ps1"]) {
        writeFileSync(join(bridge, file), readFileSync(join(sourceBridge, file)));
    }
    writeFileSync(join(sibling, "XDRInternals.psd1"), [
        "@{",
        "    RootModule = 'Sentinel.psm1'",
        "    ModuleVersion = '1.0.0'",
        "    GUID = 'bbf88f89-2371-4c54-98d4-1854ecf3a92b'",
        "}",
    ].join("\n"));
    writeFileSync(join(sibling, "Sentinel.psm1"), "$env:XDR_MCP_IMPORT_SENTINEL | Set-Content -LiteralPath $env:XDR_MCP_IMPORT_SENTINEL\n");

    const child = spawn(process.env.XDR_MCP_PWSH || "pwsh", ["-NoProfile", "-NonInteractive", "-File", join(bridge, "ReadOnlyHost.ps1")], {
        cwd: scratch,
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
        detached: false,
        env: { ...process.env, XDR_MCP_AUTH: "", XDR_MCP_PASSKEY_FILE: "", XDR_MCP_IMPORT_SENTINEL: marker },
    });
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const stderr = [];
    let spawnFailure = null;
    child.on("error", error => { spawnFailure = error.message; });
    child.stderr.on("data", chunk => stderr.push(Buffer.from(chunk)));
    let close;
    const closed = once(child, "close").then(([code, signal]) => { close = { code, signal }; return close; });

    async function send(line, ending = "\n") {
        child.stdin.write(`${line}${ending}`);
        const result = await Promise.race([
            lines.next().then(value => ({ value })),
            closed.then(value => ({ closed: value })),
            timeout(30000),
        ]);
        assert.ok(!result.timeout && !result.value?.done, `host returned no response; result=${JSON.stringify(result)} spawnFailure=${spawnFailure} stderrBytes=${Buffer.concat(stderr).length}`);
        return JSON.parse(result.value.value);
    }

    try {
        const malformed = await send("{}");
        assert.deepEqual(malformed, { id: "", ok: false, error: "invalid_request" });
        const denied = await send(JSON.stringify({
            id: "1",
            operation: "list_incidents",
            args: { days: 7, page: 1, pageSize: 1 },
        }), "\r\n");
        assert.deepEqual(denied, { id: "1", ok: false, error: "not_connected" });
        child.stdin.end();
        const result = await Promise.race([closed, timeout(5000)]);
        assert.ok(!result.timeout, "host did not exit after EOF");
        assert.deepEqual(result, { code: 0, signal: null });
        assert.equal(Buffer.concat(stderr).length, 0);
        assert.equal((await lines.next()).done, true);
        await assert.rejects(async () => readFileSync(marker));
    } finally {
        if (!close) {
            child.kill();
            await Promise.race([closed, timeout(2000)]);
        }
        rmSync(scratch, { recursive: true, force: true });
    }
});
