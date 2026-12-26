// Stage the checkout layout twice. The production host always resolves the same sibling.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { cpSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { operator, stageFixture, cases } from "./fixture.mjs";

const scratch = mkdtempSync(join(realpathSync(tmpdir()), "xdr-installed-"));
const checkout = join(scratch, "checkout");
const fixture = join(scratch, "fixture");
const cwd = join(checkout, "mcp");
const npm = (...args) => execFileSync(process.execPath, [process.env.npm_execpath, ...args], { cwd, stdio: "inherit" });

async function smoke(root, synthetic) {
    const child = spawn(process.execPath, [join(root, "mcp/dist/index.js")], {
        cwd: scratch, timeout: 30000,
        env: {
            PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: scratch,
            ...operator, XDR_MCP_AUTH: synthetic ? "browser" : "",
        },
    });
    const closed = once(child, "close");
    let diagnostics = "";
    child.stderr.on("data", chunk => { diagnostics += chunk; });
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    let id = 0;
    const send = message => child.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...message }) + "\n");
    async function call(method, params) {
        send({ id: ++id, method, params });
        const { value } = await lines.next();
        assert.ok(value, `No ${method} response from ${root}`);
        assert.ok(Buffer.byteLength(value) + 1 <= 256 * 1024);
        assert.doesNotMatch(value, /secret-cookie|fake-secret|private-argument/);
        const reply = JSON.parse(value);
        assert.equal(reply.jsonrpc, "2.0");
        assert.equal(reply.id, id);
        assert.ok(reply.result);
        return reply.result;
    }
    const tool = (name, args) => call("tools/call", { name, arguments: args });
    try {
        await call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "smoke", version: "1" } });
        send({ method: "notifications/initialized" });
        const { tools } = await call("tools/list", {});
        assert.deepEqual(tools.map(t => t.name).sort(), cases.map(([name]) => name).sort());
        assert.ok(tools.every(t => t.annotations.readOnlyHint && t.annotations.openWorldHint &&
            (t.name === "xdr_count_endpoint_indicators" || Object.keys(t.inputSchema.properties).length) && t.outputSchema.properties.items));
        const [name, , args] = cases[0];
        const invalid = await tool(name, { ...args, "private-argument": "secret" });
        assert.ok(invalid.isError);
        assert.equal(invalid.content[0].text, "invalid_arguments");
        if (synthetic) {
            for (const [toolName, , input] of cases) {
                const result = await tool(toolName, input);
                assert.ok(!result.isError, toolName);
                assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
                const { items, limitReached } = result.structuredContent;
                if (input.pageSize) {
                    assert.ok(Array.isArray(items) && items.length > 0 && items.length <= input.pageSize);
                    assert.equal(limitReached, items.length === input.pageSize);
                } else assert.ok(items && !Array.isArray(items));
            }
            const oversized = await tool(name, { ...args, page: 4, pageSize: 16 });
            assert.equal(oversized.content[0].text, "invalid_response");
            const denial = await tool("xdr_list_alerts", { ...args, days: 29 });
            assert.equal(denial.content[0].text, "access_denied");
        }
        assert.equal((await tool(name, args)).content[0].text, "not_connected");
    } finally {
        child.stdin.end();
        assert.deepEqual(await closed, [0, null]);
        assert.ok((await lines.next()).done);
        assert.equal(diagnostics, "");
    }
}

function checkImportOnly() {
    const entry = pathToFileURL(join(cwd, "dist/index.js")).href;
    const script = `
        import assert from "node:assert/strict";
        const signals = ["SIGINT", "SIGTERM"];
        const stdinEvents = ["data", "end", "error"];
        const listeners = () => [
            ...signals.map(event => process.listenerCount(event)),
            ...stdinEvents.map(event => process.stdin.listenerCount(event)),
        ];
        const before = listeners();
        const { createServer } = await import(${JSON.stringify(entry)});
        assert.equal(typeof createServer, "function");
        assert.deepEqual(listeners(), before);
    `;
    for (const args of [[], [join(cwd, "package.json")], [join(scratch, "missing.js")]]) {
        const output = execFileSync(process.execPath, ["--input-type=module", "--eval", script, ...args], {
            cwd: scratch, timeout: 10000, encoding: "utf8",
        });
        assert.equal(output, "");
    }
}

async function checkAlias() {
    const alias = join(scratch, "checkout-alias");
    try {
        symlinkSync(checkout, alias, process.platform === "win32" ? "junction" : "dir");
    } catch (error) {
        if (!["EACCES", "EPERM", "ENOSYS", "ENOTSUP"].includes(error.code)) throw error;
        console.log(`Installed alias check skipped: ${error.code}`);
        return;
    }
    await smoke(alias, false);
    console.log("Installed stdio passed through a directory alias.");
}

try {
    mkdirSync(cwd, { recursive: true });
    for (const file of ["src", "bridge", "package.json", "package-lock.json", "tsconfig.json"]) {
        cpSync(new URL("../" + file, import.meta.url), join(cwd, file), { recursive: true });
    }
    cpSync(new URL("../../XDRInternals", import.meta.url), join(checkout, "XDRInternals"), { recursive: true });
    npm("ci", "--ignore-scripts", "--no-audit");
    npm("run", "build");
    npm("ci", "--omit=dev", "--ignore-scripts", "--no-audit");
    await smoke(checkout, false);
    console.log("Installed stdio passed through the canonical path.");
    checkImportOnly();
    console.log("Installed import added no stdio or shutdown listeners.");
    await checkAlias();
    stageFixture(fixture);
    for (const file of ["dist", "node_modules", "package.json"]) {
        cpSync(join(cwd, file), join(fixture, "mcp", file), { recursive: true });
    }
    await smoke(fixture, true);
    console.log(`Installed stdio passed with unsigned-in module and ${cases.length} synthetic operations.`);
} finally {
    rmSync(scratch, { recursive: true, force: true });
}
