const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const { promisify } = require('node:util');
const vm = require('node:vm');

const repoRoot = join(__dirname, '..', '..');

async function captureValidationBodies(t, commands, rawBody = false) {
    const temp = mkdtempSync(join(tmpdir(), 'xdray-validator-'));
    t.after(() => rmSync(temp, { recursive: true, force: true }));
    const script = join(temp, 'mock-validation.ps1');

    // Only synthetic commands created by this test are run. Both connection
    // setup and transport are replaced inside the module before rendering runs.
    writeFileSync(script, `
$ErrorActionPreference = 'Stop'
Import-Module ./XDRInternals/XDRInternals.psd1 -WarningAction SilentlyContinue
$requests = & (Get-Module XDRInternals) {
    function Update-XdrConnectionSettings {}
    function Invoke-RestMethod {
        param($Uri, $Method, $ContentType, $Body, $WebSession, $Headers)
        @{
            Uri = $Uri
            Method = $Method
            ContentType = $ContentType
            Body = ${rawBody ? '$Body' : 'ConvertFrom-Json -InputObject $Body -AsHashtable -DateKind String'}
        }
    }
    $left = 'left was expanded'
    $right = 'right was expanded'
    ${commands.join('\n')}
}
ConvertTo-Json -InputObject @($requests) -Depth 10 -Compress
`, { mode: 0o600 });
    const { stdout } = await promisify(execFile)('pwsh', ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', script], {
        cwd: repoRoot,
        encoding: 'utf8',
        timeout: 30000
    });
    return JSON.parse(stdout);
}

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} maps query-free validation POSTs and round-trips their bodies`, async t => {
        const folder = join(repoRoot, browser);
        const element = () => ({ style: {}, appendChild() {}, addEventListener() {} });
        let onRequestFinished;
        let requestBody;
        const context = vm.createContext({
            URL,
            URLSearchParams,
            console,
            fetch: async file => new Response(readFileSync(join(folder, file))),
            document: { getElementById: element, createElement: element },
            chrome: {
                devtools: { network: { onRequestFinished: {
                    addListener(listener) { onRequestFinished = listener; }
                } } },
                runtime: { sendMessage(_message, callback) { callback(requestBody); } }
            }
        });
        vm.runInContext(readFileSync(join(folder, 'panel.js'), 'utf8'), context);
        await new Promise(resolve => setImmediate(resolve));

        function render(method, url, body) {
            requestBody = body && { success: true, body: JSON.stringify(body) };
            onRequestFinished({ request: { method, url } });
            return vm.runInContext('generatePowerShellCode(capturedRequests.at(-1))', context);
        }

        const route = 'https://security.microsoft.com/apiproxy/hunting/huntingService/rules/validateQuery';
        const cmdlet = 'Invoke-XdrHuntingQueryValidation';
        const body = { QueryText: 'print 1', HuntingRule: null };
        assert.equal(render('POST', route, body), `# ${cmdlet}\n${cmdlet} -QueryText 'print 1'`);

        const fallbackBody = JSON.stringify(body, null, 2).replace(/"/g, '`"');
        for (const [method, url] of [
            ['PUT', route],
            ['POST', `${route}?extra=1&extra=2`],
            ['POST', route.replace('/hunting/', '/mtp/')]
        ]) {
            assert.equal(
                render(method, url, body),
                `Invoke-XdrRestMethod -Uri "${url}" -Method "${method}" -Body "${fallbackBody}"`
            );
        }

        const queryText = [
            'print LeftLabel = "$left", RightLabel = "$right"',
            '| extend Note = "A \'quote\', a smart ’quote’, and a literal `"'
        ].join('\r\n');
        const bodies = [
            { QueryText: queryText, HuntingRule: null },
            {
                QueryText: queryText,
                HuntingRule: {
                    DisplayName: 'Synthetic "$left" and \'$right\'',
                    Settings: {
                        Enabled: false,
                        Threshold: 0,
                        Tags: [null, 'A ’label’', { Note: '"Double" and \'single\'\nSecond line' }],
                        TimestampText: '2026-01-01T00:00:00Z'
                    }
                }
            }
        ];
        const commands = bodies.map(payload => render('POST', route, payload));
        assert.deepEqual(await captureValidationBodies(t, commands), bodies.map(payload => ({
            Uri: route,
            Method: 'Post',
            ContentType: 'application/json',
            Body: payload
        })));
    });
}

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} uses the validation POST body when the cache can belong to another request`, async t => {
        const folder = join(repoRoot, browser);
        const element = () => ({ style: {}, appendChild() {}, addEventListener() {} });
        let onBeforeRequest;
        let onMessage;
        let onRequestFinished;
        vm.runInNewContext(readFileSync(join(folder, 'background.js'), 'utf8'), {
            TextDecoder,
            setInterval() {},
            setTimeout() {},
            chrome: {
                webRequest: { onBeforeRequest: { addListener(listener) { onBeforeRequest = listener; } } },
                runtime: { onMessage: { addListener(listener) { onMessage = listener; } } }
            }
        });
        const panel = vm.createContext({
            URL,
            URLSearchParams,
            fetch: async file => new Response(readFileSync(join(folder, file))),
            document: { getElementById: element, createElement: element },
            chrome: {
                devtools: { network: { onRequestFinished: { addListener(listener) { onRequestFinished = listener; } } } },
                runtime: { sendMessage(message, callback) { onMessage(message, {}, callback); } }
            }
        });
        vm.runInContext(readFileSync(join(folder, 'panel.js'), 'utf8'), panel);
        await new Promise(resolve => setImmediate(resolve));

        const url = 'https://security.microsoft.com/apiproxy/hunting/huntingService/rules/validateQuery';
        const post = JSON.stringify({ QueryText: 'print 1', HuntingRule: null });
        const put = JSON.stringify({ QueryText: 'print 2', HuntingRule: null });
        function capture(method, text) {
            onBeforeRequest({ url, method, requestBody: { raw: [{ bytes: new TextEncoder().encode(text) }] } });
        }
        function render(postData) {
            onRequestFinished({ request: { method: 'POST', url, postData } });
            return vm.runInContext('generatePowerShellCode(capturedRequests.at(-1))', panel);
        }

        const validator = "# Invoke-XdrHuntingQueryValidation\nInvoke-XdrHuntingQueryValidation -QueryText 'print 1'";
        const generic = `Invoke-XdrRestMethod -Uri "${url}" -Method "POST"`;
        capture('POST', post);
        assert.equal(render(), validator);
        capture('PUT', put);
        assert.equal(render({ mimeType: 'application/json', text: post }), validator);
        assert.equal(render(), generic);
        assert.equal(render({ mimeType: 'application/json', text: '{' }), generic);
        capture('POST', put);
        assert.equal(render({ mimeType: 'application/json', text: post }), validator);
        const nonBindableBodies = [
            ' { } ',
            '{"QueryText":null}',
            '{"QueryText":""}',
            '{"QueryText":1,"HuntingRule":{"Label":"it’s $left"}}',
            '{"QueryText":["print 1"]}',
            '{"QueryText":{"text":"print 1"}}',
            'null'
        ];
        const commands = nonBindableBodies.map(text => render({ mimeType: 'application/json', text }));
        const quote = text => `'${text.replace(/['‘’‚‛]/g, char => char + char)}'`;
        assert.deepEqual(commands, nonBindableBodies.map(text =>
            `Invoke-XdrRestMethod -Uri '${url}' -Method 'POST' -Body ${quote(text)}`));
        assert.deepEqual(await captureValidationBodies(t, commands, true), nonBindableBodies.map(text => ({
            Uri: url, Method: 'POST', ContentType: 'application/json', Body: text
        })));

        capture('POST', '{}');
        assert.equal(render(), generic);
        capture('POST', '{"QueryText":""}');
        assert.equal(render(), generic);
    });
}
