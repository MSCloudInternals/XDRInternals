const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} maps query encoding only for a query-free POST`, async () => {
        const folder = join(__dirname, '..', '..', browser);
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

        const route = 'https://security.microsoft.com/apiproxy/hunting/huntingService/queries/encode';
        const cmdlet = 'ConvertTo-XdrEncodedAdvancedHuntingQuery';
        const body = { QueryText: 'print 1' };
        assert.equal(render('POST', route, body), `# ${cmdlet}\n${cmdlet} -QueryText "print 1"`);

        assert.equal(render('GET', route), `Invoke-XdrRestMethod -Uri "${route}" -Method "GET"`);
        for (const url of [`${route}?extra=1`, route.replace('/hunting/', '/mtp/')]) {
            const fallback = render('POST', url, body);
            assert.ok(fallback.startsWith(`Invoke-XdrRestMethod -Uri "${url}" -Method "POST" -Body `));
            assert.match(fallback, /QueryText.*print 1/);
        }
    });
}
