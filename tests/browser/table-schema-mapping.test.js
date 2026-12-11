const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

for (const browser of ['XDRay', 'XDRay Firefox']) {
    test(`${browser} maps only the exact table schema GET`, async () => {
        const folder = join(__dirname, '..', '..', browser);
        const element = () => ({ style: {}, appendChild() {}, addEventListener() {} });
        const fetchFile = async file => new Response(readFileSync(join(folder, file)));
        let onRequestFinished;
        const context = vm.createContext({
            URL,
            URLSearchParams,
            console,
            fetch: fetchFile,
            document: { getElementById: element, createElement: element },
            chrome: {
                devtools: { network: { onRequestFinished: {
                    addListener(listener) { onRequestFinished = listener; }
                } } },
                runtime: { sendMessage(_message, callback) { callback(null); } }
            }
        });
        vm.runInContext(readFileSync(join(folder, 'panel.js'), 'utf8'), context);
        await new Promise(resolve => setImmediate(resolve));

        const cmdlet = 'Get-XdrAdvancedHuntingTableSchema';
        const schemaUrl = 'https://security.microsoft.com/apiproxy/hunting/huntingService/schema';
        const render = request => {
            onRequestFinished({ request });
            return vm.runInContext('generatePowerShellCode(capturedRequests.at(-1))', context);
        };

        assert.equal(render({ method: 'GET', url: schemaUrl }), `# ${cmdlet}\n${cmdlet}`);
        for (const request of [
            { method: 'POST', url: schemaUrl },
            { method: 'GET', url: schemaUrl + '?fixture=1' },
            { method: 'GET', url: schemaUrl + '?' },
            { method: 'GET', url: schemaUrl, postData: { text: 'fixture' } },
            { method: 'GET', url: schemaUrl.replace('/hunting/', '/mtp/') },
            { method: 'GET', url: schemaUrl.replace('security.microsoft.com', 'example.test') + '#' + schemaUrl }
        ]) {
            assert.equal(render(request), `Invoke-XdrRestMethod -Uri "${request.url}" -Method "${request.method}"`);
        }
    });
}
