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
        let receiveBody;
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
                runtime: { sendMessage(message, callback) {
                    assert.equal(message.type, 'GET_REQUEST_BODY');
                    receiveBody = callback;
                } }
            }
        });
        vm.runInContext(readFileSync(join(folder, 'panel.js'), 'utf8'), context);
        await new Promise(resolve => setImmediate(resolve));

        const cmdlet = 'Get-XdrAdvancedHuntingTableSchema';
        const schemaUrl = 'https://security.microsoft.com/apiproxy/hunting/huntingService/schema';
        const render = (request, response = null) => {
            const before = vm.runInContext('capturedRequests.length', context);
            onRequestFinished({ request });
            assert.equal(vm.runInContext('capturedRequests.length', context), before);
            receiveBody(response);
            assert.equal(vm.runInContext('capturedRequests.length', context), before + 1);
            return vm.runInContext('generatePowerShellCode(capturedRequests.at(-1))', context);
        };

        assert.equal(render({ method: 'GET', url: schemaUrl }), `# ${cmdlet}\n${cmdlet}`);
        for (const request of [
            { method: 'POST', url: schemaUrl },
            { method: 'GET', url: schemaUrl + '?fixture=1' },
            { method: 'GET', url: schemaUrl + '?' },
            { method: 'GET', url: schemaUrl, postData: { mimeType: 'application/json' } },
            { method: 'GET', url: schemaUrl.replace('/hunting/', '/mtp/') },
            { method: 'GET', url: schemaUrl.replace('security.microsoft.com', 'example.test') + '#' + schemaUrl }
        ]) {
            assert.equal(render(request), `Invoke-XdrRestMethod -Uri "${request.url}" -Method "${request.method}"`);
        }

        const background = {
            success: true,
            body: '{"fixture":"$name","apostrophe":"it\'s"}'
        };
        assert.equal(render({ method: 'GET', url: schemaUrl }, background),
            `Invoke-XdrRestMethod -Uri '${schemaUrl}' -Method 'GET' -Body '{"fixture":"$name","apostrophe":"it''s"}'`);

        const harOnly = { method: 'GET', url: schemaUrl, postData: { text: 'fixture=one%20two' } };
        const harReplay = `Invoke-XdrRestMethod -Uri '${schemaUrl}' -Method 'GET' -Body 'fixture=one%20two'`;
        assert.equal(render(harOnly), harReplay);
        assert.equal(render(harOnly, background), harReplay);

        const otherUrl = schemaUrl + '?$fixture=1';
        assert.equal(render({ method: 'POST', url: otherUrl }, { success: true, body: 'false' }),
            `Invoke-XdrRestMethod -Uri '${otherUrl}' -Method 'POST' -Body 'false'`);
    });
}
