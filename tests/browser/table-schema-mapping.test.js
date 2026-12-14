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
            { method: 'GET', url: schemaUrl.replace('/hunting/', '/mtp/') }
        ]) {
            assert.equal(render(request), `Invoke-XdrRestMethod -Uri "${request.url}" -Method "${request.method}"`);
        }

        receiveBody = null;
        const beforeOffOrigin = vm.runInContext('capturedRequests.length', context);
        onRequestFinished({
            request: { method: 'GET', url: schemaUrl.replace('security.microsoft.com', 'example.test') + '#' + schemaUrl }
        });
        assert.equal(receiveBody, null);
        assert.equal(vm.runInContext('capturedRequests.length', context), beforeOffOrigin);

        const background = {
            success: true,
            method: 'GET',
            body: '{"fixture":"$name","apostrophe":"it\'s"}'
        };
        assert.equal(render({ method: 'GET', url: schemaUrl }, background),
            `Invoke-XdrRestMethod -Uri '${schemaUrl}' -Method 'GET' -Body '{"fixture":"$name","apostrophe":"it''s"}'`);

        const stalePost = { ...background, method: 'POST' };
        assert.equal(render({ method: 'GET', url: schemaUrl }, stalePost), `# ${cmdlet}\n${cmdlet}`);
        const queriedUrl = schemaUrl + '?';
        assert.equal(render({ method: 'GET', url: queriedUrl }, stalePost),
            `Invoke-XdrRestMethod -Uri "${queriedUrl}" -Method "GET"`);

        const harOnly = { method: 'GET', url: schemaUrl, postData: { text: 'fixture=one%20two' } };
        const harReplay = `Invoke-XdrRestMethod -Uri '${schemaUrl}' -Method 'GET' -Body 'fixture=one%20two'`;
        assert.equal(render(harOnly), harReplay);
        assert.equal(render(harOnly, background), harReplay);
        assert.equal(render(harOnly, stalePost), harReplay);

        const mimeType = 'application/x-www-form-urlencoded; charset=UTF-8';
        const params = [
            { name: 'n ame+', value: 'a+b & café' },
            { name: 'empty', value: '' },
            { name: 'n ame+', value: '=second%' }
        ];
        const form = { method: 'POST', url: queriedUrl, postData: { mimeType, params } };
        const formReplay = `Invoke-XdrRestMethod -Uri '${queriedUrl}' -Method 'POST' -ContentType '${mimeType}'`;
        assert.equal(render(form),
            `${formReplay} -Body 'n+ame%2B=a%2Bb+%26+caf%C3%A9&empty=&n+ame%2B=%3Dsecond%25'`);
        assert.equal(render({ ...form, postData: { ...form.postData, text: 'from=text%20only' } }),
            `${formReplay} -Body 'from=text%20only'`);
        assert.equal(render(form, { success: true, method: 'POST', body: 'raw=one%20two' }),
            `${formReplay} -Body 'raw=one%20two'`);
        assert.equal(render({ ...form, postData: { mimeType: 'multipart/form-data; boundary=fixture', params } }),
            `Invoke-XdrRestMethod -Uri "${queriedUrl}" -Method "POST"`);

        const otherUrl = schemaUrl + '?$fixture=1';
        assert.equal(render({ method: 'POST', url: otherUrl }, { success: true, method: 'POST', body: 'false' }),
            `Invoke-XdrRestMethod -Uri '${otherUrl}' -Method 'POST' -Body 'false'`);
    });

    test(`${browser} replays schema bodies through the background capture listener`, async () => {
        const folder = join(__dirname, '..', '..', browser);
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

        const url = 'https://security.microsoft.com/apiproxy/hunting/huntingService/schema';
        const mimeType = 'application/x-www-form-urlencoded; charset=UTF-8';
        const params = [
            { name: 'tag', value: 'first value' },
            { name: 'other', value: '+&' },
            { name: 'tag', value: 'second' }
        ];
        const form = { formData: { tag: ['first value', 'second'], other: ['+&'] } };
        const raw = text => ({ raw: [{ bytes: new TextEncoder().encode(text) }] });
        const render = (requestBody, postData, method = 'POST') => {
            onBeforeRequest({ url, method, requestBody });
            onRequestFinished({ request: { url, method, postData } });
            return vm.runInContext('generatePowerShellCode(capturedRequests.at(-1))', panel);
        };
        const replay = `Invoke-XdrRestMethod -Uri '${url}' -Method 'POST'`;
        const formReplay = `${replay} -ContentType '${mimeType}'`;

        assert.equal(render(form, { mimeType, params }),
            `${formReplay} -Body 'tag=first+value&other=%2B%26&tag=second'`);
        assert.equal(render(form, { mimeType, params, text: 'tag=first%20value&tag=second' }),
            `${formReplay} -Body 'tag=first%20value&tag=second'`);
        assert.equal(render(raw('tag=raw%20value&tag=second'), { mimeType, params }),
            `${formReplay} -Body 'tag=raw%20value&tag=second'`);
        assert.equal(render(raw('tag=raw%20value'), { mimeType }),
            `${formReplay} -Body 'tag=raw%20value'`);
        assert.equal(render(form, { mimeType }), `Invoke-XdrRestMethod -Uri "${url}" -Method "POST"`);
        assert.equal(render(form), `Invoke-XdrRestMethod -Uri "${url}" -Method "POST"`);
        assert.equal(render(form, undefined, 'GET'), `Invoke-XdrRestMethod -Uri "${url}" -Method "GET"`);
        assert.equal(render(raw('{"source":"raw"}'), { mimeType: 'application/json' }),
            `${replay} -Body '{"source":"raw"}'`);
        assert.equal(render(form, { mimeType: 'application/json', text: '{"source":"har"}' }),
            `${replay} -Body '{"source":"har"}'`);
    });
}
