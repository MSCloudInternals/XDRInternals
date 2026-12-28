const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function createElement() {
    return { style: {}, classList: { add() { }, remove() { }, toggle() { } }, appendChild() { }, addEventListener() { }, setAttribute() { }, querySelectorAll() { return []; } };
}

async function main() {
    for (const directory of ['XDRay', 'XDRay Firefox']) {
        let listener;
        let body = null;
        const captured = [];
        const historyUri = 'https://security.microsoft.com/apiproxy/mtp/actionCenter/actioncenterui/history-actions/';
        const mappings = [
            { Cmdlet: 'Get-XdrReport', ApiUri: 'https://security.microsoft.com/api/Report/GetReportSummaryData/', Parameters: { Name: 'fixed:Email.ZapReport.Summary' }, Method: 'Post', QueryMatch: { reportId: 'ZapReport', dataSourceId: 'AggZapReport' }, ReportQueryKeys: [], ReportBinary: false },
            { Cmdlet: 'Get-XdrReport', ApiUri: 'https://security.microsoft.com/api/Report/GetReportSummaryData/', Parameters: { Name: 'fixed:Email.TopMalware.Summary' }, Method: 'Post', QueryMatch: { reportId: 'TopMalware', dataSourceId: 'MailTrafficSummaryReport' }, ReportQueryKeys: [], ReportBinary: false },
            { Cmdlet: 'Get-XdrReport', ApiUri: 'https://security.microsoft.com/apiproxy/aatp/api/reports/Summary', Parameters: { Name: 'fixed:Identity.Summary.Download' }, Method: 'Get', QueryMatch: {}, ReportQueryKeys: ['localeId'], ReportBinary: true },
            { Cmdlet: 'Get-XdrReport', ApiUri: 'https://security.microsoft.com/apiproxy/di/Search/SubmissionDIESData', Parameters: { Name: 'fixed:Email.AdminSubmissions.Detail' }, Method: 'Post', QueryMatch: {}, BodyMatch: { 'QueryFilter.Filter.Value': 2 }, ReportQueryKeys: [], ReportBinary: false },
            { Cmdlet: 'Get-XdrReport', ApiUri: 'https://security.microsoft.com/apiproxy/di/Search/SubmissionDIESData', Parameters: { Name: 'fixed:Email.UserSubmissions.Detail' }, Method: 'Post', QueryMatch: {}, BodyMatch: { 'QueryFilter.Filter.Value': '1,4,5,6' }, ReportQueryKeys: [], ReportBinary: false },
            { Cmdlet: 'Get-XdrActionsCenterHistory', ApiUri: historyUri }
        ];
        const templateReads = { report: 0, history: 0 };
        class CountingURL extends URL {
            constructor(input, base) {
                super(input, base);
                if (input === mappings[0].ApiUri) templateReads.report++;
                if (input === historyUri) templateReads.history++;
            }
        }
        const context = vm.createContext({
            URL: CountingURL, URLSearchParams, console, Date, Blob,
            document: { getElementById: createElement, createElement, querySelectorAll() { return []; } },
            fetch: async () => ({ json: async () => mappings }),
            chrome: {
                devtools: { network: { onRequestFinished: { addListener(callback) { listener = callback; } } } },
                runtime: { sendMessage(request, callback) { callback({ success: true, body: body ? JSON.stringify(body) : null }); } }
            },
            capture: data => captured.push(data)
        });
        const source = fs.readFileSync(path.join(__dirname, '..', '..', directory, 'panel.js'), 'utf8');
        vm.runInContext(source, context);
        await new Promise(setImmediate);
        vm.runInContext('addRequestToUI = capture;', context);
        const readsAfterLoad = { ...templateReads };
        assert.ok(readsAfterLoad.report > 0 && readsAfterLoad.history > 0, directory);
        body = { Category: "O'Brien $value `test" };
        listener({ request: { url: 'https://security.microsoft.com/api/Report/GetReportSummaryData/?reportId=TopMalware&dataSourceId=MailTrafficSummaryReport', method: 'POST', headers: [] } });
        assert.equal(captured[0].report.name, 'Email.TopMalware.Summary', directory);
        context.data = captured[0];
        const code = vm.runInContext('generatePowerShellCode(data)', context);
        assert.match(code, /Get-XdrReport -Name 'Email.TopMalware.Summary'/);
        assert.doesNotMatch(code, /-Parameters/);
        assert.match(code, /O''Brien \$value `test/);
        assert.match(code, /ConvertFrom-Json -AsHashtable/);
        body = null;
        listener({ request: { url: 'https://security.microsoft.com/apiproxy/aatp/api/reports/Summary?localeId=en', method: 'GET', headers: [] } });
        context.data = captured[1];
        assert.equal(captured[1].report, null);
        assert.match(vm.runInContext('generatePowerShellCode(data)', context), /No existing-file replay/);
        listener({ request: { url: 'https://security.microsoft.com.evil.example/apiproxy/report/download', method: 'GET', headers: [] } });
        assert.equal(captured.length, 2);
        listener({ request: { url: 'https://security.microsoft.com/api/Report/GetReportSummaryData/?reportId=TopMalware&dataSourceId=MailTrafficSummaryReport', method: 'GET', headers: [] } });
        assert.equal(captured[2].report, null);
        body = { QueryFilter: { Filter: { Value: '1,4,5,6' } } };
        listener({ request: { url: 'https://security.microsoft.com/apiproxy/di/Search/SubmissionDIESData', method: 'POST', headers: [] } });
        assert.equal(captured[3].report.name, 'Email.UserSubmissions.Detail');
        body.QueryFilter.Filter.Value = 2;
        listener({ request: { url: 'https://security.microsoft.com/apiproxy/di/Search/SubmissionDIESData', method: 'POST', headers: [] } });
        assert.equal(captured[4].report.name, 'Email.AdminSubmissions.Detail');
        const summary = 'https://security.microsoft.com/api/Report/GetReportsummarydata/?reportId=ZapReport&dataSourceId=AggZapReport';
        listener({ request: { url: summary, method: 'POST', headers: [] } });
        assert.equal(captured.at(-1).report.name, 'Email.ZapReport.Summary', directory);
        listener({ request: { url: summary + '&reportId=TopMalware', method: 'POST', headers: [] } });
        assert.equal(captured.at(-1).report, null, directory);
        body = null;
        for (const suffix of ['?pageIndex=1', 'missing', 'missing']) {
            const before = captured.length;
            listener({ request: { url: historyUri + suffix, method: 'GET', headers: [] } });
            assert.equal(captured.length, before + 1, directory);
            assert.equal(captured.at(-1).cmdlet, suffix === 'missing' ? 'Invoke-XdrRestMethod' : 'Get-XdrActionsCenterHistory', directory);
        }
        assert.deepEqual(templateReads, readsAfterLoad, `${directory}: requests must reuse parsed routes`);

        context.mappings = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', directory, 'CmdletApiMapping.json'), 'utf8').replace(/^\uFEFF/, ''));
        vm.runInContext('loadCmdletMapping(mappings);', context);
        body = { schemaId: 'dashboardsAndReports_CoverageByPlan', paging: { pageSize: 200 }, filters: [] };
        listener({ request: { url: 'https://security.microsoft.com/apiproxy/mdc/views/dashboards/items?c=en-us&v=1.0.3236.0', method: 'POST', headers: [] } });
        assert.equal(captured.at(-1).report.name, 'Cloud.CoverageByPlan', directory);
        body = {
            startDateTime: '2026-09-01T00:00:00.000Z',
            metricsProperties: [{
                metricId: 'bfe1ef21-4a0f-4403-8c3b-974634756076',
                requestOption: 'All',
                dimensionsFilters: [
                    { id: 'Workload', operator: 'Equals', value: 'compute' },
                    { id: 'AssessmentCategory', operator: 'Equals', value: 'All' }
                ]
            }]
        };
        const trendRequest = { request: { url: 'https://security.microsoft.com/apiproxy/mdc/views/dashboards/overtimeData?c=en-us&v=1.0.3236.0', method: 'POST', headers: [] } };
        function assertTrend(name) {
            const metric = body.metricsProperties[0];
            metric.metricName = metric.metricId;
            const before = captured.length;
            listener(trendRequest);
            assert.equal(captured.length, before + 1, directory);
            assert.equal(captured.at(-1).report?.name, name, directory);
        }
        assertTrend('Cloud.SecureScore.Compute.Trend');
        body.metricsProperties[0].dimensionsFilters[0].value = 'network';
        assertTrend('Cloud.SecureScore.Network.Trend');
        body.metricsProperties[0].metricId = '02b6c709-62b7-47af-9a65-786f53eae965';
        body.metricsProperties[0].dimensionsFilters = [{ id: 'severity', operator: 'NotEquals', value: [0] }];
        assertTrend('Cloud.Vulnerabilities.Trend');
        body.metricsProperties[0].metricId = 'bfe1ef21-4a0f-4403-8c3b-974634756076';
        for (const category of ['Secrets', 'Vulnerabilities', 'Misconfigurations']) {
            body.metricsProperties[0].dimensionsFilters = [
                { id: 'Workload', operator: 'Equals', value: 'All' },
                { id: 'AssessmentCategory', operator: 'Equals', value: category }
            ];
            assertTrend(`Cloud.SecureScore.Category.${category}.Trend`);
        }
        body.metricsProperties[0].dimensionsFilters.reverse();
        assertTrend('Cloud.SecureScore.Category.Misconfigurations.Trend');
        listener({ request: { url: 'https://security.microsoft.com/apiproxy/aatp/api/reports/%53ummary', method: 'GET', headers: [] } });
        context.data = captured.at(-1);
        assert.equal(context.data.report, null);
        assert.match(vm.runInContext('generatePowerShellCode(data)', context), /No existing-file replay/);
        for (const suffix of ['%2553ummary', '%2fSummary', '%5cSummary', '%ZZummary']) {
            const url = 'https://security.microsoft.com/apiproxy/aatp/api/reports/' + suffix;
            const before = captured.length;
            listener({ request: { url, method: 'GET', headers: [] } });
            assert.equal(captured.length, before);
            context.data = { url, method: 'GET', headers: {} };
            assert.match(vm.runInContext('generatePowerShellCode(data)', context), /Replay unavailable/);
        }
        body = null;
        const wcfRoot = 'https://security.microsoft.com/apiproxy/mtp/webThreatProtection/WebContentFiltering/Reports/';
        for (const activity of [null, 'false', 'true']) {
            const url = wcfRoot + 'TopParentCategories?lookBackInDays=30' +
                (activity === null ? '' : `&includeActivityChange=${activity}`);
            listener({ request: { url, method: 'GET', headers: [] } });
            context.data = captured.at(-1);
            assert.equal(context.data.report.name, 'WebContentFiltering.TopParentCategories', directory);
            const query = activity === null ? '' : `; 'includeActivityChange' = '${activity}'`;
            assert.equal(vm.runInContext('generatePowerShellCode(data)', context),
                `Get-XdrReport -Name 'WebContentFiltering.TopParentCategories' -Parameters @{ 'lookBackInDays' = '30'${query} }`, directory);
        }
        for (const route of ['CategoryReports', 'DomainReports', 'MachineList']) {
            for (const selection of ['', '17%2C24']) {
                const url = wcfRoot + route + '?lookBackInDays=30&rbacGroupIds=' + selection;
                listener({ request: { url, method: 'GET', headers: [] } });
                context.data = captured.at(-1);
                assert.equal(context.data.report.name, `WebContentFiltering.${route}`, directory);
                assert.equal(vm.runInContext('generatePowerShellCode(data)', context),
                    `Get-XdrReport -Name 'WebContentFiltering.${route}' -Parameters @{ 'lookBackInDays' = '30'; 'rbacGroupIds' = '${decodeURIComponent(selection)}' }`, directory);
            }
        }
        console.log(`${directory}: report selection, WCF queries, Cloud schemas/dimensions, quoting, gated downloads, and origin/method checks passed`);
    }
}

main().catch(error => { console.error(error); process.exitCode = 1; });