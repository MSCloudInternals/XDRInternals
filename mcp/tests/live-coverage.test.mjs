import assert from "node:assert/strict";
import test from "node:test";
import { createCoverage, huntingTables } from "./live-coverage.mjs";

test("missing, empty and skipped live results cannot qualify a tool", () => {
    const coverage = createCoverage(["xdr_list_pending_actions", "xdr_get_hunting_table_schema", "xdr_get_alert"]);
    coverage.record("xdr_list_pending_actions", {}, []);
    coverage.record("xdr_get_hunting_table_schema", {}, { columns: [] });
    coverage.record("xdr_get_alert", {}, undefined);
    assert.equal(coverage.missing().length, 3);
    coverage.record("xdr_list_pending_actions", {}, [{ approvalId: "lab" }]);
    coverage.record("xdr_get_hunting_table_schema", {}, { columns: [{ name: "Timestamp" }] });
    coverage.record("xdr_get_alert", {}, { alertId: "lab" });
    assert.deepEqual(coverage.missing(), []);
});

test("qualification requires each selector, table, network pivot, and both pages", () => {
    const coverage = createCoverage(["xdr_get_identity", "xdr_hunt_recent", "xdr_list_network_observations", "xdr_list_incidents", "xdr_list_alerts"]);
    for (const selector of ["upn", "objectId", "sid"]) coverage.record("xdr_get_identity", { [selector]: "private" }, { name: "lab" });
    for (const table of huntingTables) coverage.record("xdr_hunt_recent", { table }, [{}]);
    for (const kind of ["ip", "domain"]) coverage.record("xdr_list_network_observations", { kind }, [{}]);
    for (const page of [1, 2]) coverage.record("xdr_list_incidents", { page }, [{}]);
    coverage.record("xdr_list_alerts", { page: 1 }, [{}]);
    coverage.record("xdr_list_alerts", { page: 2 }, []);
    assert.deepEqual(coverage.missing(), ["xdr_list_alerts/2"]);
    coverage.record("xdr_list_alerts", { page: 2 }, [{}]);
    assert.deepEqual(coverage.missing(), []);
});
