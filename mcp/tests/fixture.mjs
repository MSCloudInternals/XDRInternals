import { cpSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const operator = {
    XDR_MCP_TENANT_ID: "11111111-1111-1111-1111-111111111111",
    XDR_MCP_OPERATOR: "operator@example.test",
};

export function stageFixture(root) {
    const module = join(root, "XDRInternals");
    mkdirSync(module, { recursive: true });
    cpSync(new URL("./fixtures/FakeXdr.psm1", import.meta.url), join(module, "FakeXdr.psm1"));
    writeFileSync(join(module, "XDRInternals.psd1"), "@{RootModule='FakeXdr.psm1';ModuleVersion='1.0.0'}");
    cpSync(new URL("../bridge", import.meta.url), join(root, "mcp/bridge"), { recursive: true });
}

const deviceId = "a".repeat(40);
export const inventoryCases = [
    ["xdr_list_incident_evidence", "list_incident_evidence", { incidentId: 42, page: 1, pageSize: 1 }],
    ["xdr_count_incident_evidence", "count_incident_evidence", { incidentId: 42, pageSize: 1 }],
    ["xdr_list_incident_audit_history", "list_incident_audit_history", { incidentId: 42, page: 1, pageSize: 1 }],
    ["xdr_list_unified_rbac_role_definitions", "list_unified_rbac_role_definitions", { pageSize: 1 }],
    ["xdr_list_unified_rbac_role_assignments", "list_unified_rbac_role_assignments", { roleDefinitionId: "12345678-1234-1234-1234-123456789abc", pageSize: 1 }],
    ["xdr_list_unified_rbac_permissions", "list_unified_rbac_permissions", { pageSize: 1 }],
    ["xdr_list_endpoint_indicators", "list_endpoint_indicators", { pageSize: 1 }],
    ["xdr_count_endpoint_indicators", "count_endpoint_indicators", {}],
    ["xdr_list_incident_notifications", "list_incident_notifications", { pageSize: 1 }],
    ["xdr_list_identity_sensors", "list_identity_sensors", { pageSize: 1 }],
    ["xdr_list_identity_workspace_health_alerts", "list_identity_workspace_health_alerts", { pageSize: 1 }],
    ["xdr_list_endpoint_security_policies", "list_endpoint_security_policies", { platform: "Windows", pageSize: 1 }],
    ["xdr_list_endpoint_device_security_policies", "list_endpoint_device_security_policies", { deviceId, page: 1, pageSize: 1 }],
    ["xdr_list_exposure_management_initiatives", "list_exposure_management_initiatives", { pageSize: 1 }],
    ["xdr_list_exposure_management_metrics", "list_exposure_management_metrics", { pageSize: 1 }],
    ["xdr_list_custom_detection_rules", "list_custom_detection_rules", { pageSize: 1 }],
    ["xdr_list_alert_tuning_rules", "list_alert_tuning_rules", { pageSize: 1 }],
    ["xdr_list_xspm_connectors", "list_xspm_connectors", { pageSize: 1 }],
];

export const cases = [
    ["xdr_list_incidents", "list_incidents", { days: 7, page: 1, pageSize: 1 }],
    ["xdr_get_incident", "get_incident", { incidentId: 42 }],
    ["xdr_list_incident_alerts", "list_incident_alerts", { incidentId: 42, page: 2, pageSize: 1 }],
    ["xdr_list_alerts", "list_alerts", { days: 7, page: 1, pageSize: 1 }],
    ["xdr_get_alert", "get_alert", { alertId: "alert-2" }],
    ["xdr_list_devices", "list_devices", { days: 7, page: 1, pageSize: 1 }],
    ["xdr_get_device", "get_device", { deviceId }],
    ["xdr_list_device_timeline", "list_device_timeline", { deviceId, minutes: 10, pageSize: 1 }],
    ["xdr_list_device_alert_evidence", "list_device_alert_evidence", { deviceId, pageSize: 1 }],
    ["xdr_list_file_events", "list_file_events", { sha256: "f".repeat(64), pageSize: 1 }],
    ["xdr_list_network_observations", "list_network_observations", { kind: "domain", value: "example.com", pageSize: 1 }],
    ["xdr_list_user_alert_evidence", "list_user_alert_evidence", { upn: "analyst@example.test", pageSize: 1 }],
    ["xdr_list_user_device_logons", "list_user_device_logons", { upn: "analyst@example.test", pageSize: 1 }],
    ["xdr_list_user_timeline", "list_user_timeline", { upn: "analyst@example.test", minutes: 10, pageSize: 1 }],
    ["xdr_hunt_recent", "hunt_recent", { table: "DeviceEvents", pageSize: 1 }],
    ["xdr_get_hunting_table_schema", "get_hunting_table_schema", { table: "DeviceEvents" }],
    ["xdr_list_identities", "list_identities", { page: 2, pageSize: 1 }],
    ["xdr_get_identity", "get_identity", { upn: "analyst@example.test" }],
    ["xdr_list_pending_actions", "list_pending_actions", { page: 1, pageSize: 1 }],
    ["xdr_list_action_history", "list_action_history", { page: 1, pageSize: 1 }],
    ["xdr_list_cloud_policies", "list_cloud_policies", { page: 2, pageSize: 1 }],
    ...inventoryCases,
];
