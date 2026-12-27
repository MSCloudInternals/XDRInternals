import { z } from "zod";

const text = z.string().max(500).nullable();
const integer = z.number().int().nullable();
const status = z.union([text, integer]);
const incident = z.object({
    incidentId: z.number().int().positive(), title: text, severity: text, status,
    lastUpdated: text, alertCount: integer,
}).strict();
const alert = z.object({
    alertId: z.string().min(1).max(500), title: text, severity: text, status: text,
    incidentId: integer, generated: text,
}).strict();
const device = z.object({ deviceId: text, name: text, risk: status, health: text, lastSeen: text }).strict();
const deviceDetail = device.extend({ deviceId: z.string().regex(/^[0-9a-fA-F]{40}$/) }).strict();
const timelineEvent = z.object({ deviceId: z.string().regex(/^[0-9a-fA-F]{40}$/), timestamp: text, eventType: text, title: text }).strict();
const alertEvidence = z.object({ timestamp: text, deviceId: text, alertId: z.string().min(1).max(500), title: text, severity: text }).strict();
const deviceAlertEvidence = alertEvidence.extend({ deviceId: z.string().regex(/^[0-9a-fA-F]{40}$/) }).strict();
const userAlertEvidence = alertEvidence.extend({ upn: z.string().max(254) }).strict();
const fileEvent = z.object({ timestamp: text, deviceId: text, fileName: text, sha256: z.string().regex(/^[0-9a-fA-F]{64}$/) }).strict();
const networkObservation = z.object({ timestamp: text, deviceId: text, remoteIp: z.union([z.ipv4(), z.ipv6()]).nullable(), remoteHost: z.string().max(253).regex(/^[a-zA-Z0-9.:-]+$/).nullable() }).strict();
const userDeviceLogon = z.object({ timestamp: text, upn: z.string().max(254), deviceName: z.string().min(1).max(500) }).strict();
const userTimelineEvent = z.object({ timestamp: z.string().min(1).max(500), upn: z.string().min(1).max(254), eventType: z.string().min(1).max(500), deviceName: text }).strict();
const huntEvent = z.object({ table: z.enum(["DeviceInfo", "DeviceEvents", "DeviceFileEvents", "DeviceNetworkEvents", "AlertEvidence", "IdentityLogonEvents"]), timestamp: text, deviceId: text, summary: text, alertId: text, upn: text }).strict();
const tableSchema = z.object({ table: z.string().max(80), truncated: z.boolean(), columns: z.array(z.object({ name: z.string().min(1).max(80), type: z.string().min(1).max(500), description: text }).strict()).max(50) }).strict();
const identity = z.object({ name: text, upn: text, domain: text, sid: text, objectId: text }).strict();
const identityDetail = z.object({ upn: text, name: text, objectId: text, sid: text, firstSeen: text, lastSeen: text }).strict();
const action = z.object({ approvalId: text, investigationId: integer, actionType: text, asset: text, status: text, updated: text }).strict();
const cloudPolicy = z.object({ policyId: text, name: text, severity: status }).strict();
const detail = incident.extend({ created: text }).strict();

const page = <T extends z.ZodType>(row: T, limit = 50) => z.strictObject({
    items: z.array(row).max(limit),
    limitReached: z.boolean(),
});
const single = <T extends z.ZodType>(row: T) => z.strictObject({ items: row });

const nonnegative = z.number().int().nonnegative();
const requiredText = z.string().min(1).max(500);
const ruleId = z.string().regex(/^(?:[0-9]{1,20}|[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})$/i);
const flag = z.boolean().nullable();
const score = z.number().nullable();

export const outputs = {
    list_incident_evidence: page(z.strictObject({ type: requiredText, firstSeen: text, verdictStatus: text, remediation: text })),
    count_incident_evidence: page(z.strictObject({ type: requiredText, count: nonnegative })),
    list_incident_audit_history: page(z.strictObject({ auditId: nonnegative, type: text, entityType: text, timestamp: text })),
    list_unified_rbac_role_definitions: page(z.strictObject({ id: requiredText, displayName: text, isEnabled: flag, lastUpdated: text })),
    list_unified_rbac_role_assignments: page(z.strictObject({ id: requiredText, displayName: text, roleDefinitionId: text })),
    list_unified_rbac_permissions: page(z.strictObject({ id: requiredText, permission: text, isReadOnly: flag })),
    list_endpoint_indicators: page(z.strictObject({ indicatorId: nonnegative, indicatorType: status, indicatorValue: text, action: status, isEnabled: flag })),
    count_endpoint_indicators: single(z.strictObject({ total: nonnegative, limit: nonnegative })),
    list_incident_notifications: page(z.strictObject({ name: text, alertSeverities: status, sendOncePerIncident: flag, lastUpdateTime: text })),
    list_identity_sensors: page(z.strictObject({ id: requiredText, name: text, sensorHealthStatus: text, serviceStatus: text, openHealthIssuesCount: nonnegative })),
    list_identity_workspace_health_alerts: page(z.strictObject({ id: requiredText, type: text, severity: text, status: text, startTime: text })),
    list_endpoint_security_policies: page(z.strictObject({ id: requiredText, name: text, platform: text, category: text, isAssigned: flag })),
    list_endpoint_device_security_policies: page(z.strictObject({ policyId: status, policyName: text, status: status })),
    list_exposure_management_initiatives: page(z.strictObject({ id: requiredText, name: text, latestScore: score, targetValue: score })),
    list_exposure_management_metrics: page(z.strictObject({ id: requiredText, name: text, latestScore: score, latestValue: score })),
    list_custom_detection_rules: page(z.strictObject({ id: ruleId, isEnabled: flag })),
    list_alert_tuning_rules: page(z.strictObject({ id: ruleId, isEnabled: flag, isSilent: flag })),
    list_xspm_connectors: page(z.strictObject({ id: requiredText, displayName: text, kind: text, instancesCount: nonnegative })),
    list_incidents: page(incident),
    get_incident: single(detail),
    list_incident_alerts: page(alert),
    list_alerts: page(alert),
    get_alert: single(alert),
    list_devices: page(deviceDetail),
    get_device: single(deviceDetail),
    list_device_timeline: page(timelineEvent),
    list_device_alert_evidence: page(deviceAlertEvidence),
    list_file_events: page(fileEvent),
    list_network_observations: page(networkObservation),
    list_user_alert_evidence: page(userAlertEvidence),
    list_user_device_logons: page(userDeviceLogon),
    list_user_timeline: page(userTimelineEvent),
    hunt_recent: page(huntEvent, 20),
    get_hunting_table_schema: single(tableSchema),
    list_identities: page(identity),
    get_identity: single(identityDetail),
    list_pending_actions: page(action),
    list_action_history: page(action),
    list_cloud_policies: page(cloudPolicy),
};
export type Operation = keyof typeof outputs;
