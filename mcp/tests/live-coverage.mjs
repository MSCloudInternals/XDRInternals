export const huntingTables = ["DeviceEvents", "DeviceFileEvents", "DeviceNetworkEvents", "AlertEvidence", "IdentityLogonEvents"];

export function createCoverage(tools) {
    const variants = {
        xdr_get_identity: ["upn", "objectId", "sid"],
        xdr_hunt_recent: huntingTables,
        xdr_list_network_observations: ["ip", "domain"],
        xdr_list_alerts: ["1", "2"],
        xdr_list_incidents: ["1", "2"],
    };
    const pending = new Set(tools.flatMap(tool => variants[tool]?.map(variant => tool + "/" + variant) ?? [tool]));
    return {
        record(tool, args, items) {
            if (!items || (Array.isArray(items) && !items.length)) return;
            if (tool === "xdr_get_hunting_table_schema" && !items.columns?.length) return;
            let variant;
            if (tool === "xdr_get_identity") variant = Object.keys(args)[0];
            if (tool === "xdr_hunt_recent") variant = args.table;
            if (tool === "xdr_list_network_observations") variant = args.kind;
            if (tool === "xdr_list_alerts" || tool === "xdr_list_incidents") variant = args.page;
            pending.delete(variant === undefined ? tool : tool + "/" + variant);
        },
        missing() { return [...pending]; },
    };
}
