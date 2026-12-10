// Azure resource ids → what the page shows: the resource's own name ("staging-server"), what kind of resource it is
// ("Virtual machine", "Disk", "Public IP" …) and its resource group. (The API uses the same list for the AI data.)

/** "microsoft.compute/virtualmachines" from a resource id ("" for charges without one) */
export function resourceTypeOf(id: string): string {
  const p = id.toLowerCase().split("/"), i = p.indexOf("providers");
  return i > 0 && p.length > i + 3 ? [p[i + 1], ...p.slice(i + 2).filter((_, j) => j % 2 === 0)].join("/") : "";
}
const TYPES: Record<string, string> = {
  "microsoft.compute/virtualmachines": "Virtual machine", "microsoft.compute/disks": "Disk", "microsoft.compute/snapshots": "Disk snapshot",
  "microsoft.compute/images": "VM image", "microsoft.compute/virtualmachinescalesets": "VM scale set", "microsoft.compute/availabilitysets": "Availability set",
  "microsoft.network/publicipaddresses": "Public IP", "microsoft.network/networkinterfaces": "Network card", "microsoft.network/networksecuritygroups": "Network security group",
  "microsoft.network/virtualnetworks": "Virtual network", "microsoft.network/loadbalancers": "Load balancer", "microsoft.network/applicationgateways": "Application gateway",
  "microsoft.network/bastionhosts": "Bastion", "microsoft.network/natgateways": "NAT gateway", "microsoft.network/privateendpoints": "Private endpoint",
  "microsoft.network/dnszones": "DNS zone", "microsoft.network/privatednszones": "Private DNS zone", "microsoft.network/virtualnetworkgateways": "VPN gateway",
  "microsoft.network/frontdoors": "Front Door", "microsoft.cdn/profiles": "CDN / Front Door", "microsoft.network/azurefirewalls": "Firewall",
  "microsoft.storage/storageaccounts": "Storage account", "microsoft.web/sites": "App Service", "microsoft.web/serverfarms": "App Service plan",
  "microsoft.web/staticsites": "Static web app", "microsoft.sql/servers": "SQL server", "microsoft.sql/servers/databases": "SQL database",
  "microsoft.sql/managedinstances": "SQL managed instance", "microsoft.dbforpostgresql/flexibleservers": "PostgreSQL server", "microsoft.dbformysql/flexibleservers": "MySQL server",
  "microsoft.documentdb/databaseaccounts": "Cosmos DB", "microsoft.cache/redis": "Redis cache", "microsoft.containerservice/managedclusters": "Kubernetes (AKS)",
  "microsoft.containerregistry/registries": "Container registry", "microsoft.app/containerapps": "Container app", "microsoft.app/managedenvironments": "Container apps environment",
  "microsoft.keyvault/vaults": "Key vault", "microsoft.operationalinsights/workspaces": "Log Analytics workspace", "microsoft.insights/components": "Application Insights",
  "microsoft.recoveryservices/vaults": "Backup vault", "microsoft.automation/automationaccounts": "Automation account", "microsoft.cognitiveservices/accounts": "AI services",
  "microsoft.servicebus/namespaces": "Service Bus", "microsoft.eventhub/namespaces": "Event Hubs", "microsoft.logic/workflows": "Logic app",
  "microsoft.datafactory/factories": "Data factory", "microsoft.search/searchservices": "Search service", "microsoft.apimanagement/service": "API Management",
};
export const typeLabel = (type: string) => TYPES[type] ?? (type ? type.split("/").pop()! : "Other charges");
export const isResourceId = (k: string) => k.startsWith("/subscriptions/");
export const resourceName = (id: string) => (isResourceId(id) ? id.split("/").pop() || id : id === "(none)" ? "Charges without a resource" : id);
export const rgOfId = (id: string) => /\/resourcegroups\/([^/]+)/i.exec(id)?.[1] ?? "";
/** the resource in the Azure portal */
export const portalUrl = (id: string) => `https://portal.azure.com/#resource${id}/overview`;
