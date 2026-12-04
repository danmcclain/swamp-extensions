import { z } from "npm:zod@4";

const CLOUD_BASE = "https://api.ui.com";

const GlobalArgsSchema = z.object({
  mode: z.enum(["local", "cloud"]).describe(
    "Connection mode. Determines which API key you must create: " +
      "'local' = key from the console (Network → Settings → Control Plane → Integrations) reached at https://<host>; " +
      "'cloud' = key from unifi.ui.com (Account → API Keys) reached via Ubiquiti's cloud proxy.",
  ),
  apiKey: z.string().meta({ sensitive: true }).describe(
    "UniFi API key matching the chosen mode",
  ),
  host: z.string().optional().describe(
    "Console hostname or IP — required when mode='local' (e.g. 192.168.1.1)",
  ),
  consoleId: z.string().optional().describe(
    "Cloud console ID to target. When mode='cloud' and omitted, all consoles " +
      "visible to the key are discovered and scanned.",
  ),
  caCert: z.string().optional().describe(
    "PEM certificate(s) to trust for a console with a self-signed TLS " +
      "certificate (local mode only). Trusted in addition to the system " +
      "roots; the host name is still checked. Not needed when the console " +
      "has a publicly trusted certificate.",
  ),
});

type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

const ConsoleSchema = z.object({
  id: z.string(),
  shortname: z.string().optional(),
  name: z.string().optional(),
});

const ConsolesSchema = z.object({
  fetchedAt: z.string(),
  consoleCount: z.number(),
  consoles: z.array(ConsoleSchema),
});

const NetworkSchema = z.object({
  id: z.string(),
  name: z.string(),
  management: z.string(),
  enabled: z.boolean(),
  vlanId: z.number(),
  default: z.boolean(),
  zoneId: z.string().optional(),
  deviceId: z.string().optional(),
  metadataOrigin: z.string().optional(),
});

const ZoneSchema = z.object({
  id: z.string(),
  name: z.string(),
  networkIds: z.array(z.string()),
  metadataOrigin: z.string().optional(),
});

const PolicySchema = z.object({
  id: z.string(),
  name: z.string(),
  enabled: z.boolean(),
  index: z.number(),
  action: z.string(),
  sourceZoneId: z.string().optional(),
  sourceZone: z.string().optional(),
  destinationZoneId: z.string().optional(),
  destinationZone: z.string().optional(),
  ipVersion: z.string().optional(),
  protocol: z.string().optional().describe(
    "Readable protocol match, e.g. 'tcp', 'udp', 'icmp', 'all'",
  ),
  sourceMatch: z.string().optional().describe(
    "Readable source traffic filter beyond zone",
  ),
  destinationMatch: z.string().optional().describe(
    "Readable destination traffic filter beyond zone",
  ),
  destinationPorts: z.string().optional().describe(
    "Readable destination port match",
  ),
  connectionStates: z.array(z.string()).optional(),
  ipsecFilter: z.string().optional(),
  loggingEnabled: z.boolean().optional(),
  metadataOrigin: z.string().optional(),
});

const SiteFirewallSchema = z.object({
  scannedAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string(),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  zoneCount: z.number(),
  policyCount: z.number(),
  zones: z.array(ZoneSchema),
  policies: z.array(PolicySchema),
});

const SiteNetworksSchema = z.object({
  scannedAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string().describe(
    "host (local) or consoleId (cloud) that was scanned",
  ),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  networkCount: z.number(),
  networks: z.array(NetworkSchema),
});

const WifiSchema = z.object({
  id: z.string(),
  name: z.string().describe("SSID"),
  enabled: z.boolean(),
  type: z.string().describe("STANDARD | IOT_OPTIMIZED"),
  security: z.string().optional().describe(
    "OPEN | WPA2_PERSONAL | WPA3_PERSONAL | ...",
  ),
  networkRef: z.string().describe("NATIVE (default/untagged) or SPECIFIC"),
  networkId: z.string().optional(),
  networkName: z.string().optional(),
  vlanId: z.number().optional(),
  metadataOrigin: z.string().optional(),
});

const SiteWifiSchema = z.object({
  scannedAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string(),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  wifiCount: z.number(),
  wifis: z.array(WifiSchema),
});

const ClientSchema = z.object({
  id: z.string(),
  name: z.string(),
  type: z.string().describe("WIRED | WIRELESS | VPN | TELEPORT"),
  macAddress: z.string().optional(),
  ipAddress: z.string().optional(),
  connectedAt: z.string().optional(),
  accessType: z.string().optional().describe("DEFAULT | GUEST"),
  uplinkDeviceId: z.string().optional(),
  // Mapped from ipAddress → network subnet (clients carry no networkId/vlanId)
  vlanId: z.number().optional(),
  networkId: z.string().optional(),
  networkName: z.string().optional(),
});

const VlanClientCountSchema = z.object({
  vlanId: z.number().optional(),
  networkName: z.string(),
  clientCount: z.number(),
});

const SiteClientsSchema = z.object({
  scannedAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string(),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  clientCount: z.number(),
  unmappedCount: z.number().describe(
    "Clients whose IP matched no known subnet (e.g. VPN)",
  ),
  byVlan: z.array(VlanClientCountSchema),
  clients: z.array(ClientSchema),
});

const NetworkDomainResultSchema = z.object({
  networkId: z.string(),
  networkName: z.string(),
  vlanId: z.number().optional(),
  currentDomain: z.string().optional().describe(
    "Domain name before the run (empty or absent when none is set)",
  ),
  newDomain: z.string(),
  action: z.enum(["change", "unchanged"]),
  applied: z.boolean().describe("True when this run sent the update"),
  verified: z.boolean().optional().describe(
    "Live runs: re-read shows the new domain and no other field changed",
  ),
});

const NetworkDomainChangeSchema = z.object({
  ranAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string(),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  domain: z.string(),
  dryRun: z.boolean(),
  changeCount: z.number().describe(
    "Networks whose domain differs from the requested one",
  ),
  networks: z.array(NetworkDomainResultSchema),
});

const DnsRecordResultSchema = z.object({
  name: z.string(),
  ipv4Address: z.string(),
  ttlSeconds: z.number(),
  action: z.enum(["create", "update", "unchanged"]),
  policyId: z.string().optional(),
  currentIpv4Address: z.string().optional(),
  currentTtlSeconds: z.number().optional(),
  currentEnabled: z.boolean().optional(),
  applied: z.boolean().describe("True when this run sent the create/update"),
  verified: z.boolean().optional().describe(
    "Live runs: re-read shows exactly this record and no other field changed",
  ),
});

const DnsRecordChangeSchema = z.object({
  ranAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string(),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  dryRun: z.boolean(),
  changeCount: z.number().describe("Records to create or update"),
  records: z.array(DnsRecordResultSchema),
});

/** A policy as setPolicy wants it; it has no id or index before a create. */
const DesiredPolicySchema = PolicySchema.extend({
  id: z.string().optional(),
  index: z.number().optional(),
});

const FirewallPolicyChangeSchema = z.object({
  ranAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string(),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  dryRun: z.boolean(),
  name: z.string(),
  action: z.enum(["create", "update", "unchanged"]),
  policyId: z.string().optional(),
  current: PolicySchema.optional().describe(
    "The policy before the run (update/unchanged only)",
  ),
  desired: DesiredPolicySchema.describe("The policy as this run sets it"),
  applied: z.boolean().describe("True when this run sent the create/update"),
  verified: z.boolean().optional().describe(
    "Live runs: re-read shows exactly one policy with this name, matching " +
      "the desired one, and no other field changed",
  ),
});

const PortNetworkSchema = z.object({
  networkId: z.string(),
  networkName: z.string(),
  vlanId: z.number().describe("1 for the untagged Default network"),
});

const SwitchPortSchema = z.object({
  deviceName: z.string(),
  deviceMac: z.string(),
  deviceModel: z.string().optional(),
  portIdx: z.number(),
  portName: z.string().optional(),
  up: z.boolean(),
  speedMbps: z.number().optional(),
  media: z.string().optional(),
  isUplink: z.boolean(),
  source: z.enum(["override", "profile", "port"]).describe(
    "Where the VLAN settings come from: a per-port override, a port profile, " +
      "or the port's own defaults",
  ),
  profileName: z.string().optional(),
  forward: z.string().describe("all | native | customize | disabled"),
  native: PortNetworkSchema.optional().describe(
    "Untagged network; absent when the port is disabled or has none",
  ),
  taggedMode: z.enum(["all", "none", "custom"]).describe(
    "all = every VLAN network tagged; none = tagged blocked; custom = a subset",
  ),
  tagged: z.array(PortNetworkSchema).describe(
    "VLAN networks the port carries tagged (the native network excluded)",
  ),
  excluded: z.array(PortNetworkSchema).describe(
    "Networks excluded from tagging (custom mode)",
  ),
  clients: z.array(z.object({
    name: z.string().optional(),
    mac: z.string(),
    ip: z.string().optional(),
  })).describe("Wired clients the controller last saw on this port"),
  lldpNeighbors: z.array(z.object({
    chassisId: z.string(),
    portId: z.string().optional(),
  })),
});

const SiteSwitchPortsSchema = z.object({
  scannedAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string(),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  deviceCount: z.number(),
  portCount: z.number(),
  ports: z.array(SwitchPortSchema),
});

const DevicePortSchema = z.object({
  portIdx: z.number(),
  portName: z.string().optional(),
  up: z.boolean(),
  speedMbps: z.number().optional(),
  stpState: z.string().optional().describe(
    "Spanning tree state the device reports: forwarding, blocking, " +
      "discarding, learning, disabled, ...",
  ),
  stpPathCost: z.number().optional(),
});

const DeviceSchema = z.object({
  id: z.string().optional().describe("Integration API device id"),
  name: z.string(),
  mac: z.string(),
  model: z.string().optional(),
  ipAddress: z.string().optional(),
  state: z.string().optional().describe(
    "ONLINE | OFFLINE | UPDATING | CONNECTION_INTERRUPTED | ISOLATED | ...",
  ),
  firmwareVersion: z.string().optional().describe(
    "Firmware the controller last recorded for the device",
  ),
  firmwareUpdatable: z.boolean().optional(),
  upgradeToFirmware: z.string().optional().describe(
    "Firmware the controller offers as an upgrade, when one is available",
  ),
  lastSeen: z.string().optional().describe(
    "When the controller last heard from the device (ISO 8601)",
  ),
  uptimeSeconds: z.number().optional(),
  uplink: z.object({
    deviceMac: z.string(),
    deviceName: z.string().optional(),
    port: z.number().optional().describe("Port on the uplink device"),
  }).optional(),
  stpBlockedPorts: z.array(z.number()).describe(
    "Ports this device reports as STP blocking, discarding or broken",
  ),
  ports: z.array(DevicePortSchema),
});

const SiteDevicesSchema = z.object({
  scannedAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string(),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  deviceCount: z.number(),
  notOnline: z.array(z.string()).describe(
    "Names of devices whose state is not ONLINE",
  ),
  updatable: z.array(z.string()).describe(
    "Names of devices with a firmware update available",
  ),
  stpBlocked: z.array(z.object({
    deviceName: z.string(),
    portIdx: z.number(),
    stpState: z.string(),
  })).describe("Every STP-blocked port on the site"),
  devices: z.array(DeviceSchema),
});

const DnsRecordSchema = z.object({
  id: z.string(),
  type: z.string().describe(
    "A_RECORD | AAAA_RECORD | CNAME_RECORD | MX_RECORD | TXT_RECORD | " +
      "SRV_RECORD | FORWARD_DOMAIN",
  ),
  domain: z.string(),
  value: z.string().describe(
    "What the record points to, as one string: the address, target domain, " +
      "mail server, text, 'service.protocol server:port', or the DNS server " +
      "a forward domain goes to",
  ),
  ttlSeconds: z.number().optional(),
  priority: z.number().optional().describe("MX and SRV"),
  weight: z.number().optional().describe("SRV"),
  enabled: z.boolean(),
  origin: z.string().optional().describe("Policy metadata origin"),
});

const SiteDnsRecordsSchema = z.object({
  scannedAt: z.string(),
  mode: z.enum(["local", "cloud"]),
  target: z.string(),
  consoleId: z.string().optional(),
  consoleShortname: z.string().optional(),
  siteId: z.string(),
  siteName: z.string(),
  recordCount: z.number(),
  disabledCount: z.number(),
  records: z.array(DnsRecordSchema).describe("Sorted by domain, then type"),
});

// ── HTTP ──────────────────────────────────────────────────────────────────────

interface RequestOptions {
  /** PEM certificate(s) to trust in addition to the system roots. */
  caCert?: string;
  /** JSON request body for POST/PUT/PATCH. */
  body?: unknown;
}

// ── pure helpers (unit-tested in unifi_networks_test.ts) ──────────────────────

const PEM_CERT_RE =
  /^\s*(?:-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+$/;

/**
 * The caCert to trust, or undefined when none is set. Fails closed: a caCert
 * that is still an unresolved ${{ }} expression or is not a PEM certificate
 * bundle is an error, and so is a caCert in cloud mode (the cloud proxy has a
 * publicly trusted certificate). Certificate checks can never be turned off.
 * Exported for testing.
 */
export function resolveCaCert(
  g: { mode: string; caCert?: string },
): string | undefined {
  const ca = g.caCert;
  if (ca === undefined) return undefined;
  if (g.mode !== "local") {
    throw new Error(
      "caCert applies only to mode='local'; the cloud proxy has a publicly " +
        "trusted certificate",
    );
  }
  if (ca.includes("${{")) {
    throw new Error(
      "caCert is still an unresolved ${{ }} expression; check the reference",
    );
  }
  if (!PEM_CERT_RE.test(ca)) {
    throw new Error(
      "caCert is not a PEM certificate bundle (-----BEGIN CERTIFICATE----- ...)",
    );
  }
  return ca;
}

/**
 * Turn a fetch failure into an actionable error. A TLS failure says how to
 * fix it: set caCert for a self-signed console certificate, or check that
 * caCert signs the certificate and that the certificate names the host.
 * Exported for testing.
 */
export function describeFetchError(
  method: string,
  url: string,
  err: unknown,
  caCertSet: boolean,
): Error {
  const msg = err instanceof Error ? err.message : String(err);
  if (/CaUsedAsEndEntity/.test(msg)) {
    return new Error(
      `${method} ${url}: TLS check failed (${msg}). The console presents a ` +
        "CA certificate (basicConstraints CA:TRUE) as its server " +
        "certificate, which the TLS library refuses even with caCert. Give " +
        "the console a server certificate (CA:FALSE), or one signed by a CA " +
        "that you set as caCert.",
    );
  }
  if (/certificate|tls|ssl|UnknownIssuer|NotValidForName/i.test(msg)) {
    return new Error(
      `${method} ${url}: TLS check failed (${msg}). ` +
        (caCertSet
          ? "caCert does not sign the console certificate, or the " +
            "certificate does not name the host."
          : "For a console with a self-signed certificate, set caCert to " +
            "its PEM certificate."),
    );
  }
  return new Error(`${method} ${url} failed: ${msg}`);
}

/**
 * Enforce a 2xx status and parse the JSON body, returning null for an empty
 * body (e.g. a 204 from DELETE). Exported for testing.
 */
export function finalizeResponse(
  method: string,
  url: string,
  status: number,
  text: string,
): Record<string, unknown> | null {
  if (status < 200 || status >= 300) {
    throw new Error(`${method} ${url} failed (${status}): ${text}`);
  }
  return text.trim() ? (JSON.parse(text) as Record<string, unknown>) : null;
}

// ── transport ─────────────────────────────────────────────────────────────────

/**
 * Single request core shared by every verb (GET/POST/PUT/PATCH/DELETE). Uses
 * fetch and always verifies the TLS certificate and host name. With caCert,
 * a per-request HTTP client also trusts that certificate (for a console with
 * a self-signed certificate); the client is closed on every path.
 */
async function apiRequest(
  method: string,
  url: string,
  apiKey: string,
  opts: RequestOptions = {},
): Promise<Record<string, unknown> | null> {
  const { caCert, body } = opts;
  const headers: Record<string, string> = {
    "X-API-KEY": apiKey,
    "Accept": "application/json",
  };
  if (body !== undefined) headers["Content-Type"] = "application/json";

  const client = caCert
    ? Deno.createHttpClient({ caCerts: [caCert] })
    : undefined;
  try {
    let resp: Response;
    try {
      resp = await fetch(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        client,
      });
    } catch (e) {
      throw describeFetchError(method, url, e, caCert !== undefined);
    }
    const text = await resp.text();
    return finalizeResponse(method, url, resp.status, text);
  } finally {
    client?.close();
  }
}

// Verb helpers over the shared core. PATCH is a one-line apiRequest(...) call
// away when a patch method is added.
const apiGet = (url: string, apiKey: string, caCert?: string) =>
  apiRequest("GET", url, apiKey, { caCert }).then((r) => r ?? {});

const apiPost = (
  url: string,
  apiKey: string,
  body: unknown,
  caCert: string | undefined,
) => apiRequest("POST", url, apiKey, { caCert, body }).then((r) => r ?? {});

const apiPut = (
  url: string,
  apiKey: string,
  body: unknown,
  caCert: string | undefined,
) => apiRequest("PUT", url, apiKey, { caCert, body }).then((r) => r ?? {});

const apiDelete = (url: string, apiKey: string, caCert: string | undefined) =>
  apiRequest("DELETE", url, apiKey, { caCert }).then(() => undefined);

async function fetchAllPages(
  base: string,
  path: string,
  apiKey: string,
  caCert: string | undefined,
): Promise<Array<Record<string, unknown>>> {
  const items: Array<Record<string, unknown>> = [];
  let offset = 0;
  const limit = 100;
  while (true) {
    const page = await apiGet(
      `${base}${path}?offset=${offset}&limit=${limit}`,
      apiKey,
      caCert,
    );
    const data = (page.data ?? []) as Array<Record<string, unknown>>;
    items.push(...data);
    // Stop on the last page, an empty page (guards against a stale totalCount
    // that would otherwise loop forever), or a short page.
    if (
      data.length === 0 ||
      data.length < limit ||
      items.length >= ((page.totalCount as number) ?? 0)
    ) break;
    offset += limit;
  }
  return items;
}

// ── mapping ─────────────────────────────────────────────────────────────────

function mapNetwork(n: Record<string, unknown>): z.infer<typeof NetworkSchema> {
  return {
    id: n.id as string,
    name: n.name as string,
    management: n.management as string,
    enabled: n.enabled as boolean,
    vlanId: n.vlanId as number,
    default: n.default as boolean,
    zoneId: n.zoneId as string | undefined,
    deviceId: n.deviceId as string | undefined,
    metadataOrigin: (n.metadata as Record<string, unknown>)?.origin as
      | string
      | undefined,
  };
}

function mapZone(z_: Record<string, unknown>): z.infer<typeof ZoneSchema> {
  return {
    id: z_.id as string,
    name: z_.name as string,
    networkIds: (z_.networkIds as string[]) ?? [],
    metadataOrigin: (z_.metadata as Record<string, unknown>)?.origin as
      | string
      | undefined,
  };
}

type Obj = Record<string, unknown>;

/** Readable protocol from an ipProtocolScope, e.g. "tcp", "icmp", "proto 47", "all". */
function describeProtocol(scope: Obj | undefined): string | undefined {
  if (!scope) return undefined;
  const pf = scope.protocolFilter as Obj | undefined;
  if (!pf) return "all";
  switch (pf.type) {
    case "NAMED_PROTOCOL": {
      const name = (pf.protocol as Obj)?.name as string | undefined;
      return pf.matchOpposite ? `not ${name}` : name;
    }
    case "PROTOCOL_NUMBER":
      return `proto ${pf.protocolNumber}`;
    case "PRESET":
      return String(pf.preset).toLowerCase();
    default:
      return "all";
  }
}

/** Readable port match, e.g. "22, 80, 8000-8080" or "not 443". */
function describePorts(portFilter: Obj | undefined): string | undefined {
  if (!portFilter) return undefined;
  if (portFilter.type !== "PORTS") return "traffic-matching-list";
  const items = (portFilter.items as Obj[]) ?? [];
  const parts = items.map((it) =>
    it.type === "PORT_NUMBER_RANGE"
      ? `${it.start}-${it.stop}`
      : String(it.value)
  );
  const joined = parts.join(", ");
  return portFilter.matchOpposite ? `not ${joined}` : joined;
}

/** Readable source/destination traffic filter beyond the zone. */
function describeTrafficFilter(
  filter: Obj | undefined,
  zoneNames: Record<string, string>,
): string | undefined {
  if (!filter) return undefined;
  const opp = filter.matchOpposite ? "not " : "";
  switch (filter.type) {
    case "PORT":
      return `ports ${describePorts(filter.portFilter as Obj)}`;
    case "NETWORK": {
      const ids = ((filter.networkFilter as Obj)?.networkIds as string[]) ?? [];
      const names = ids.map((id) => zoneNames[id] ?? id).join(", ");
      return `${opp}networks ${names}`;
    }
    case "IP_ADDRESS": {
      const ipf = filter.ipAddressFilter as Obj | undefined;
      if (ipf?.type !== "IP_ADDRESSES") return `${opp}ip traffic-matching-list`;
      const vals = ((ipf.items as Obj[]) ?? []).map((i) => i.value).join(", ");
      return `${opp}ip ${vals}`;
    }
    case "MAC_ADDRESS":
      return `${opp}mac addresses`;
    case "REGION":
      return `${opp}region`;
    case "DOMAIN":
      return `${opp}domain`;
    case "APPLICATION":
      return `${opp}application`;
    case "APPLICATION_CATEGORY":
      return `${opp}app category`;
    default:
      return filter.type
        ? `${opp}${String(filter.type).toLowerCase()}`
        : undefined;
  }
}

function mapPolicy(
  p: Record<string, unknown>,
  zoneNames: Record<string, string>,
): z.infer<typeof PolicySchema> {
  const source = p.source as Obj | undefined;
  const dest = p.destination as Obj | undefined;
  const srcZoneId = source?.zoneId as string | undefined;
  const dstZoneId = dest?.zoneId as string | undefined;
  const scope = p.ipProtocolScope as Obj | undefined;
  const destFilter = dest?.trafficFilter as Obj | undefined;
  return {
    id: p.id as string,
    name: p.name as string,
    enabled: p.enabled as boolean,
    index: p.index as number,
    action: (p.action as Obj)?.type as string,
    sourceZoneId: srcZoneId,
    sourceZone: srcZoneId ? zoneNames[srcZoneId] : undefined,
    destinationZoneId: dstZoneId,
    destinationZone: dstZoneId ? zoneNames[dstZoneId] : undefined,
    ipVersion: scope?.ipVersion as string | undefined,
    protocol: describeProtocol(scope),
    sourceMatch: describeTrafficFilter(source?.trafficFilter as Obj, zoneNames),
    destinationMatch: describeTrafficFilter(destFilter, zoneNames),
    // NETWORK/IP filters can carry an additional port match alongside the main filter
    destinationPorts: describePorts(destFilter?.portFilter as Obj),
    connectionStates: (p.connectionStateFilter as string[]) ?? undefined,
    ipsecFilter: p.ipsecFilter as string | undefined,
    loggingEnabled: p.loggingEnabled as boolean | undefined,
    metadataOrigin: (p.metadata as Obj)?.origin as string | undefined,
  };
}

// ── IPv4 subnet matching (pure, unit-tested) ──────────────────────────────────

/** Parse a dotted-quad IPv4 string to a uint32, or null if malformed. */
export function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const octet = Number(p);
    if (octet > 255) return null;
    n = (n << 8) | octet;
  }
  return n >>> 0;
}

/** True if an IPv4 address falls within hostIp/prefixLength. */
export function ipv4InSubnet(
  ip: string,
  hostIp: string,
  prefix: number,
): boolean {
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(hostIp);
  if (a === null || b === null || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
  return (a & mask) === (b & mask);
}

// ── network domain name (pure, unit-tested) ───────────────────────────────────

/**
 * True for an RFC 1123 DNS name: dot-separated labels of 1–63 letters, digits
 * or hyphens, no label starting or ending with a hyphen, 253 chars at most.
 * A trailing dot (empty last label) is rejected.
 */
export function isValidDomainName(domain: string): boolean {
  if (domain.length === 0 || domain.length > 253) return false;
  return domain.split(".").every((label) =>
    /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)
  );
}

/**
 * Resolve requested network names to networks by exact, case-insensitive
 * name. Fails closed: an empty list, a blank name, an unknown name or a name
 * that matches more than one network throws, listing every problem at once,
 * before any change is made. Repeated names are selected once.
 */
export function selectNetworksByName<T extends { id: string; name: string }>(
  networks: T[],
  names: string[],
): T[] {
  if (names.length === 0) {
    throw new Error("networks must name at least one network");
  }
  const errors: string[] = [];
  const selected: T[] = [];
  const seen = new Set<string>();
  for (const raw of names) {
    const want = raw.trim().toLowerCase();
    if (!want) {
      errors.push("a network name is empty");
      continue;
    }
    if (seen.has(want)) continue;
    seen.add(want);
    const matches = networks.filter((n) => n.name.toLowerCase() === want);
    if (matches.length === 0) {
      errors.push(`unknown network "${raw}"`);
    } else if (matches.length > 1) {
      errors.push(
        `ambiguous network "${raw}" matches ${matches.length} networks ` +
          `(${matches.map((m) => `${m.name} ${m.id}`).join(", ")})`,
      );
    } else {
      selected.push(matches[0]);
    }
  }
  if (errors.length > 0) {
    throw new Error(
      `Network selection failed: ${errors.join("; ")}. Known networks: ` +
        networks.map((n) => n.name).join(", "),
    );
  }
  return selected;
}

/**
 * Fields the Get Network Details response carries that the Update Network
 * body does not accept (the update DTO is the details DTO minus these).
 */
const NETWORK_READ_ONLY_FIELDS = ["id", "metadata", "default"];

/** JSON path of the DHCP domain name inside a network details object. */
export const DOMAIN_NAME_PATH =
  "ipv4Configuration.dhcpConfiguration.domainName";

/** The planned domain-name change for one network. */
export interface NetworkDomainPlan {
  networkId: string;
  networkName: string;
  vlanId?: number;
  currentDomain?: string;
  newDomain: string;
  action: "change" | "unchanged";
  /** Full Update Network (PUT) body: the details with only domainName changed. */
  body: Obj;
}

/**
 * Plan a domain-name change from a Get Network Details object. Update Network
 * is a full replace (an omitted optional block such as dhcpConfiguration or
 * ipv6Configuration turns that feature off), so the body is the complete
 * current object with the read-only fields removed and only domainName set.
 * Throws unless the network is gateway-managed with a DHCP server, because
 * the domain name is a setting of the gateway's DHCP server.
 */
export function planNetworkDomain(
  detail: Obj,
  domain: string,
): NetworkDomainPlan {
  const name = String(detail.name ?? detail.id);
  if (detail.management !== "GATEWAY") {
    throw new Error(
      `Network "${name}" is ${detail.management}-managed; only GATEWAY ` +
        `networks have a gateway DHCP server with a domain name`,
    );
  }
  const dhcp = (detail.ipv4Configuration as Obj | undefined)
    ?.dhcpConfiguration as Obj | undefined;
  if (!dhcp || dhcp.mode !== "SERVER") {
    throw new Error(
      `Network "${name}" has no gateway DHCP server (DHCP mode ` +
        `${dhcp?.mode ?? "none"}); the domain name is a DHCP server setting`,
    );
  }
  const body = structuredClone(detail);
  for (const field of NETWORK_READ_ONLY_FIELDS) delete body[field];
  ((body.ipv4Configuration as Obj).dhcpConfiguration as Obj).domainName =
    domain;
  const currentDomain = dhcp.domainName as string | undefined;
  return {
    networkId: detail.id as string,
    networkName: name,
    vlanId: detail.vlanId as number | undefined,
    currentDomain,
    newDomain: domain,
    action: currentDomain === domain ? "unchanged" : "change",
    body,
  };
}

/**
 * Dotted paths whose values differ between two JSON values, skipping the
 * paths in `ignore`. Arrays compare by index; a key present on one side only
 * counts as a difference. Used to prove an update changed nothing else.
 */
export function diffPaths(
  a: unknown,
  b: unknown,
  ignore: Set<string> = new Set(),
  path = "",
): string[] {
  if (ignore.has(path)) return [];
  const isObj = (v: unknown): v is Obj =>
    typeof v === "object" && v !== null && !Array.isArray(v);
  const join = (key: string | number) => (path ? `${path}.${key}` : `${key}`);
  if (isObj(a) && isObj(b)) {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    return [...keys].flatMap((k) => {
      const p = join(k);
      if (ignore.has(p)) return [];
      if (!(k in a) || !(k in b)) return [p];
      return diffPaths(a[k], b[k], ignore, p);
    });
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return [path || "(root)"];
    return a.flatMap((v, i) => diffPaths(v, b[i], ignore, join(i)));
  }
  return a === b ? [] : [path || "(root)"];
}

// ── local DNS A records (pure, unit-tested) ───────────────────────────────────

/** One requested local A record: fully qualified name → IPv4 address. */
export interface DnsRecordRequest {
  name: string;
  ipv4Address: string;
}

/** The planned change for one local A record. */
export interface DnsARecordPlan {
  name: string;
  ipv4Address: string;
  ttlSeconds: number;
  action: "create" | "update" | "unchanged";
  policyId?: string;
  currentIpv4Address?: string;
  currentTtlSeconds?: number;
  currentEnabled?: boolean;
  /** Existing DNS policy object (update/unchanged only). */
  before?: Obj;
  /** Full Create/Update DNS Policy body. */
  body: Obj;
}

/** Fields of a DNS policy that the create/update body does not accept. */
const DNS_POLICY_READ_ONLY_FIELDS = ["id", "metadata"];

/** Record types that cannot share a name with an A record. */
const DNS_CONFLICTING_TYPES = new Set(["CNAME_RECORD", "FORWARD_DOMAIN"]);

/**
 * Plan local A records against the site's existing DNS policies. Fails
 * closed, listing every problem at once before any change: an invalid name
 * or IPv4 address, a name requested twice, a name that already has a CNAME
 * or forward-domain policy, or a name with more than one A record. A name
 * with no A record is created; one A record is updated in place (full body,
 * only address, TTL and enabled changed) unless it already matches.
 */
export function planDnsARecords(
  existing: Obj[],
  requests: DnsRecordRequest[],
  ttlSeconds: number,
): DnsARecordPlan[] {
  if (requests.length === 0) {
    throw new Error("records must list at least one record");
  }
  const errors: string[] = [];
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 0 || ttlSeconds > 86400) {
    errors.push(`ttlSeconds ${ttlSeconds} is not an integer from 0 to 86400`);
  }
  const plans: DnsARecordPlan[] = [];
  const seen = new Set<string>();
  for (const req of requests) {
    const name = req.name.trim().toLowerCase();
    const ip = req.ipv4Address.trim();
    if (!isValidDomainName(name) || name.length > 127) {
      errors.push(`"${req.name}" is not a valid DNS name (127 chars max)`);
      continue;
    }
    if (ipv4ToInt(ip) === null) {
      errors.push(`"${req.ipv4Address}" for ${name} is not an IPv4 address`);
      continue;
    }
    if (seen.has(name)) {
      errors.push(`${name} is requested more than once`);
      continue;
    }
    seen.add(name);

    const same = existing.filter((p) =>
      String(p.domain ?? "").toLowerCase() === name
    );
    const conflicts = same.filter((p) =>
      DNS_CONFLICTING_TYPES.has(String(p.type))
    );
    const aRecords = same.filter((p) => p.type === "A_RECORD");
    if (conflicts.length > 0) {
      errors.push(
        `${name} already has a ${
          conflicts.map((p) => `${p.type} ${p.id}`).join(", ")
        } policy`,
      );
      continue;
    }
    if (aRecords.length > 1) {
      errors.push(
        `${name} has ${aRecords.length} A records ` +
          `(${aRecords.map((p) => `${p.ipv4Address} ${p.id}`).join(", ")})`,
      );
      continue;
    }

    if (aRecords.length === 0) {
      plans.push({
        name,
        ipv4Address: ip,
        ttlSeconds,
        action: "create",
        body: {
          type: "A_RECORD",
          enabled: true,
          domain: name,
          ipv4Address: ip,
          ttlSeconds,
        },
      });
      continue;
    }

    const before = aRecords[0];
    const body = structuredClone(before);
    for (const field of DNS_POLICY_READ_ONLY_FIELDS) delete body[field];
    Object.assign(body, { enabled: true, ipv4Address: ip, ttlSeconds });
    const matches = before.ipv4Address === ip &&
      before.ttlSeconds === ttlSeconds && before.enabled === true;
    plans.push({
      name,
      ipv4Address: ip,
      ttlSeconds,
      action: matches ? "unchanged" : "update",
      policyId: before.id as string,
      currentIpv4Address: before.ipv4Address as string | undefined,
      currentTtlSeconds: before.ttlSeconds as number | undefined,
      currentEnabled: before.enabled as boolean | undefined,
      before,
      body,
    });
  }
  if (errors.length > 0) {
    throw new Error(`DNS record plan failed: ${errors.join("; ")}`);
  }
  return plans;
}

// ── firewall policies (pure, unit-tested) ─────────────────────────────────────

export type PolicyProtocol = "all" | "tcp" | "udp" | "tcp_udp";
export type PolicyIpVersion = "IPV4" | "IPV6" | "IPV4_AND_IPV6";

/** The firewall policy setPolicy should leave in place, by name. */
export interface FirewallPolicyRequest {
  name: string;
  sourceZone: string;
  destinationZone: string;
  action: "ALLOW" | "BLOCK" | "REJECT";
  /** ALLOW only. Omitted: keep the current value, or true on create. */
  allowReturnTraffic?: boolean;
  sourceIps?: string[];
  destinationIps?: string[];
  protocol: PolicyProtocol;
  destinationPorts?: Array<number | string>;
  /** Omitted: keep the current value, or IPV4_AND_IPV6 on create. */
  ipVersion?: PolicyIpVersion;
  enabled: boolean;
  loggingEnabled: boolean;
  description?: string;
}

/** The planned change for one firewall policy. */
export interface FirewallPolicyPlan {
  name: string;
  action: "create" | "update" | "unchanged";
  policyId?: string;
  /** Existing policy object (update/unchanged only). */
  before?: Obj;
  /** Full Create/Update Firewall Policy body. */
  body: Obj;
}

/** Fields of a firewall policy that the create/update body does not accept. */
const FIREWALL_POLICY_READ_ONLY_FIELDS = ["id", "metadata", "index"];

/** Top-level fields setPolicy owns; it keeps every other field as it is. */
export const FIREWALL_POLICY_MANAGED_FIELDS = new Set([
  "name",
  "enabled",
  "action",
  "source",
  "destination",
  "ipProtocolScope",
  "loggingEnabled",
  "description",
]);

/** Readable policy fields that must match after a write. */
export const FIREWALL_POLICY_COMPARED_FIELDS = [
  "name",
  "enabled",
  "action",
  "sourceZoneId",
  "destinationZoneId",
  "ipVersion",
  "protocol",
  "sourceMatch",
  "destinationMatch",
  "destinationPorts",
  "loggingEnabled",
] as const;

/** An IPv4 address or IPv4 CIDR subnet as an IP matching item, or null. */
export function ipMatchItem(value: string): Obj | null {
  const v = value.trim();
  const [ip, prefix, extra] = v.split("/");
  if (extra !== undefined || ipv4ToInt(ip) === null) return null;
  if (prefix === undefined) return { type: "IP_ADDRESS", value: ip };
  if (!/^\d{1,2}$/.test(prefix) || Number(prefix) > 32) return null;
  return { type: "SUBNET", value: `${ip}/${Number(prefix)}` };
}

/** A port (8883) or port range ("990-991") as a port matching item, or null. */
export function portMatchItem(value: number | string): Obj | null {
  const s = String(value).trim();
  const inRange = (n: number) => Number.isInteger(n) && n >= 1 && n <= 65535;
  const range = s.match(/^(\d+)-(\d+)$/);
  if (range) {
    const [start, stop] = [Number(range[1]), Number(range[2])];
    if (!inRange(start) || !inRange(stop) || start >= stop) return null;
    return { type: "PORT_NUMBER_RANGE", start, stop };
  }
  if (!/^\d+$/.test(s) || !inRange(Number(s))) return null;
  return { type: "PORT_NUMBER", value: Number(s) };
}

/** The readable fields that decide whether two policies match. */
export function comparablePolicy(
  p: Obj,
  zoneNames: Record<string, string>,
): Obj {
  const mapped = mapPolicy(p, zoneNames) as Obj;
  const out: Obj = {};
  for (const f of FIREWALL_POLICY_COMPARED_FIELDS) out[f] = mapped[f];
  out.allowReturnTraffic = (p.action as Obj | undefined)?.allowReturnTraffic;
  out.description = p.description ?? "";
  return out;
}

/**
 * Plan one firewall policy against the site's policies and zones. Fails
 * closed, listing every problem at once before any change: an empty name, an
 * unknown zone, a bad IP, subnet or port, ports without a TCP or UDP
 * protocol, allowReturnTraffic on a non-ALLOW action, a name that a
 * system-defined policy has, or a name that more than one policy has. No
 * policy with the name is created. One user-defined policy is updated in
 * place: setPolicy replaces the managed fields (name, enabled, action,
 * source, destination, ipProtocolScope, loggingEnabled, description) and
 * keeps the rest (schedule, connection states, IPsec), unless it already
 * matches.
 */
export function planFirewallPolicy(
  existing: Obj[],
  zones: Array<{ id: string; name: string }>,
  req: FirewallPolicyRequest,
): FirewallPolicyPlan {
  const errors: string[] = [];
  const name = req.name.trim();
  if (!name) errors.push("name must not be empty");

  const zoneId = (label: string, zoneName: string) => {
    const found = zones.filter((z_) =>
      z_.name.toLowerCase() === zoneName.trim().toLowerCase()
    );
    if (found.length !== 1) {
      errors.push(
        `${label} zone "${zoneName}" ${
          found.length ? "is ambiguous" : "not found"
        } (zones: ${zones.map((z_) => z_.name).join(", ")})`,
      );
      return "";
    }
    return found[0].id;
  };
  const srcZoneId = zoneId("source", req.sourceZone);
  const dstZoneId = zoneId("destination", req.destinationZone);

  const ipItems = (label: string, ips: string[] | undefined) => {
    if (ips === undefined) return undefined;
    if (ips.length === 0) {
      errors.push(`${label} must list at least one address when given`);
      return undefined;
    }
    const items: Obj[] = [];
    for (const ip of ips) {
      const item = ipMatchItem(ip);
      if (!item) {
        errors.push(`${label}: "${ip}" is not an IPv4 address or subnet`);
      } else if (items.some((i) => i.value === item.value)) {
        errors.push(`${label}: ${item.value} is listed more than once`);
      } else items.push(item);
    }
    return items;
  };
  const srcIps = ipItems("sourceIps", req.sourceIps);
  const dstIps = ipItems("destinationIps", req.destinationIps);

  let portItems: Obj[] | undefined;
  if (req.destinationPorts !== undefined) {
    if (req.destinationPorts.length === 0) {
      errors.push("destinationPorts must list at least one port when given");
    } else if (req.protocol === "all") {
      errors.push("destinationPorts needs protocol tcp, udp or tcp_udp");
    } else {
      portItems = [];
      for (const p of req.destinationPorts) {
        const item = portMatchItem(p);
        if (!item) {
          errors.push(`destinationPorts: "${p}" is not a port or range`);
        } else portItems.push(item);
      }
    }
  }
  if (req.action !== "ALLOW" && req.allowReturnTraffic !== undefined) {
    errors.push("allowReturnTraffic applies only to action ALLOW");
  }

  const same = existing.filter((p) =>
    String(p.name ?? "").trim().toLowerCase() === name.toLowerCase()
  );
  const notUser = same.filter((p) =>
    (p.metadata as Obj | undefined)?.origin !== "USER_DEFINED"
  );
  if (notUser.length > 0) {
    errors.push(
      `"${name}" is the name of a ${
        notUser.map((p) => `${(p.metadata as Obj)?.origin} policy ${p.id}`)
          .join(", ")
      }; setPolicy changes only user-defined policies`,
    );
  } else if (same.length > 1) {
    errors.push(
      `${same.length} policies are named "${name}" ` +
        `(${same.map((p) => p.id).join(", ")})`,
    );
  }
  if (errors.length > 0) {
    throw new Error(`Firewall policy plan failed: ${errors.join("; ")}`);
  }

  const before = same[0];
  const beforeAction = before?.action as Obj | undefined;
  const beforeScope = before?.ipProtocolScope as Obj | undefined;

  const action: Obj = { type: req.action };
  if (req.action === "ALLOW") {
    action.allowReturnTraffic = req.allowReturnTraffic ??
      (beforeAction?.type === "ALLOW"
        ? beforeAction.allowReturnTraffic ?? true
        : true);
  }

  const ipFilter = (items: Obj[]) => ({
    type: "IP_ADDRESSES",
    matchOpposite: false,
    items,
  });
  const portFilter = portItems
    ? { type: "PORTS", matchOpposite: false, items: portItems }
    : undefined;

  const source: Obj = { zoneId: srcZoneId };
  if (srcIps) {
    source.trafficFilter = {
      type: "IP_ADDRESS",
      ipAddressFilter: ipFilter(srcIps),
    };
  }
  const destination: Obj = { zoneId: dstZoneId };
  if (dstIps) {
    destination.trafficFilter = {
      type: "IP_ADDRESS",
      ipAddressFilter: ipFilter(dstIps),
      ...(portFilter ? { portFilter } : {}),
    };
  } else if (portFilter) {
    destination.trafficFilter = { type: "PORT", portFilter };
  }

  const ipProtocolScope: Obj = {
    ipVersion: req.ipVersion ?? beforeScope?.ipVersion ?? "IPV4_AND_IPV6",
  };
  if (req.protocol === "tcp" || req.protocol === "udp") {
    ipProtocolScope.protocolFilter = {
      type: "NAMED_PROTOCOL",
      protocol: { name: req.protocol.toUpperCase() },
      matchOpposite: false,
    };
  } else if (req.protocol === "tcp_udp") {
    ipProtocolScope.protocolFilter = {
      type: "PRESET",
      preset: { name: "TCP_UDP" },
    };
  }

  const managed: Obj = {
    name,
    enabled: req.enabled,
    action,
    source,
    destination,
    ipProtocolScope,
    loggingEnabled: req.loggingEnabled,
  };
  if (req.description !== undefined) managed.description = req.description;

  if (!before) {
    return { name, action: "create", body: managed };
  }

  const body = structuredClone(before);
  for (const field of FIREWALL_POLICY_READ_ONLY_FIELDS) delete body[field];
  for (const field of ["source", "destination", "ipProtocolScope", "action"]) {
    delete body[field];
  }
  Object.assign(body, managed);

  const zoneNames = Object.fromEntries(zones.map((z_) => [z_.id, z_.name]));
  const diff = diffPaths(
    comparablePolicy(before, zoneNames),
    comparablePolicy(body, zoneNames),
  );
  return {
    name,
    action: diff.length === 0 ? "unchanged" : "update",
    policyId: before.id as string,
    before,
    body,
  };
}

/** A network's IPv4 subnet plus the identity we map clients onto. */
interface Subnet {
  networkId: string;
  networkName: string;
  vlanId?: number;
  hostIp: string;
  prefix: number;
}

/** Resolve the vlan/network a client IP belongs to, if any. */
function matchSubnet(
  ip: string | undefined,
  subnets: Subnet[],
): Subnet | undefined {
  if (!ip) return undefined;
  return subnets.find((s) => ipv4InSubnet(ip, s.hostIp, s.prefix));
}

function mapClient(
  c: Record<string, unknown>,
  subnets: Subnet[],
): z.infer<typeof ClientSchema> {
  const ip = c.ipAddress as string | undefined;
  const match = matchSubnet(ip, subnets);
  return {
    id: c.id as string,
    name: c.name as string,
    type: c.type as string,
    macAddress: c.macAddress as string | undefined,
    ipAddress: ip,
    connectedAt: c.connectedAt as string | undefined,
    accessType: (c.access as Record<string, unknown>)?.type as
      | string
      | undefined,
    uplinkDeviceId: c.uplinkDeviceId as string | undefined,
    vlanId: match?.vlanId,
    networkId: match?.networkId,
    networkName: match?.networkName,
  };
}

/** Network identity for VLAN lookups, keyed by network id. */
type NetworkLookup = Record<string, { name: string; vlanId?: number }>;

function mapWifi(
  w: Record<string, unknown>,
  networks: NetworkLookup,
  defaultNet: { id: string; name: string; vlanId?: number } | undefined,
): z.infer<typeof WifiSchema> {
  const netRef = w.network as Record<string, unknown> | undefined;
  const refType = (netRef?.type as string) ?? "NATIVE";
  // SPECIFIC binds an explicit networkId; NATIVE rides the default/untagged network.
  const specificId = netRef?.networkId as string | undefined;
  const match = specificId
    ? { id: specificId, ...networks[specificId] }
    : defaultNet;
  return {
    id: w.id as string,
    name: w.name as string,
    enabled: w.enabled as boolean,
    type: w.type as string,
    security: (w.securityConfiguration as Record<string, unknown>)?.type as
      | string
      | undefined,
    networkRef: refType,
    networkId: match?.id,
    networkName: match?.name,
    vlanId: match?.vlanId,
    metadataOrigin: (w.metadata as Record<string, unknown>)?.origin as
      | string
      | undefined,
  };
}

function mapConsole(h: Record<string, unknown>): z.infer<typeof ConsoleSchema> {
  const hardware = (h.reportedState as Record<string, unknown>)?.hardware as
    | Record<string, unknown>
    | undefined;
  return {
    id: h.id as string,
    shortname: hardware?.shortname as string | undefined,
    name: hardware?.name as string | undefined,
  };
}

// ── switch ports (classic controller API) ────────────────────────────────────
//
// The integration API reports a switch port's state, speed and PoE but not its
// VLANs. The classic controller API (/proxy/network/api/s/<site>/...) has the
// port table, per-port overrides, port profiles and network VLAN ids, and it
// accepts the same X-API-KEY.

type PortNetwork = z.infer<typeof PortNetworkSchema>;

/** Networks a switch port can carry tagged. */
const TAGGABLE_PURPOSES = new Set(["corporate", "guest", "vlan-only"]);

export interface ClassicNetworks {
  byId: Record<string, PortNetwork & { purpose?: string }>;
  /** The untagged Default LAN, native on a port that forwards "all". */
  defaultId?: string;
}

/** Index rest/networkconf by id, with the VLAN id each network uses. */
export function mapClassicNetworks(raw: Obj[]): ClassicNetworks {
  const byId: ClassicNetworks["byId"] = {};
  let defaultId: string | undefined;
  for (const n of raw) {
    const id = n._id as string;
    const purpose = n.purpose as string | undefined;
    const vlan = Number(n.vlan);
    const vlanId = n.vlan_enabled === true && Number.isInteger(vlan) && vlan > 0
      ? vlan
      : 1;
    byId[id] = {
      networkId: id,
      networkName: n.name as string,
      vlanId,
      purpose,
    };
    if (
      purpose === "corporate" && vlanId === 1 &&
      (defaultId === undefined || n.attr_no_delete === true)
    ) {
      defaultId = id;
    }
  }
  return { byId, defaultId };
}

export interface PortVlans {
  source: "override" | "profile" | "port";
  profileName?: string;
  forward: string;
  native?: PortNetwork;
  taggedMode: "all" | "none" | "custom";
  tagged: PortNetwork[];
  excluded: PortNetwork[];
}

const VLAN_KEYS = [
  "forward",
  "native_networkconf_id",
  "tagged_vlan_mgmt",
  "excluded_networkconf_ids",
  "tagged_networkconf_ids",
];

/**
 * The VLANs a switch port carries. Each setting comes from the per-port
 * override first, then the port profile it names, then the port table entry.
 */
export function resolvePortVlans(
  port: Obj,
  override: Obj | undefined,
  profiles: Record<string, Obj>,
  nets: ClassicNetworks,
): PortVlans {
  const profileId = (override?.portconf_id ?? port.portconf_id) as
    | string
    | undefined;
  const profile = profileId ? profiles[profileId] : undefined;
  const pick = (k: string): unknown => override?.[k] ?? profile?.[k] ?? port[k];
  const source = override && VLAN_KEYS.some((k) => override[k] !== undefined)
    ? "override"
    : profile
    ? "profile"
    : "port";
  const net = (id: unknown): PortNetwork | undefined => {
    if (typeof id !== "string" || id === "") return undefined;
    const n = nets.byId[id];
    return n
      ? { networkId: n.networkId, networkName: n.networkName, vlanId: n.vlanId }
      : { networkId: id, networkName: id, vlanId: 0 };
  };
  const ids = (v: unknown): string[] =>
    Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  const taggable = (nativeId?: string, skip: string[] = []) =>
    Object.values(nets.byId)
      .filter((n) =>
        TAGGABLE_PURPOSES.has(n.purpose ?? "") && n.vlanId !== 1 &&
        n.networkId !== nativeId && !skip.includes(n.networkId)
      )
      .map((n) => net(n.networkId)!)
      .sort((a, b) => a.vlanId - b.vlanId);

  const forward = (pick("forward") as string | undefined) ?? "all";
  const base = {
    source,
    profileName: profile?.name as string | undefined,
    forward,
  } as const;
  if (forward === "disabled") {
    return { ...base, taggedMode: "none", tagged: [], excluded: [] };
  }
  if (forward === "all") {
    const native = net(nets.defaultId);
    return {
      ...base,
      native,
      taggedMode: "all",
      tagged: taggable(native?.networkId),
      excluded: [],
    };
  }
  const native = net(pick("native_networkconf_id") ?? nets.defaultId);
  if (forward === "native") {
    return { ...base, native, taggedMode: "none", tagged: [], excluded: [] };
  }
  // customize: tagged_vlan_mgmt auto | block_all | custom (with exclusions).
  // Older controllers list the tagged networks in tagged_networkconf_ids.
  const mgmt = pick("tagged_vlan_mgmt") as string | undefined;
  const explicit = ids(pick("tagged_networkconf_ids"));
  if (mgmt === "block_all") {
    return { ...base, native, taggedMode: "none", tagged: [], excluded: [] };
  }
  if (mgmt === "custom") {
    const skip = ids(pick("excluded_networkconf_ids"));
    return {
      ...base,
      native,
      taggedMode: "custom",
      tagged: taggable(native?.networkId, skip),
      excluded: skip.map((id) => net(id)!),
    };
  }
  if (mgmt === undefined && explicit.length > 0) {
    return {
      ...base,
      native,
      taggedMode: "custom",
      tagged: explicit.map((id) => net(id)!).sort((a, b) =>
        a.vlanId - b.vlanId
      ),
      excluded: [],
    };
  }
  return {
    ...base,
    native,
    taggedMode: "all",
    tagged: taggable(native?.networkId),
    excluded: [],
  };
}

/**
 * Every port of every device that has a port table (switches, and gateways
 * with switch ports), with its VLANs, its wired clients and LLDP neighbours.
 */
export function mapSwitchPorts(
  devices: Obj[],
  portconfs: Obj[],
  networkconfs: Obj[],
  clients: Obj[],
): z.infer<typeof SwitchPortSchema>[] {
  const nets = mapClassicNetworks(networkconfs);
  const profiles: Record<string, Obj> = {};
  for (const p of portconfs) profiles[p._id as string] = p;
  const out: z.infer<typeof SwitchPortSchema>[] = [];
  for (const d of devices) {
    const table = d.port_table;
    if (!Array.isArray(table) || table.length === 0) continue;
    const mac = d.mac as string;
    const overrides =
      (Array.isArray(d.port_overrides) ? d.port_overrides : []) as Obj[];
    const lldp = (Array.isArray(d.lldp_table) ? d.lldp_table : []) as Obj[];
    for (const p of table as Obj[]) {
      const idx = p.port_idx as number;
      const vlans = resolvePortVlans(
        p,
        overrides.find((o) => o.port_idx === idx),
        profiles,
        nets,
      );
      out.push({
        deviceName: (d.name as string | undefined) ?? mac,
        deviceMac: mac,
        deviceModel: d.model as string | undefined,
        portIdx: idx,
        portName: p.name as string | undefined,
        up: p.up === true,
        speedMbps: typeof p.speed === "number" ? p.speed : undefined,
        media: p.media as string | undefined,
        isUplink: p.is_uplink === true,
        ...vlans,
        clients: clients
          .filter((c) => c.sw_mac === mac && c.sw_port === idx)
          .map((c) => ({
            name: (c.name ?? c.hostname) as string | undefined,
            mac: c.mac as string,
            ip: c.ip as string | undefined,
          })),
        lldpNeighbors: lldp
          .filter((l) => l.local_port_idx === idx)
          .map((l) => ({
            chassisId: l.chassis_id as string,
            portId: l.port_id as string | undefined,
          })),
      });
    }
  }
  return out;
}

// ── devices (integration API + classic controller API) ───────────────────────

const STP_BLOCKED_STATES = new Set(["blocking", "discarding", "broken"]);

const normMac = (m: unknown) =>
  typeof m === "string" ? m.toLowerCase() : undefined;

/**
 * Join adopted devices from the integration API (state, firmware) with the
 * classic stat/device list (last seen, uptime, offered upgrade, uplink and
 * per-port STP state), matched by MAC. A device found in only one list is
 * still reported, with what that list knows.
 */
export function mapDevices(
  integration: Obj[],
  classic: Obj[],
): z.infer<typeof DeviceSchema>[] {
  const classicByMac = new Map<string, Obj>();
  for (const d of classic) {
    const mac = normMac(d.mac);
    if (mac) classicByMac.set(mac, d);
  }
  const nameByMac = new Map<string, string>();
  for (const d of [...classic, ...integration]) {
    const mac = normMac(d.mac ?? d.macAddress);
    const name = d.name as string | undefined;
    if (mac && name) nameByMac.set(mac, name);
  }

  const out: z.infer<typeof DeviceSchema>[] = [];
  const seen = new Set<string>();
  const build = (i: Obj | undefined, c: Obj | undefined) => {
    const mac = (normMac(i?.macAddress) ?? normMac(c?.mac)) as string;
    seen.add(mac);
    const table = (Array.isArray(c?.port_table) ? c.port_table : []) as Obj[];
    const ports = table.map((p) => ({
      portIdx: p.port_idx as number,
      portName: p.name as string | undefined,
      up: p.up === true,
      speedMbps: typeof p.speed === "number" ? p.speed : undefined,
      stpState: typeof p.stp_state === "string" ? p.stp_state : undefined,
      stpPathCost: typeof p.stp_pathcost === "number"
        ? p.stp_pathcost
        : undefined,
    }));
    const up = c?.uplink as Obj | undefined;
    const upMac = normMac(up?.uplink_mac);
    const lastSeen = typeof c?.last_seen === "number"
      ? new Date(c.last_seen * 1000).toISOString()
      : undefined;
    const current = (i?.firmwareVersion ?? c?.version) as string | undefined;
    const offered = c?.upgrade_to_firmware;
    out.push({
      id: i?.id as string | undefined,
      name: (i?.name ?? c?.name ?? mac) as string,
      mac,
      model: (i?.model ?? c?.model) as string | undefined,
      ipAddress: (i?.ipAddress ?? c?.ip) as string | undefined,
      state: i?.state as string | undefined,
      firmwareVersion: current,
      firmwareUpdatable: typeof i?.firmwareUpdatable === "boolean"
        ? i.firmwareUpdatable
        : typeof c?.upgradable === "boolean"
        ? c.upgradable
        : undefined,
      upgradeToFirmware:
        typeof offered === "string" && offered !== "" && offered !== current
          ? offered
          : undefined,
      lastSeen,
      uptimeSeconds: typeof c?.uptime === "number" ? c.uptime : undefined,
      uplink: upMac
        ? {
          deviceMac: upMac,
          deviceName: nameByMac.get(upMac),
          port: typeof up?.uplink_remote_port === "number"
            ? up.uplink_remote_port
            : undefined,
        }
        : undefined,
      stpBlockedPorts: ports
        .filter((p) => p.stpState && STP_BLOCKED_STATES.has(p.stpState))
        .map((p) => p.portIdx),
      ports,
    });
  };

  for (const i of integration) {
    build(i, classicByMac.get(normMac(i.macAddress) ?? ""));
  }
  for (const c of classic) {
    const mac = normMac(c.mac);
    if (mac && !seen.has(mac)) build(undefined, c);
  }
  return out;
}

/** Classic API base for a target: the integration base with /api in its place. */
export function classicBase(integrationBase: string): string {
  return integrationBase.replace(/\/integration$/, "/api");
}

/** GET a classic API list ({meta: {rc}, data: [...]}) and return its data. */
async function classicList(
  url: string,
  apiKey: string,
  caCert: string | undefined,
): Promise<Obj[]> {
  const r = await apiGet(url, apiKey, caCert);
  const rc = (r.meta as Obj | undefined)?.rc;
  if (rc !== "ok") {
    throw new Error(
      `GET ${url} returned rc=${String(rc)}: ${
        String((r.meta as Obj | undefined)?.msg ?? "")
      }`,
    );
  }
  return Array.isArray(r.data) ? r.data as Obj[] : [];
}

// ── DNS policies ─────────────────────────────────────────────────────────────

const num = (v: unknown) => (typeof v === "number" ? v : undefined);
const str = (v: unknown) => (typeof v === "string" ? v : undefined);

/** The value a DNS policy points to, as one string, per its type. */
function dnsValue(p: Obj): string {
  switch (p.type) {
    case "A_RECORD":
      return str(p.ipv4Address) ?? "";
    case "AAAA_RECORD":
      return str(p.ipv6Address) ?? "";
    case "CNAME_RECORD":
      return str(p.targetDomain) ?? "";
    case "MX_RECORD":
      return str(p.mailServerDomain) ?? "";
    case "TXT_RECORD":
      return str(p.text) ?? "";
    case "SRV_RECORD": {
      const svc = [str(p.service), str(p.protocol)].filter(Boolean).join(".");
      const port = num(p.port);
      const target = `${str(p.serverDomain) ?? ""}${
        port !== undefined ? `:${port}` : ""
      }`;
      return svc ? `${svc} ${target}` : target;
    }
    case "FORWARD_DOMAIN":
      return str(p.ipAddress) ?? "";
    default:
      return "";
  }
}

/**
 * DNS policies from the integration API, one row per policy, with the
 * type-specific target folded into `value`. Sorted by domain, then type.
 */
export function mapDnsRecords(
  raw: Obj[],
): z.infer<typeof DnsRecordSchema>[] {
  return raw
    .filter((p) => typeof p.id === "string")
    .map((p) => ({
      id: p.id as string,
      type: str(p.type) ?? "UNKNOWN",
      domain: str(p.domain) ?? "",
      value: dnsValue(p),
      ttlSeconds: num(p.ttlSeconds),
      priority: num(p.priority),
      weight: num(p.weight),
      enabled: p.enabled === true,
      origin: str((p.metadata as Obj | undefined)?.origin),
    }))
    .sort((a, b) =>
      a.domain.localeCompare(b.domain) || a.type.localeCompare(b.type) ||
      a.value.localeCompare(b.value)
    );
}

/** A console to scan: its proxy base URL plus identity for labelling output. */
interface Target {
  base: string;
  target: string;
  consoleId?: string;
  consoleShortname?: string;
  /** Extra certificate to trust (local mode only). */
  caCert?: string;
}

function proxyBase(consoleId: string): string {
  return `${CLOUD_BASE}/v1/connector/consoles/${consoleId}/proxy/network/integration`;
}

/** Resolve the set of consoles to scan from the configured mode + args. */
async function resolveTargets(g: GlobalArgs): Promise<Target[]> {
  // Validates caCert first, so a bad or misplaced one fails before any call.
  const caCert = resolveCaCert(g);
  if (g.mode === "local") {
    if (!g.host) {
      throw new Error("mode='local' requires 'host' (the console IP/hostname)");
    }
    return [{
      base: `https://${g.host}/proxy/network/integration`,
      target: g.host,
      caCert,
    }];
  }

  // cloud
  if (g.consoleId) {
    return [{
      base: proxyBase(g.consoleId),
      target: g.consoleId,
      consoleId: g.consoleId,
    }];
  }

  // cloud, no consoleId → discover and fan out over every console
  const hostsData = await apiGet(`${CLOUD_BASE}/v1/hosts`, g.apiKey);
  const consoles = ((hostsData.data ?? []) as Array<Record<string, unknown>>)
    .map(mapConsole);
  if (consoles.length === 0) {
    throw new Error("No consoles visible to this cloud API key");
  }
  return consoles.map((c) => ({
    base: proxyBase(c.id),
    target: c.id,
    consoleId: c.id,
    consoleShortname: c.shortname,
  }));
}

/**
 * Resolve exactly one console for a write method, narrowed by consoleId when
 * given. Writes never fan out over consoles by accident.
 */
async function resolveSingleTarget(
  g: GlobalArgs,
  method: string,
  consoleId?: string,
): Promise<Target> {
  let targets = await resolveTargets(g);
  if (consoleId) targets = targets.filter((t) => t.consoleId === consoleId);
  if (targets.length !== 1) {
    throw new Error(
      `${method} needs exactly one target console; resolved ` +
        `${targets.length}. Pass consoleId to disambiguate.`,
    );
  }
  return targets[0];
}

/**
 * Resolve exactly one site on a console for a write method: the given siteId,
 * or the only site when the console has one.
 */
async function resolveSingleSite(
  t: Target,
  apiKey: string,
  siteId?: string,
): Promise<{ siteId: string; siteName: string }> {
  const sites = await fetchAllPages(t.base, "/v1/sites", apiKey, t.caCert);
  const candidates = siteId ? sites.filter((s) => s.id === siteId) : sites;
  if (candidates.length !== 1) {
    throw new Error(
      siteId
        ? `Site ${siteId} not found on ${t.target}`
        : `${t.target} has ${sites.length} sites; pass siteId (one of ` +
          `${sites.map((s) => `${s.name} ${s.id}`).join(", ")})`,
    );
  }
  const id = candidates[0].id as string;
  return { siteId: id, siteName: (candidates[0].name as string) ?? id };
}

/**
 * Data instance name for a site. Uses the bare site name for single-target
 * scans so local and cloud modes converge on the same instance; only appends
 * the console identity as a suffix when fanning out over multiple consoles,
 * where it is needed to keep same-named sites from colliding. Suffix (not
 * prefix) so a site's instances sort together, e.g. "Default", "Default-UDMPRO".
 */
function instanceName(
  t: Target,
  siteName: string,
  disambiguate: boolean,
): string {
  const suffix = disambiguate ? (t.consoleShortname ?? t.consoleId) : undefined;
  const raw = suffix ? `${siteName}-${suffix}` : siteName;
  return raw.replace(/[^A-Za-z0-9._-]/g, "-");
}

// ── model ─────────────────────────────────────────────────────────────────────

interface Ctx {
  globalArgs: GlobalArgs;
  logger: {
    info: (message: string, props?: Record<string, unknown>) => void;
  };
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<{ name: string }>;
}

export const model = {
  type: "@dmc/unifi-networks",
  version: "2026.12.04.1",
  globalArguments: GlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.11.09.1",
      description:
        "Remove verifyTls: the curl -k transport is gone, and a console " +
        "with a self-signed certificate is trusted with caCert instead. " +
        "Adds setNetworkDomain and setDnsRecords.",
      upgradeAttributes: (old: Record<string, unknown>) => {
        const { verifyTls: _verifyTls, ...rest } = old;
        return rest;
      },
    },
    {
      toVersion: "2026.11.12.1",
      description:
        "Adds scanPorts: switch port VLANs from the classic controller API.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.11.22.1",
      description:
        "Adds scanDevices: device state, firmware, last seen, uplink and " +
        "per-port STP state, and scanDns: local DNS records.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.04.1",
      description:
        "Adds setPolicy: create or update one user-defined firewall " +
        "policy by name.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    consoles: {
      description: "UniFi consoles visible to the cloud API key",
      schema: ConsolesSchema,
      lifetime: "infinite",
      garbageCollection: 5,
    },
    siteNetworks: {
      description: "Networks (VLANs) per UniFi site",
      schema: SiteNetworksSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    siteFirewall: {
      description: "Firewall zones and policies per UniFi site",
      schema: SiteFirewallSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    siteClients: {
      description:
        "Connected clients per UniFi site, mapped to VLAN by IP subnet",
      schema: SiteClientsSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    siteWifi: {
      description:
        "WiFi broadcasts (SSIDs) per UniFi site, mapped to VLAN by network",
      schema: SiteWifiSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    siteSwitchPorts: {
      description:
        "Switch ports per UniFi site with their native and tagged VLANs, " +
        "wired clients and LLDP neighbours",
      schema: SiteSwitchPortsSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    siteDevices: {
      description:
        "Adopted UniFi devices per site with state, last-recorded firmware, " +
        "offered upgrade, last seen, uplink and per-port STP state",
      schema: SiteDevicesSchema,
      lifetime: "infinite",
      garbageCollection: 400,
    },
    siteDnsRecords: {
      description:
        "Local DNS records (UniFi DNS policies) per site: A, AAAA, CNAME, " +
        "MX, TXT, SRV and forward domains, with TTL and enabled flag",
      schema: SiteDnsRecordsSchema,
      lifetime: "infinite",
      garbageCollection: 400,
    },
    networkDomainChange: {
      description:
        "Plan or result of a setNetworkDomain run: per network, the current " +
        "and new DHCP domain name and whether it was applied and verified",
      schema: NetworkDomainChangeSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    dnsRecordChange: {
      description:
        "Plan or result of a setDnsRecords run: per record, the current and " +
        "new address and TTL and whether it was applied and verified",
      schema: DnsRecordChangeSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    firewallPolicyChange: {
      description:
        "Plan or result of a setPolicy run: the policy before and as set, " +
        "and whether it was applied and verified",
      schema: FirewallPolicyChangeSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  methods: {
    consoles: {
      description:
        "List UniFi consoles visible to the cloud API key (cloud mode only). " +
        "Use to find a consoleId to pin.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Ctx) => {
        const g = context.globalArgs;
        if (g.mode !== "cloud") {
          throw new Error(
            "The 'consoles' method requires mode='cloud' (console discovery " +
              "is a cloud API feature)",
          );
        }
        context.logger.info("consoles: listing consoles visible to the key");
        const hostsData = await apiGet(`${CLOUD_BASE}/v1/hosts`, g.apiKey);
        const consoles = ((hostsData.data ?? []) as Array<
          Record<string, unknown>
        >).map(mapConsole);

        const handle = await context.writeResource("consoles", "consoles", {
          fetchedAt: new Date().toISOString(),
          consoleCount: consoles.length,
          consoles,
        });
        context.logger.info("consoles: found {count} console(s)", {
          count: consoles.length,
        });
        return { dataHandles: [handle] };
      },
    },

    scan: {
      description:
        "Fetch all networks/VLANs. Local mode scans the configured host; cloud " +
        "mode scans the given consoleId, or every visible console when omitted.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Ctx) => {
        const g = context.globalArgs;
        const targets = await resolveTargets(g);
        context.logger.info("{method}: scanning {count} console(s)", {
          method: "scan",
          count: targets.length,
        });
        const disambiguate = targets.length > 1;
        const dataHandles = [];

        for (const t of targets) {
          const sites = await fetchAllPages(
            t.base,
            "/v1/sites",
            g.apiKey,
            t.caCert,
          );

          for (const site of sites) {
            const siteId = site.id as string;
            const siteName = (site.name as string) ?? siteId;
            const networks = await fetchAllPages(
              t.base,
              `/v1/sites/${siteId}/networks`,
              g.apiKey,
              t.caCert,
            );

            const handle = await context.writeResource(
              "siteNetworks",
              instanceName(t, siteName, disambiguate),
              {
                scannedAt: new Date().toISOString(),
                mode: g.mode,
                target: t.target,
                consoleId: t.consoleId,
                consoleShortname: t.consoleShortname,
                siteId,
                siteName,
                networkCount: networks.length,
                networks: networks.map(mapNetwork),
              },
            );
            dataHandles.push(handle);
          }
        }

        context.logger.info("{method}: wrote {count} site snapshot(s)", {
          method: "scan",
          count: dataHandles.length,
        });
        return { dataHandles };
      },
    },

    scanFirewall: {
      description:
        "Fetch firewall zones and policies per site, joined so policies show " +
        "human-readable source/destination zone names. Same mode/fan-out rules as scan.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Ctx) => {
        const g = context.globalArgs;
        const targets = await resolveTargets(g);
        context.logger.info("{method}: scanning {count} console(s)", {
          method: "scanFirewall",
          count: targets.length,
        });
        const disambiguate = targets.length > 1;
        const dataHandles = [];

        for (const t of targets) {
          const sites = await fetchAllPages(
            t.base,
            "/v1/sites",
            g.apiKey,
            t.caCert,
          );

          for (const site of sites) {
            const siteId = site.id as string;
            const siteName = (site.name as string) ?? siteId;

            const rawZones = await fetchAllPages(
              t.base,
              `/v1/sites/${siteId}/firewall/zones`,
              g.apiKey,
              t.caCert,
            );
            const rawPolicies = await fetchAllPages(
              t.base,
              `/v1/sites/${siteId}/firewall/policies`,
              g.apiKey,
              t.caCert,
            );

            const zones = rawZones.map(mapZone);
            const zoneNames: Record<string, string> = {};
            for (const z_ of zones) zoneNames[z_.id] = z_.name;

            const policies = rawPolicies
              .map((p) => mapPolicy(p, zoneNames))
              .sort((a, b) => a.index - b.index);

            const handle = await context.writeResource(
              "siteFirewall",
              instanceName(t, siteName, disambiguate),
              {
                scannedAt: new Date().toISOString(),
                mode: g.mode,
                target: t.target,
                consoleId: t.consoleId,
                consoleShortname: t.consoleShortname,
                siteId,
                siteName,
                zoneCount: zones.length,
                policyCount: policies.length,
                zones,
                policies,
              },
            );
            dataHandles.push(handle);
          }
        }

        context.logger.info("{method}: wrote {count} site snapshot(s)", {
          method: "scanFirewall",
          count: dataHandles.length,
        });
        return { dataHandles };
      },
    },

    scanWifi: {
      description:
        "Fetch WiFi broadcasts (SSIDs) per site and map each to its VLAN via " +
        "its network reference (SPECIFIC → networkId; NATIVE → default/untagged). " +
        "Same mode/fan-out rules as scan.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Ctx) => {
        const g = context.globalArgs;
        const targets = await resolveTargets(g);
        context.logger.info("{method}: scanning {count} console(s)", {
          method: "scanWifi",
          count: targets.length,
        });
        const disambiguate = targets.length > 1;
        const dataHandles = [];

        for (const t of targets) {
          const sites = await fetchAllPages(
            t.base,
            "/v1/sites",
            g.apiKey,
            t.caCert,
          );

          for (const site of sites) {
            const siteId = site.id as string;
            const siteName = (site.name as string) ?? siteId;

            const networks = await fetchAllPages(
              t.base,
              `/v1/sites/${siteId}/networks`,
              g.apiKey,
              t.caCert,
            );
            const netLookup: NetworkLookup = {};
            let defaultNet:
              | { id: string; name: string; vlanId?: number }
              | undefined;
            for (const n of networks) {
              const entry = {
                name: n.name as string,
                vlanId: n.vlanId as number | undefined,
              };
              netLookup[n.id as string] = entry;
              if (n.default === true) {
                defaultNet = { id: n.id as string, ...entry };
              }
            }

            const rawWifis = await fetchAllPages(
              t.base,
              `/v1/sites/${siteId}/wifi/broadcasts`,
              g.apiKey,
              t.caCert,
            );
            const wifis = rawWifis.map((w) =>
              mapWifi(w, netLookup, defaultNet)
            );

            const handle = await context.writeResource(
              "siteWifi",
              instanceName(t, siteName, disambiguate),
              {
                scannedAt: new Date().toISOString(),
                mode: g.mode,
                target: t.target,
                consoleId: t.consoleId,
                consoleShortname: t.consoleShortname,
                siteId,
                siteName,
                wifiCount: wifis.length,
                wifis,
              },
            );
            dataHandles.push(handle);
          }
        }

        context.logger.info("{method}: wrote {count} site snapshot(s)", {
          method: "scanWifi",
          count: dataHandles.length,
        });
        return { dataHandles };
      },
    },

    scanClients: {
      description:
        "Fetch connected clients per site and map each to its VLAN/network by " +
        "matching the client IP against network subnets (clients carry no " +
        "networkId). Same mode/fan-out rules as scan.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Ctx) => {
        const g = context.globalArgs;
        const targets = await resolveTargets(g);
        context.logger.info("{method}: scanning {count} console(s)", {
          method: "scanClients",
          count: targets.length,
        });
        const disambiguate = targets.length > 1;
        const dataHandles = [];

        for (const t of targets) {
          const sites = await fetchAllPages(
            t.base,
            "/v1/sites",
            g.apiKey,
            t.caCert,
          );

          for (const site of sites) {
            const siteId = site.id as string;
            const siteName = (site.name as string) ?? siteId;

            // Build the subnet table: list networks, then fetch each detail for
            // its IPv4 gateway/prefix (only the detail endpoint exposes subnets).
            const networks = await fetchAllPages(
              t.base,
              `/v1/sites/${siteId}/networks`,
              g.apiKey,
              t.caCert,
            );
            const subnets: Subnet[] = [];
            for (const n of networks) {
              const detail = await apiGet(
                `${t.base}/v1/sites/${siteId}/networks/${n.id}`,
                g.apiKey,
                t.caCert,
              );
              const ipv4 = detail.ipv4Configuration as
                | Record<string, unknown>
                | undefined;
              const hostIp = ipv4?.hostIpAddress as string | undefined;
              const prefix = ipv4?.prefixLength as number | undefined;
              if (hostIp && prefix != null) {
                subnets.push({
                  networkId: n.id as string,
                  networkName: n.name as string,
                  vlanId: n.vlanId as number | undefined,
                  hostIp,
                  prefix,
                });
              }
            }

            const rawClients = await fetchAllPages(
              t.base,
              `/v1/sites/${siteId}/clients`,
              g.apiKey,
              t.caCert,
            );
            const clients = rawClients.map((c) => mapClient(c, subnets));

            // Aggregate counts per network (plus an unmapped bucket)
            const counts = new Map<
              string,
              z.infer<typeof VlanClientCountSchema>
            >();
            let unmapped = 0;
            for (const c of clients) {
              if (!c.networkName) {
                unmapped++;
                continue;
              }
              const key = c.networkName;
              const entry = counts.get(key) ??
                {
                  vlanId: c.vlanId,
                  networkName: c.networkName,
                  clientCount: 0,
                };
              entry.clientCount++;
              counts.set(key, entry);
            }
            const byVlan = [...counts.values()].sort(
              (a, b) => (a.vlanId ?? 0) - (b.vlanId ?? 0),
            );

            const handle = await context.writeResource(
              "siteClients",
              instanceName(t, siteName, disambiguate),
              {
                scannedAt: new Date().toISOString(),
                mode: g.mode,
                target: t.target,
                consoleId: t.consoleId,
                consoleShortname: t.consoleShortname,
                siteId,
                siteName,
                clientCount: clients.length,
                unmappedCount: unmapped,
                byVlan,
                clients,
              },
            );
            dataHandles.push(handle);
          }
        }

        context.logger.info("{method}: wrote {count} site snapshot(s)", {
          method: "scanClients",
          count: dataHandles.length,
        });
        return { dataHandles };
      },
    },

    scanPorts: {
      description:
        "Fetch every switch port per site with its VLANs (native network, " +
        "tagged mode and tagged/excluded networks, resolved from the port " +
        "override, then its port profile, then the port defaults), its wired " +
        "clients and LLDP neighbours. Reads the classic controller API with " +
        "the same key, because the integration API has no port VLANs. Read-" +
        "only. Same mode/fan-out rules as scan.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Ctx) => {
        const g = context.globalArgs;
        const targets = await resolveTargets(g);
        context.logger.info("{method}: scanning {count} console(s)", {
          method: "scanPorts",
          count: targets.length,
        });
        const disambiguate = targets.length > 1;
        const dataHandles = [];

        for (const t of targets) {
          const sites = await fetchAllPages(
            t.base,
            "/v1/sites",
            g.apiKey,
            t.caCert,
          );
          for (const site of sites) {
            const siteId = site.id as string;
            const siteName = (site.name as string) ?? siteId;
            // The classic API names a site by its short name ("default").
            const ref = site.internalReference as string | undefined;
            if (!ref) {
              throw new Error(
                `Site ${siteName} (${siteId}) has no internalReference, so ` +
                  "its classic API path is unknown",
              );
            }
            const api = `${classicBase(t.base)}/s/${encodeURIComponent(ref)}`;
            const [devices, portconfs, networkconfs, clients] = await Promise
              .all([
                classicList(`${api}/stat/device`, g.apiKey, t.caCert),
                classicList(`${api}/rest/portconf`, g.apiKey, t.caCert),
                classicList(`${api}/rest/networkconf`, g.apiKey, t.caCert),
                classicList(`${api}/stat/sta`, g.apiKey, t.caCert),
              ]);
            const ports = mapSwitchPorts(
              devices,
              portconfs,
              networkconfs,
              clients,
            );
            const handle = await context.writeResource(
              "siteSwitchPorts",
              instanceName(t, siteName, disambiguate),
              {
                scannedAt: new Date().toISOString(),
                mode: g.mode,
                target: t.target,
                consoleId: t.consoleId,
                consoleShortname: t.consoleShortname,
                siteId,
                siteName,
                deviceCount: new Set(ports.map((p) => p.deviceMac)).size,
                portCount: ports.length,
                ports,
              },
            );
            dataHandles.push(handle);
          }
        }

        context.logger.info("{method}: wrote {count} site snapshot(s)", {
          method: "scanPorts",
          count: dataHandles.length,
        });
        return { dataHandles };
      },
    },

    scanDevices: {
      description:
        "Fetch every adopted device per site: state, the firmware the " +
        "controller last recorded, any offered upgrade, when it was last " +
        "seen, its uplink, and each port's spanning tree (STP) state, with " +
        "a site summary of devices not online, devices with updates and " +
        "STP-blocked ports. Joins the integration API with the classic " +
        "controller API (same key) by MAC. Read-only. Same mode/fan-out " +
        "rules as scan.",
      arguments: z.object({
        groupBy: z.enum(["none", "model", "state", "uplink"]).default("none")
          .describe(
            "How the @dmc/unifi-device-status report groups its device " +
              "table: none (one table), model, state, or uplink device. " +
              "Does not change the data written.",
          ),
      }),
      execute: async (_args: { groupBy?: string }, context: Ctx) => {
        const g = context.globalArgs;
        const targets = await resolveTargets(g);
        context.logger.info("{method}: scanning {count} console(s)", {
          method: "scanDevices",
          count: targets.length,
        });
        const disambiguate = targets.length > 1;
        const dataHandles = [];

        for (const t of targets) {
          const sites = await fetchAllPages(
            t.base,
            "/v1/sites",
            g.apiKey,
            t.caCert,
          );
          for (const site of sites) {
            const siteId = site.id as string;
            const siteName = (site.name as string) ?? siteId;
            const ref = site.internalReference as string | undefined;
            if (!ref) {
              throw new Error(
                `Site ${siteName} (${siteId}) has no internalReference, so ` +
                  "its classic API path is unknown",
              );
            }
            const api = `${classicBase(t.base)}/s/${encodeURIComponent(ref)}`;
            const [integration, classic] = await Promise.all([
              fetchAllPages(
                t.base,
                `/v1/sites/${siteId}/devices`,
                g.apiKey,
                t.caCert,
              ),
              classicList(`${api}/stat/device`, g.apiKey, t.caCert),
            ]);
            const devices = mapDevices(integration, classic);
            // Its own data name ("devices-<site>"), not the bare site name the
            // other scans share: the version line is the device history, so
            // it must not interleave with other specs or share their (shorter)
            // retention.
            const handle = await context.writeResource(
              "siteDevices",
              `devices-${instanceName(t, siteName, disambiguate)}`,
              {
                scannedAt: new Date().toISOString(),
                mode: g.mode,
                target: t.target,
                consoleId: t.consoleId,
                consoleShortname: t.consoleShortname,
                siteId,
                siteName,
                deviceCount: devices.length,
                notOnline: devices
                  .filter((d) => d.state !== undefined && d.state !== "ONLINE")
                  .map((d) => d.name),
                updatable: devices
                  .filter((d) => d.firmwareUpdatable === true)
                  .map((d) => d.name),
                stpBlocked: devices.flatMap((d) =>
                  d.ports
                    .filter((p) => d.stpBlockedPorts.includes(p.portIdx))
                    .map((p) => ({
                      deviceName: d.name,
                      portIdx: p.portIdx,
                      stpState: p.stpState as string,
                    }))
                ),
                devices,
              },
            );
            dataHandles.push(handle);
          }
        }

        context.logger.info("{method}: wrote {count} site snapshot(s)", {
          method: "scanDevices",
          count: dataHandles.length,
        });
        return { dataHandles };
      },
    },

    scanDns: {
      description:
        "Fetch every local DNS record (UniFi DNS policy) per site: A, AAAA, " +
        "CNAME, MX, TXT, SRV and forward domains, with TTL, enabled flag " +
        "and origin. Names the gateway registers from DHCP leases are not " +
        "DNS policies and are not included. Read-only. Same mode/fan-out " +
        "rules as scan.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Ctx) => {
        const g = context.globalArgs;
        const targets = await resolveTargets(g);
        context.logger.info("{method}: scanning {count} console(s)", {
          method: "scanDns",
          count: targets.length,
        });
        const disambiguate = targets.length > 1;
        const dataHandles = [];

        for (const t of targets) {
          const sites = await fetchAllPages(
            t.base,
            "/v1/sites",
            g.apiKey,
            t.caCert,
          );
          for (const site of sites) {
            const siteId = site.id as string;
            const siteName = (site.name as string) ?? siteId;
            const records = mapDnsRecords(
              await fetchAllPages(
                t.base,
                `/v1/sites/${siteId}/dns/policies`,
                g.apiKey,
                t.caCert,
              ),
            );
            // Its own data name ("dns-<site>"), for the same reason as
            // siteDevices: the version line is the record history.
            const handle = await context.writeResource(
              "siteDnsRecords",
              `dns-${instanceName(t, siteName, disambiguate)}`,
              {
                scannedAt: new Date().toISOString(),
                mode: g.mode,
                target: t.target,
                consoleId: t.consoleId,
                consoleShortname: t.consoleShortname,
                siteId,
                siteName,
                recordCount: records.length,
                disabledCount: records.filter((r) => !r.enabled).length,
                records,
              },
            );
            dataHandles.push(handle);
          }
        }

        context.logger.info("{method}: wrote {count} site snapshot(s)", {
          method: "scanDns",
          count: dataHandles.length,
        });
        return { dataHandles };
      },
    },

    deletePolicy: {
      description:
        "Delete a single user-defined firewall policy by ID. Verifies the " +
        "policy exists and is USER_DEFINED before deleting (refuses derived/" +
        "system rules); UniFi removes the auto-generated Return companion. " +
        "Resolves to exactly one console — pass consoleId to disambiguate.",
      arguments: z.object({
        siteId: z.string().describe("Site ID containing the policy"),
        policyId: z.string().describe("Firewall policy ID to delete"),
        consoleId: z.string().optional().describe(
          "Console to target when the key sees more than one",
        ),
      }),
      execute: async (
        args: { siteId: string; policyId: string; consoleId?: string },
        context: Ctx,
      ) => {
        const g = context.globalArgs;
        const t = await resolveSingleTarget(g, "deletePolicy", args.consoleId);
        const policyUrl =
          `${t.base}/v1/sites/${args.siteId}/firewall/policies/${args.policyId}`;

        // Verify before destroying (rule #5): must exist and be user-defined
        const policy = await apiGet(policyUrl, g.apiKey, t.caCert);
        const origin = (policy.metadata as Obj)?.origin;
        if (origin !== "USER_DEFINED") {
          throw new Error(
            `Refusing to delete policy ${args.policyId} ("${policy.name}"): ` +
              `origin is ${origin}, only USER_DEFINED policies are deletable`,
          );
        }

        context.logger.info("deletePolicy: deleting {policyId} ({name})", {
          policyId: args.policyId,
          name: policy.name,
        });
        await apiDelete(policyUrl, g.apiKey, t.caCert);
        context.logger.info("deletePolicy: deleted {policyId}", {
          policyId: args.policyId,
        });
        return { dataHandles: [] };
      },
    },

    setNetworkDomain: {
      description:
        "Set the DHCP domain name (UniFi 'Domain Name') on the named networks " +
        "of one site in a single run. Fails closed: unknown or ambiguous " +
        "names, an invalid domain, or a network without a gateway DHCP " +
        "server stop the run before any change. dryRun defaults to true and " +
        "only records each current and new value. A live run sends the full " +
        "current network with only domainName changed, then re-reads each " +
        "network and fails if anything else changed.",
      arguments: z.object({
        domain: z.string().describe(
          "Domain name to set, e.g. lan.example (stored lowercase)",
        ),
        networks: z.array(z.string()).min(1).describe(
          "Network names to change (exact match, case-insensitive)",
        ),
        dryRun: z.boolean().default(true).describe(
          "true (default): change nothing, record the plan. false: apply it.",
        ),
        siteId: z.string().optional().describe(
          "Site to change; required when the console has more than one site",
        ),
        consoleId: z.string().optional().describe(
          "Console to target when the key sees more than one",
        ),
      }),
      execute: async (
        args: {
          domain: string;
          networks: string[];
          dryRun?: boolean;
          siteId?: string;
          consoleId?: string;
        },
        context: Ctx,
      ) => {
        const g = context.globalArgs;
        // Anything but an explicit false is a dry run.
        const dryRun = args.dryRun !== false;
        const domain = args.domain.trim().toLowerCase();
        if (!isValidDomainName(domain)) {
          throw new Error(`"${args.domain}" is not a valid DNS domain name`);
        }

        const t = await resolveSingleTarget(
          g,
          "setNetworkDomain",
          args.consoleId,
        );

        const { siteId, siteName } = await resolveSingleSite(
          t,
          g.apiKey,
          args.siteId,
        );
        const netBase = `${t.base}/v1/sites/${siteId}/networks`;

        // Resolve and plan every network before any write, so a bad name or
        // an unsupported network changes nothing.
        const listed = await fetchAllPages(
          t.base,
          `/v1/sites/${siteId}/networks`,
          g.apiKey,
          t.caCert,
        );
        const selected = selectNetworksByName(
          listed.map((n) => ({ id: n.id as string, name: n.name as string })),
          args.networks,
        );
        const planned: Array<{ before: Obj; plan: NetworkDomainPlan }> = [];
        for (const n of selected) {
          const before = await apiGet(
            `${netBase}/${n.id}`,
            g.apiKey,
            t.caCert,
          );
          planned.push({ before, plan: planNetworkDomain(before, domain) });
        }

        const results: Array<z.infer<typeof NetworkDomainResultSchema>> =
          planned.map(({ plan }) => ({
            networkId: plan.networkId,
            networkName: plan.networkName,
            vlanId: plan.vlanId,
            currentDomain: plan.currentDomain,
            newDomain: plan.newDomain,
            action: plan.action,
            applied: false,
          }));

        const record = () =>
          context.writeResource(
            "networkDomainChange",
            instanceName(t, siteName, false),
            {
              ranAt: new Date().toISOString(),
              mode: g.mode,
              target: t.target,
              consoleId: t.consoleId,
              consoleShortname: t.consoleShortname,
              siteId,
              siteName,
              domain,
              dryRun,
              changeCount: results.filter((r) => r.action === "change").length,
              networks: results,
            },
          );

        context.logger.info(
          "setNetworkDomain: {changes} of {count} network(s) on site " +
            "{siteName} need domain {domain} (dryRun {dryRun})",
          {
            changes: results.filter((r) => r.action === "change").length,
            count: results.length,
            siteName,
            domain,
            dryRun,
          },
        );

        if (!dryRun) {
          for (const [i, { before, plan }] of planned.entries()) {
            if (plan.action === "unchanged") continue;
            const url = `${netBase}/${plan.networkId}`;
            context.logger.info(
              "setNetworkDomain: setting {network} from {current} to {domain}",
              {
                network: plan.networkName,
                current: plan.currentDomain || "(none)",
                domain,
              },
            );
            let after: Obj;
            try {
              await apiPut(url, g.apiKey, plan.body, t.caCert);
              results[i].applied = true;
              after = await apiGet(url, g.apiKey, t.caCert);
            } catch (e) {
              // Record which networks were already changed before failing.
              await record();
              throw e;
            }
            const stray = diffPaths(
              before,
              after,
              new Set([DOMAIN_NAME_PATH]),
            );
            const got = ((after.ipv4Configuration as Obj | undefined)
              ?.dhcpConfiguration as Obj | undefined)?.domainName;
            results[i].verified = stray.length === 0 && got === domain;
            if (!results[i].verified) {
              await record();
              throw new Error(
                `Network "${plan.networkName}" updated but verification ` +
                  `failed: domainName is ${got ?? "unset"}, other changed ` +
                  `fields: ${stray.join(", ") || "none"}. Stopped before ` +
                  `the remaining networks.`,
              );
            }
          }
        }

        const handle = await record();
        context.logger.info(
          "setNetworkDomain: done, {applied} network(s) changed and verified",
          { applied: results.filter((r) => r.applied).length },
        );
        return { dataHandles: [handle] };
      },
    },

    setDnsRecords: {
      description:
        "Create or update local DNS A records (UniFi DNS policies) on one " +
        "site in a single run, e.g. names for hosts with static addresses. " +
        "Fails closed: an invalid name or address, a repeated name, a name " +
        "with a CNAME or forward-domain policy, or a name with more than one " +
        "A record stops the run before any change. dryRun defaults to true " +
        "and only records each current and new value. A live run creates " +
        "missing records, updates differing ones in place (full body, only " +
        "address, TTL and enabled changed), then re-reads all DNS policies " +
        "and fails unless each name has exactly the requested A record.",
      arguments: z.object({
        records: z.array(z.object({
          name: z.string().describe(
            "Fully qualified name, e.g. host1.lan.example",
          ),
          ipv4Address: z.string().describe("IPv4 address, e.g. 192.0.2.50"),
        })).min(1).describe("A records to set"),
        ttlSeconds: z.number().int().min(0).max(86400).default(3600).describe(
          "TTL for every record in this run (default 3600)",
        ),
        dryRun: z.boolean().default(true).describe(
          "true (default): change nothing, record the plan. false: apply it.",
        ),
        siteId: z.string().optional().describe(
          "Site to change; required when the console has more than one site",
        ),
        consoleId: z.string().optional().describe(
          "Console to target when the key sees more than one",
        ),
      }),
      execute: async (
        args: {
          records: DnsRecordRequest[];
          ttlSeconds?: number;
          dryRun?: boolean;
          siteId?: string;
          consoleId?: string;
        },
        context: Ctx,
      ) => {
        const g = context.globalArgs;
        // Anything but an explicit false is a dry run.
        const dryRun = args.dryRun !== false;
        const ttl = args.ttlSeconds ?? 3600;

        const t = await resolveSingleTarget(g, "setDnsRecords", args.consoleId);
        const { siteId, siteName } = await resolveSingleSite(
          t,
          g.apiKey,
          args.siteId,
        );
        const dnsPath = `/v1/sites/${siteId}/dns/policies`;

        // Plan every record before any write.
        const existing = await fetchAllPages(
          t.base,
          dnsPath,
          g.apiKey,
          t.caCert,
        );
        const plans = planDnsARecords(existing, args.records, ttl);

        const results: Array<z.infer<typeof DnsRecordResultSchema>> = plans
          .map((p) => ({
            name: p.name,
            ipv4Address: p.ipv4Address,
            ttlSeconds: p.ttlSeconds,
            action: p.action,
            policyId: p.policyId,
            currentIpv4Address: p.currentIpv4Address,
            currentTtlSeconds: p.currentTtlSeconds,
            currentEnabled: p.currentEnabled,
            applied: false,
          }));

        const record = () =>
          context.writeResource(
            "dnsRecordChange",
            instanceName(t, siteName, false),
            {
              ranAt: new Date().toISOString(),
              mode: g.mode,
              target: t.target,
              consoleId: t.consoleId,
              consoleShortname: t.consoleShortname,
              siteId,
              siteName,
              dryRun,
              changeCount: results.filter((r) => r.action !== "unchanged")
                .length,
              records: results,
            },
          );

        context.logger.info(
          "setDnsRecords: {changes} of {count} record(s) on site {siteName} " +
            "need a change (dryRun {dryRun})",
          {
            changes: results.filter((r) => r.action !== "unchanged").length,
            count: results.length,
            siteName,
            dryRun,
          },
        );

        if (!dryRun && results.some((r) => r.action !== "unchanged")) {
          let after: Obj[];
          try {
            for (const [i, p] of plans.entries()) {
              if (p.action !== "unchanged") {
                context.logger.info("setDnsRecords: {action} {name} -> {ip}", {
                  action: p.action,
                  name: p.name,
                  ip: p.ipv4Address,
                });
              }
              if (p.action === "create") {
                const created = await apiPost(
                  `${t.base}${dnsPath}`,
                  g.apiKey,
                  p.body,
                  t.caCert,
                );
                results[i].policyId = created.id as string | undefined;
                results[i].applied = true;
              } else if (p.action === "update") {
                await apiPut(
                  `${t.base}${dnsPath}/${p.policyId}`,
                  g.apiKey,
                  p.body,
                  t.caCert,
                );
                results[i].applied = true;
              }
            }
            // Verify all records with one re-read of the site's DNS policies.
            after = await fetchAllPages(t.base, dnsPath, g.apiKey, t.caCert);
          } catch (e) {
            // Record which records were already written before failing.
            await record();
            throw e;
          }

          const failures: string[] = [];
          for (const [i, p] of plans.entries()) {
            const found = after.filter((x) =>
              x.type === "A_RECORD" &&
              String(x.domain ?? "").toLowerCase() === p.name
            );
            const one = found.length === 1 ? found[0] : undefined;
            const stray = one && p.before
              ? diffPaths(
                p.before,
                one,
                new Set(["ipv4Address", "ttlSeconds", "enabled"]),
              )
              : [];
            const ok = one !== undefined &&
              one.ipv4Address === p.ipv4Address &&
              one.ttlSeconds === p.ttlSeconds && one.enabled === true &&
              stray.length === 0;
            if (one) results[i].policyId = one.id as string;
            if (p.action === "unchanged" && ok) continue;
            results[i].verified = ok;
            if (!ok) {
              failures.push(
                `${p.name}: found ` +
                  (found.length === 1
                    ? `${one?.ipv4Address} ttl ${one?.ttlSeconds} enabled ${one?.enabled}`
                    : `${found.length} A records`) +
                  (stray.length
                    ? `, other changed fields: ${stray.join(", ")}`
                    : ""),
              );
            }
          }
          if (failures.length > 0) {
            await record();
            throw new Error(
              `DNS records written but verification failed: ` +
                failures.join("; "),
            );
          }
        }

        const handle = await record();
        context.logger.info(
          "setDnsRecords: done, {applied} record(s) written and verified",
          { applied: results.filter((r) => r.applied).length },
        );
        return { dataHandles: [handle] };
      },
    },

    setPolicy: {
      description:
        "Create or update one user-defined firewall policy, found by name, " +
        "on one site: zones by name, action, optional source and " +
        "destination IPv4 addresses or subnets, protocol and destination " +
        "ports. Fails closed: an unknown zone, a bad address or port, ports " +
        "without tcp/udp, or a name held by a system-defined policy or by " +
        "more than one policy stops the run before any change. dryRun " +
        "defaults to true and only records the current and desired policy. " +
        "A live run creates the policy, or updates it in place (full body; " +
        "only the managed fields change, schedule and connection states are " +
        "kept), then re-reads the site's policies and fails unless exactly " +
        "one has the name and it matches.",
      arguments: z.object({
        name: z.string().min(1).describe(
          "Policy name; the key that finds the policy to update",
        ),
        sourceZone: z.string().describe("Source zone name, e.g. Servers"),
        destinationZone: z.string().describe(
          "Destination zone name, e.g. Internal",
        ),
        action: z.enum(["ALLOW", "BLOCK", "REJECT"]).default("ALLOW"),
        allowReturnTraffic: z.boolean().optional().describe(
          "ALLOW only. Omitted: keep the current value, or true on create",
        ),
        sourceIps: z.array(z.string()).optional().describe(
          "Source IPv4 addresses or subnets; omitted matches the whole zone",
        ),
        destinationIps: z.array(z.string()).optional().describe(
          "Destination IPv4 addresses or subnets; omitted matches the " +
            "whole zone",
        ),
        protocol: z.enum(["all", "tcp", "udp", "tcp_udp"]).default("all"),
        destinationPorts: z.array(z.union([z.number().int(), z.string()]))
          .optional().describe(
            'Destination ports or ranges, e.g. [8883, "990-991"]; needs ' +
              "protocol tcp, udp or tcp_udp",
          ),
        ipVersion: z.enum(["IPV4", "IPV6", "IPV4_AND_IPV6"]).optional()
          .describe(
            "Omitted: keep the current value, or IPV4_AND_IPV6 on create",
          ),
        enabled: z.boolean().default(true),
        loggingEnabled: z.boolean().default(false),
        description: z.string().optional().describe(
          "Omitted: keep the current description",
        ),
        dryRun: z.boolean().default(true).describe(
          "true (default): change nothing, record the plan. false: apply it.",
        ),
        siteId: z.string().optional().describe(
          "Site to change; required when the console has more than one site",
        ),
        consoleId: z.string().optional().describe(
          "Console to target when the key sees more than one",
        ),
      }),
      execute: async (
        args: Partial<FirewallPolicyRequest> & {
          name: string;
          sourceZone: string;
          destinationZone: string;
          dryRun?: boolean;
          siteId?: string;
          consoleId?: string;
        },
        context: Ctx,
      ) => {
        const g = context.globalArgs;
        // Anything but an explicit false is a dry run.
        const dryRun = args.dryRun !== false;

        const t = await resolveSingleTarget(g, "setPolicy", args.consoleId);
        const { siteId, siteName } = await resolveSingleSite(
          t,
          g.apiKey,
          args.siteId,
        );
        const polPath = `/v1/sites/${siteId}/firewall/policies`;

        // Plan before any write.
        const zones = (await fetchAllPages(
          t.base,
          `/v1/sites/${siteId}/firewall/zones`,
          g.apiKey,
          t.caCert,
        )).map(mapZone);
        const zoneNames = Object.fromEntries(
          zones.map((z_) => [z_.id, z_.name]),
        );
        const existing = await fetchAllPages(
          t.base,
          polPath,
          g.apiKey,
          t.caCert,
        );
        const plan = planFirewallPolicy(existing, zones, {
          name: args.name,
          sourceZone: args.sourceZone,
          destinationZone: args.destinationZone,
          action: args.action ?? "ALLOW",
          allowReturnTraffic: args.allowReturnTraffic,
          sourceIps: args.sourceIps,
          destinationIps: args.destinationIps,
          protocol: args.protocol ?? "all",
          destinationPorts: args.destinationPorts,
          ipVersion: args.ipVersion,
          enabled: args.enabled ?? true,
          loggingEnabled: args.loggingEnabled ?? false,
          description: args.description,
        });

        const result = {
          policyId: plan.policyId,
          applied: false,
          verified: undefined as boolean | undefined,
        };
        const record = () =>
          context.writeResource(
            "firewallPolicyChange",
            instanceName(t, siteName, false),
            {
              ranAt: new Date().toISOString(),
              mode: g.mode,
              target: t.target,
              consoleId: t.consoleId,
              consoleShortname: t.consoleShortname,
              siteId,
              siteName,
              dryRun,
              name: plan.name,
              action: plan.action,
              policyId: result.policyId,
              current: plan.before
                ? mapPolicy(plan.before, zoneNames)
                : undefined,
              desired: mapPolicy(
                {
                  ...plan.body,
                  id: result.policyId,
                  index: plan.before?.index,
                },
                zoneNames,
              ),
              applied: result.applied,
              verified: result.verified,
            },
          );

        context.logger.info(
          "setPolicy: {action} policy {name} on site {siteName} (dryRun {dryRun})",
          { action: plan.action, name: plan.name, siteName, dryRun },
        );

        if (!dryRun && plan.action !== "unchanged") {
          let after: Obj[];
          try {
            if (plan.action === "create") {
              const created = await apiPost(
                `${t.base}${polPath}`,
                g.apiKey,
                plan.body,
                t.caCert,
              );
              result.policyId = created.id as string | undefined;
            } else {
              await apiPut(
                `${t.base}${polPath}/${plan.policyId}`,
                g.apiKey,
                plan.body,
                t.caCert,
              );
            }
            result.applied = true;
            after = await fetchAllPages(t.base, polPath, g.apiKey, t.caCert);
          } catch (e) {
            // Record whether the write was sent before failing.
            await record();
            throw e;
          }

          const found = after.filter((p) =>
            String(p.name ?? "").trim().toLowerCase() ===
              plan.name.toLowerCase()
          );
          const one = found.length === 1 ? found[0] : undefined;
          if (one) result.policyId = one.id as string;
          const mismatch = one
            ? diffPaths(
              comparablePolicy(plan.body, zoneNames),
              comparablePolicy(one, zoneNames),
            )
            : [];
          const stray = one && plan.before
            ? diffPaths(
              plan.before,
              one,
              new Set([...FIREWALL_POLICY_MANAGED_FIELDS, "index"]),
            )
            : [];
          result.verified = one !== undefined && mismatch.length === 0 &&
            stray.length === 0;
          if (!result.verified) {
            await record();
            throw new Error(
              `Policy "${plan.name}" written but verification failed: ` +
                (one
                  ? `differs in ${
                    mismatch.join(", ") || "nothing"
                  }; other changed fields: ${stray.join(", ") || "none"}`
                  : `found ${found.length} policies with this name`),
            );
          }
        }

        const handle = await record();
        context.logger.info(
          "setPolicy: done, policy {name} {state}",
          {
            name: plan.name,
            state: result.applied
              ? "written and verified"
              : dryRun
              ? "planned"
              : "already matches",
          },
        );
        return { dataHandles: [handle] };
      },
    },
  },
  checks: {
    "console-reachable": {
      description:
        "Confirm the target console is reachable and the API key authenticates " +
        "before a destructive change. Labelled 'live' (makes an API call) so it " +
        "can be skipped with --skip-check-label live.",
      labels: ["live"],
      appliesTo: [
        "deletePolicy",
        "setNetworkDomain",
        "setDnsRecords",
        "setPolicy",
      ],
      // Checks receive globalArgs but not the per-call method arguments, so this
      // verifies connectivity/auth to the resolved target(s); the policy-specific
      // USER_DEFINED guard stays inline in deletePolicy where policyId is known.
      execute: async (context: { globalArgs: GlobalArgs }) => {
        const g = context.globalArgs;
        try {
          const targets = await resolveTargets(g);
          const t = targets[0];
          await apiGet(`${t.base}/v1/info`, g.apiKey, t.caCert);
          return { pass: true };
        } catch (e) {
          return {
            pass: false,
            errors: [
              `Console not reachable or API key rejected: ${
                e instanceof Error ? e.message : String(e)
              }`,
            ],
          };
        }
      },
    },
  },
};
