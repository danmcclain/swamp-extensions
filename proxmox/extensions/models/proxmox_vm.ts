/**
 * `@dmc/proxmox/vm` — QEMU VM (and LXC) lifecycle against the Proxmox VE API
 * with API-token auth: lookup, create, clone, convertToTemplate, start, stop,
 * delete, boot order, config, fleet sync, plus every `proxmox_vm_extras.ts` method
 * (createFromImage, snapshots, disk/node migration, LXC control).
 *
 * Replaces `@keeb/proxmox/vm`. The base methods are adapted from
 * @keeb/proxmox (MIT, Copyright (c) 2026 keeb; full notice in
 * `lib/proxmox.ts`); `spiceConnect` is not carried over.
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  createMethodLogger,
  dropRemovedAuthArgs,
  getVmIpWithRetry,
  httpStatus,
  NoAnswerError,
  nodePath,
  POOL_NAME_RE,
  ProxmoxConnectionArgs,
  pveCall,
  resolveAuth,
  tlsOptions,
  validateConnection,
  waitForTask,
} from "./lib/proxmox.ts";
import {
  vmExtraChecks,
  type VmExtraContext,
  vmExtraExecute,
} from "./proxmox_vm_extras.ts";

type VmGlobalArgs = z.infer<typeof ProxmoxConnectionArgs>;
type PveAuth = Awaited<ReturnType<typeof resolveAuth>>;

/** The part of swamp's method context these methods use. */
interface Ctx {
  globalArgs: VmGlobalArgs;
  logger?: unknown;
  writeResource: (
    spec: string,
    name: string,
    data: unknown,
  ) => Promise<{ name: string }>;
  readResource?: (name: string) => Promise<Record<string, unknown> | null>;
  /** Aborted when the run is cancelled. */
  signal?: AbortSignal;
}

const VmNameArg = z.string().describe("VM name to manage");

const LookupArgs = z.object({ vmName: VmNameArg });

const StartArgs = z.object({
  vmName: VmNameArg,
  waitSeconds: z.number().min(0).default(120).describe(
    "Max seconds to wait for VM IP",
  ),
  pollInterval: z.number().positive().default(5).describe(
    "Seconds between IP poll attempts",
  ),
  requireIp: z.boolean().default(true).describe(
    "Fail if the guest agent does not report an IP. Set false for VMs with no agent (e.g. booting an installer ISO).",
  ),
});

const StopArgs = z.object({ vmName: VmNameArg });

const ShutdownArgs = z.object({
  vmName: VmNameArg,
  timeoutSeconds: z.number().int().min(10).max(3600).default(300).describe(
    "Seconds Proxmox waits for the guest to power off. When it is still running after that, the method fails; it never forces a stop (stop does that)",
  ),
});

const DeleteArgs = z.object({
  vmName: VmNameArg,
  waitForClonesSeconds: z.number().int().min(0).max(3600).default(0).describe(
    "For a template: when Proxmox refuses the delete because a linked clone still exists, try again for up to this many seconds (default 0: fail at once). It never deletes a clone. The run holds this definition's lock while it waits, so delete the clones through another definition",
  ),
});

/** Seconds between two delete attempts while a linked clone exists. An object,
 *  so the tests can make it shorter. */
export const cloneWait = { pollSeconds: 10 };

/**
 * True for the exit status of a delete that Proxmox refused because a linked
 * clone still uses the template's base disk. qemu-server checks this before it
 * removes anything ("base volume '...' is still in use by linked cloned"), and
 * pve-storage says "linked clones", so another attempt is safe.
 */
export function isLinkedCloneRefusal(exitstatus: unknown): boolean {
  return typeof exitstatus === "string" &&
    /base volume .* is still in use by linked clone/.test(exitstatus);
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done);
  });
}

const CreateArgs = z.object({
  vmName: VmNameArg,
  memory: z.number().positive().optional().describe(
    "Memory in MB (default 2048)",
  ),
  cores: z.number().positive().optional().describe("CPU cores (default 2)"),
  sockets: z.number().positive().optional().describe(
    "CPU sockets (default 1)",
  ),
  diskSize: z.number().min(0).optional().describe(
    "Disk size in GB (default 32, 0 for PXE-only)",
  ),
  diskStorage: z.string().optional().describe(
    "Storage pool (default 'local-lvm')",
  ),
  networkBridge: z.string().optional().describe(
    "Network bridge (default 'vmbr0')",
  ),
  osType: z.string().optional().describe("OS type (default 'l26')"),
});

const VM_DNS_NAME_RE = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$/;

const STORAGE_ID_RE = /^[A-Za-z][A-Za-z0-9._-]{0,98}[A-Za-z0-9]$/;

const CloneArgs = z.object({
  source: z.string().describe("Name of the VM or template to clone"),
  vmName: z.string()
    .regex(VM_DNS_NAME_RE, "vmName must be a DNS name (letters, digits, . -)")
    .describe("Name of the new VM"),
  newid: z.number().int().min(100).optional().describe(
    "VM id of the new VM (default: the next free id)",
  ),
  pool: z.string()
    .regex(POOL_NAME_RE, "pool must be one pool name")
    .optional()
    .describe("Pool to put the new VM in"),
  linked: z.boolean().default(true).describe(
    "Linked clone (default): the new disks are copy-on-write on the template's base disks; the source must be a template. False makes a full copy",
  ),
  storage: z.string()
    .regex(STORAGE_ID_RE, "storage must be a Proxmox storage id")
    .optional()
    .describe("Target storage of a full clone (default: the source's)"),
}).refine(
  (a) => !(a.linked && a.storage !== undefined),
  {
    message:
      "storage is only for a full clone: a linked clone stays on the template's storage",
    path: ["storage"],
  },
);

const ConvertToTemplateArgs = z.object({ vmName: VmNameArg });

const SetBootOrderArgs = z.object({
  vmName: VmNameArg,
  boot: z.string().describe("Boot order string (e.g. 'order=scsi0;net0')"),
});

const SetConfigArgs = z.object({
  vmName: VmNameArg,
  config: z.record(z.string(), z.string()).describe(
    "Arbitrary VM config key/values for setConfig method",
  ),
});

const ReadHostKeyArgs = z.object({
  vmName: VmNameArg,
  waitSeconds: z.number().int().min(0).max(600).default(60).describe(
    "Seconds to keep asking while the guest agent cannot read the key yet (it starts before the key is made or labelled)",
  ),
  pollInterval: z.number().int().min(1).max(60).default(5).describe(
    "Seconds between attempts",
  ),
});

/** The one file readHostKey reads. There is no path argument. */
export const HOST_KEY_PATH = "/etc/ssh/ssh_host_ed25519_key.pub";

class NoHostKeyContentError extends Error {}

/** "ssh-ed25519 <base64 key blob>", with an optional comment after it. */
const HOST_KEY_LINE_RE =
  /^ssh-ed25519 (AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]+={0,2})(?: [\x20-\x7e]*)?$/;

/** The SSH wire form of an ed25519 public key: string "ssh-ed25519", string <32 bytes>. */
const ED25519_BLOB_PREFIX = [
  0,
  0,
  0,
  11,
  ...new TextEncoder().encode("ssh-ed25519"),
  0,
  0,
  0,
  32,
];

/**
 * Check what the guest agent read from {@link HOST_KEY_PATH}: exactly one
 * line `ssh-ed25519 <blob>` (an optional comment is dropped), whose blob is
 * an ed25519 public key in SSH wire form. Returns the key without the comment
 * and its OpenSSH SHA256 fingerprint. Throws on anything else, so a caller
 * never pins a key it did not check.
 */
export async function parseHostKey(
  content: string,
): Promise<{ hostKey: string; fingerprint: string }> {
  const text = content.endsWith("\n") ? content.slice(0, -1) : content;
  if (text.includes("\n") || text.includes("\r")) {
    throw new Error(`${HOST_KEY_PATH} must hold exactly one line`);
  }
  const m = HOST_KEY_LINE_RE.exec(text);
  if (!m) {
    throw new Error(
      `${HOST_KEY_PATH} does not hold an ssh-ed25519 public key line`,
    );
  }
  let blob: Uint8Array<ArrayBuffer>;
  try {
    blob = Uint8Array.from(atob(m[1]), (c) => c.charCodeAt(0));
  } catch {
    throw new Error(`${HOST_KEY_PATH}: the key is not valid base64`);
  }
  const prefixOk = blob.length === ED25519_BLOB_PREFIX.length + 32 &&
    ED25519_BLOB_PREFIX.every((b, i) => blob[i] === b);
  if (!prefixOk) {
    throw new Error(`${HOST_KEY_PATH}: the key is not an ed25519 public key`);
  }
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", blob),
  );
  const fingerprint = "SHA256:" +
    btoa(String.fromCharCode(...digest)).replace(/=+$/, "");
  return { hostKey: `ssh-ed25519 ${m[1]}`, fingerprint };
}

/**
 * A context whose writeResource keeps the pool that the prior `vm` resource
 * of the same name and vmid recorded (clone or createFromImage set it), so
 * the latest data still names the pool after start, shutdown, setConfig or
 * convertToTemplate. A deleted VM and a VM with another vmid get no pool.
 * Used by lookup, start, stop, shutdown, setBootOrder, setConfig,
 * convertToTemplate and sync.
 */
export function keepPool<C extends Ctx>(context: C): C {
  const read = context.readResource;
  if (!read) return context;
  return {
    ...context,
    writeResource: async (spec: string, name: string, data: unknown) => {
      const d = data as Record<string, unknown> | null;
      if (
        spec === "vm" && d && typeof d.vmid === "number" &&
        d.pool === undefined && d.status !== "deleted"
      ) {
        // The pool is a record only: a failed read keeps the write, without
        // it, rather than fail a method whose Proxmox call already ran.
        const prior = await read(name).catch(() => null);
        if (
          prior && prior.vmid === d.vmid && typeof prior.pool === "string" &&
          POOL_NAME_RE.test(prior.pool)
        ) {
          return context.writeResource(spec, name, { ...d, pool: prior.pool });
        }
      }
      return context.writeResource(spec, name, data);
    },
  };
}

const HostKeyDataSchema = z.object({
  vmid: z.number(),
  vmName: z.string(),
  path: z.string().describe("The file the guest agent read"),
  hostKey: z.string().describe(
    "The host key, `ssh-ed25519 <base64>`, without comment: the key part of a known_hosts line",
  ),
  fingerprint: z.string().describe("OpenSSH SHA256 fingerprint of the key"),
  logs: z.string().optional(),
  timestamp: z.string(),
});

/** Same shape as `@keeb/proxmox/vm`'s `vm` resource, so the extras write it unchanged. */
const VmDataSchema = z.object({
  vmid: z.number(),
  vmName: z.string(),
  status: z.string().optional(),
  ip: z.string().nullable().optional(),
  maxmem: z.number().optional().describe("Allocated memory in bytes"),
  maxcpu: z.number().optional().describe("Allocated CPU count"),
  success: z.boolean().optional(),
  wasStarted: z.boolean().optional(),
  boot: z.string().optional(),
  config: z.record(z.string(), z.string()).optional(),
  template: z.boolean().optional().describe("True when the VM is a template"),
  source: z.string().optional().describe(
    "The VM or template it was cloned from",
  ),
  pool: z.string().optional().describe(
    "The pool the VM was put in (clone or createFromImage)",
  ),
  linked: z.boolean().optional().describe("True for a linked clone"),
  durationMs: z.number().optional().describe(
    "How long the clone task took, from the request to the task end (1 s polls)",
  ),
  logs: z.string().optional(),
  timestamp: z.string(),
});

/** One entry from GET /nodes/{node}/qemu. */
export interface PveVm {
  vmid: number;
  name?: string;
  status?: string;
  maxmem?: number;
  maxcpu?: number;
  /** 1 for a template. */
  template?: number;
}

/** Validate and normalise the /qemu list payload. */
export function parseVmList(data: unknown): PveVm[] {
  if (!Array.isArray(data)) {
    throw new Error("Unexpected VM list response from Proxmox (not an array)");
  }
  return data
    .filter((v) => v && v.vmid !== undefined)
    .map((v) => ({ ...v, vmid: Number(v.vmid) }))
    .filter((v) => Number.isInteger(v.vmid));
}

/** Find a VM by name, or throw listing every available name. */
export function findVm(vms: PveVm[], vmName: string): PveVm {
  const vm = vms.find((v) => v.name === vmName);
  if (!vm) {
    const names = vms.map((v) => v.name).filter(Boolean).join(", ");
    throw new Error(`VM "${vmName}" not found. Available: ${names}`);
  }
  return vm;
}

/**
 * Build the POST /qemu/{vmid}/status/shutdown form for `shutdown`. forceStop
 * is always 0: a guest that does not power off in time stays running, and the
 * task fails.
 */
export function buildShutdownParams(timeoutSeconds: number): URLSearchParams {
  return new URLSearchParams({
    timeout: String(timeoutSeconds),
    forceStop: "0",
  });
}

/** Build the POST /qemu/{vmid}/clone form for `clone`. */
export function buildCloneParams(
  newid: number,
  args: z.infer<typeof CloneArgs>,
): URLSearchParams {
  const params = new URLSearchParams({
    newid: String(newid),
    name: args.vmName,
    full: args.linked ? "0" : "1",
  });
  if (args.pool) params.set("pool", args.pool);
  if (args.storage) params.set("storage", args.storage);
  return params;
}

/** Build the POST /qemu form for `create`, applying defaults. */
export function buildCreateParams(
  vmid: number,
  args: z.infer<typeof CreateArgs>,
): URLSearchParams {
  const hasDisk = args.diskSize !== 0;
  const params = new URLSearchParams({
    vmid: String(vmid),
    name: args.vmName,
    memory: String(args.memory ?? 2048),
    cores: String(args.cores ?? 2),
    sockets: String(args.sockets ?? 1),
    ostype: args.osType ?? "l26",
    agent: "1",
    boot: hasDisk ? "order=net0;scsi0" : "order=net0",
    net0: `virtio,bridge=${args.networkBridge ?? "vmbr0"}`,
    scsihw: "virtio-scsi-single",
    smbios1: `base64=1,serial=${
      btoa(String.fromCharCode(...new TextEncoder().encode(args.vmName)))
    }`,
  });
  if (hasDisk) {
    params.set(
      "scsi0",
      `${args.diskStorage ?? "local-lvm"}:${args.diskSize ?? 32},format=raw`,
    );
  }
  return params;
}

function vmAuth(g: VmGlobalArgs): Promise<PveAuth> {
  return resolveAuth(g);
}

async function listVms(g: VmGlobalArgs, auth: PveAuth): Promise<PveVm[]> {
  return parseVmList(
    await pveCall(
      g,
      auth,
      "GET",
      nodePath(g, "/qemu"),
      `Listing VMs on node ${g.node}`,
    ),
  );
}

/**
 * Fails when any guest of the cluster has this number. A VM list cannot tell:
 * it holds one node only, and leaves out what the token may not see. This call
 * looks at the whole cluster, and needs no privilege.
 */
async function assertVmidFree(
  g: VmGlobalArgs,
  auth: PveAuth,
  vmid: number,
): Promise<void> {
  const free = await pveCall(
    g,
    auth,
    "GET",
    `${g.apiUrl}/api2/json/cluster/nextid?vmid=${vmid}`,
    `Vmid ${vmid} is not in the VM list of node ${g.node} any more. Checking that it is free in the cluster`,
  );
  if (Number(free) !== vmid) {
    throw new Error(`Proxmox did not say that vmid ${vmid} is free`);
  }
}

/**
 * What tells a VM from another one with the same number and name: Proxmox sets
 * the creation time (in `meta`) and a random `vmgenid` when it makes a VM. Null
 * when the VM has neither.
 */
async function vmIdentity(
  g: VmGlobalArgs,
  auth: PveAuth,
  vmid: number,
): Promise<string | null> {
  const config = await pveCall(
    g,
    auth,
    "GET",
    nodePath(g, `/qemu/${vmid}/config`),
    `Reading the config of vmid ${vmid}`,
  ) as { meta?: string; vmgenid?: string } | null;
  const vmgenid = config?.vmgenid === "0" ? undefined : config?.vmgenid;
  if (!config?.meta && !vmgenid) return null;
  return JSON.stringify([config?.meta ?? null, vmgenid ?? null]);
}

async function resolveVm(
  g: VmGlobalArgs,
  auth: PveAuth,
  vmName: string,
): Promise<PveVm> {
  return findVm(await listVms(g, auth), vmName);
}

function runTask(g: VmGlobalArgs, auth: PveAuth, upid: unknown) {
  return waitForTask(g.apiUrl, g.node, upid, auth, tlsOptions(g));
}

// The arguments of the methods whose execute is in proxmox_vm_extras.ts. They
// are here, with each method's description, because swamp extension push lists
// a method's description and arguments only from the behavior's own file.

export const CreateFromImageArgs = z.object({
  vmName: z.string().describe("VM name"),
  vmid: z.number().int().optional().describe(
    "Explicit VM ID to assign (default: auto-assigned by Proxmox)",
  ),
  importFrom: z.string().describe(
    "Storage reference of the image to import (e.g., local:import/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2)",
  ),
  diskStorage: z.string().describe(
    "Storage pool for the imported VM disk and cloud-init drive",
  ),
  memory: z.number().default(2048).describe("Memory in MB"),
  cores: z.number().default(2).describe("CPU cores"),
  networkBridge: z.string().default("vmbr0").describe("Network bridge"),
  ciUser: z.string().optional().describe(
    "Cloud-init username (e.g., rocky)",
  ),
  sshKeys: z.string().optional().describe(
    "SSH public key(s) for cloud-init, as plain text (one per line). The method URL-encodes them.",
  ),
  ipConfig: z.string().default("ip=dhcp").describe(
    "Cloud-init IP config (ip=dhcp or ip=x.x.x.x/24,gw=x.x.x.1)",
  ),
  cpu: z.string().default("Broadwell-noTSX").describe(
    "QEMU CPU model. Broadwell-noTSX runs on hosts without TSX and can live-migrate between them; use Broadwell only when every host it may run on has TSX.",
  ),
  sockets: z.number().int().positive().default(1).describe(
    "CPU sockets",
  ),
  ostype: z.string().default("l26").describe(
    "Proxmox guest OS type (l26 = Linux 2.6+ kernel)",
  ),
  agent: z.boolean().default(true).describe(
    "Enable the QEMU guest agent (start waits for its IP)",
  ),
  serialConsole: z.boolean().default(true).describe(
    "Add a serial console (serial0: socket) — cloud images log boot output there",
  ),
  diskOptions: z.string().default("iothread=1,discard=on").describe(
    "Extra options for the imported virtio0 disk",
  ),
  diskSize: z.number().int().positive().optional().describe(
    "Grow the imported disk to this size in GiB before first boot (default: keep the image's size). Must not be smaller than the image.",
  ),
  bios: z.enum(["seabios", "ovmf"]).default("seabios").describe(
    "Firmware. ovmf boots with UEFI and adds an EFI vars disk (efidisk0, 4m, no Secure Boot keys enrolled) on diskStorage; the image must have an EFI system partition.",
  ),
  machine: z.string().regex(/^[a-z0-9][a-z0-9._+-]*$/).optional()
    .describe(
      "QEMU machine type, e.g. q35 (default: Proxmox's default, i440fx)",
    ),
  pool: z.string()
    .regex(POOL_NAME_RE, "pool must be one pool name")
    .optional()
    .describe(
      "Pool to put the new VM in (it must exist). With a pool, VM.Allocate on /pool/{pool} is enough to create the VM, in place of VM.Allocate on /vms/{vmid}; rights on the pool outlive the VM, so they hold again for a VM made again with the same vmid",
    ),
});

export const ConfigureCloudInitArgs = z.object({
  vmName: z.string().describe("VM name"),
  ciUser: z.string().optional().describe("Cloud-init username"),
  sshKeys: z.string().optional().describe(
    "SSH public key(s), as plain text (one per line). The method URL-encodes them.",
  ),
  ipConfig: z.string().optional().describe(
    "IP config (ip=dhcp or ip=x.x.x.x/24,gw=x.x.x.1)",
  ),
});

export const SnapshotArgs = z.object({
  vmName: z.string().describe("VM name"),
  snapname: z.string().describe(
    "Snapshot name (alphanumeric/underscore, no spaces)",
  ),
  description: z.string().optional().describe("Snapshot description"),
});

export const DeleteSnapshotArgs = z.object({
  vmName: z.string().describe("VM name"),
  snapname: z.string().describe("Snapshot name to delete"),
});

export const MoveDiskArgs = z.object({
  vmName: z.string().describe("VM name"),
  disk: z.string().default("virtio0").describe(
    "Disk identifier to move (e.g. virtio0, scsi0)",
  ),
  targetStorage: z.string().describe("Destination storage pool name"),
  deleteSource: z.boolean().default(true).describe(
    "Delete the source disk after a successful move",
  ),
});

export const ListSnapshotsArgs = z.object({
  vmName: z.string().describe("VM name"),
});

export const LxcStopArgs = z.object({
  ctName: z.string().describe("LXC container name"),
});

export const LxcStartArgs = z.object({
  ctName: z.string().describe("LXC container name"),
});

export const LxcMoveVolumeArgs = z.object({
  ctName: z.string().describe("LXC container name"),
  volume: z.string().default("rootfs").describe(
    "Volume identifier (e.g. rootfs, mp0)",
  ),
  targetStorage: z.string().describe("Destination storage pool name"),
  deleteSource: z.boolean().default(true).describe(
    "Delete the source volume after a successful move",
  ),
});

export const GetConfigArgs = z.object({
  vmName: z.string().describe("VM or LXC name"),
  kind: z.enum(["qemu", "lxc"]).default("qemu").describe(
    "Whether vmName is a QEMU VM or an LXC container",
  ),
});

export const MigrateArgs = z.object({
  vmName: z.string().describe("VM name to migrate"),
  target: z.string().describe(
    "Destination node name (e.g. pve2)",
  ),
  sourceNode: z.string().optional().describe(
    "Source node name — overrides the model's globalArguments node. Use when the VM has already been migrated away from the default node.",
  ),
  online: z.boolean().default(true).describe(
    "Live migration — VM keeps running during transfer",
  ),
});

export const model = {
  type: "@dmc/proxmox/vm",
  version: "2026.12.29.1",
  globalArguments: ProxmoxConnectionArgs,
  upgrades: [
    {
      toVersion: "2026.10.26.1",
      description:
        "First release. Definitions moved from @keeb/proxmox/vm keep their attributes; set tokenId/tokenSecret for token auth",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.11.07.1",
      description:
        "Breaking: API tokens are the only auth. The upgrade drops the ticket, csrfToken, username, password and realm global args; a definition that used them needs tokenId and tokenSecret. The @keeb/proxmox/vm extension is removed: move those definitions to @dmc/proxmox/vm. Additive: optional caCert (verify a self-signed API certificate). Set skipTlsVerify false or caCert, so the token is not sent unverified",
      upgradeAttributes: dropRemovedAuthArgs,
    },
    {
      toVersion: "2026.11.13.1",
      description:
        "Additive: new methods clone (linked by default, optionally into a pool, records the clone time) and convertToTemplate. The vm resource gains optional template, source, pool, linked and durationMs fields. No argument changes",
      upgradeAttributes: dropRemovedAuthArgs,
    },
    {
      toVersion: "2026.11.14.1",
      description:
        "Additive: new method shutdown (a clean guest shutdown that waits until the VM is stopped and never forces a stop). No argument or resource changes",
      upgradeAttributes: dropRemovedAuthArgs,
    },
    {
      toVersion: "2026.11.14.2",
      description:
        "Additive: createFromImage takes bios (seabios default, or ovmf for UEFI with an EFI vars disk) and machine (e.g. q35). Existing calls send the same VM config as before, plus an explicit bios=seabios",
      upgradeAttributes: dropRemovedAuthArgs,
    },
    {
      toVersion: "2026.12.05.1",
      description:
        "Additive: createFromImage takes an optional pool and puts the new VM in it, so rights on /pool/{pool} reach a VM that is made again with the same vmid. The vm resource records that pool. Existing calls send the same VM config as before",
      upgradeAttributes: dropRemovedAuthArgs,
    },
    {
      toVersion: "2026.12.06.1",
      description:
        "Additive: new method readHostKey reads the VM's /etc/ssh/ssh_host_ed25519_key.pub through the guest agent and records the checked key and its fingerprint (resource hostKey), for an SSH host key pin. lookup, start, stop, shutdown, setBootOrder, setConfig, convertToTemplate and sync now keep the pool that the prior vm resource of the same vmid recorded. No argument changes",
      upgradeAttributes: dropRemovedAuthArgs,
    },
    {
      toVersion: "2026.12.25.1",
      description:
        "Additive: delete takes an optional waitForClonesSeconds, to wait until a template's last linked clone is gone. Existing calls are unchanged",
      upgradeAttributes: dropRemovedAuthArgs,
    },
    {
      toVersion: "2026.12.29.1",
      description:
        "No argument changes: a delete that waits for linked clones never deletes a rebuilt template, succeeds when the template is gone, and survives a short API outage",
      upgradeAttributes: dropRemovedAuthArgs,
    },
  ],
  resources: {
    vm: {
      description: "VM operation result",
      schema: VmDataSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
    hostKey: {
      description:
        "A VM's SSH host public key, read through the guest agent (readHostKey); named <vmName>-host-key",
      schema: HostKeyDataSchema,
      lifetime: "infinite",
      garbageCollection: 10,
    },
  },
  checks: {
    "valid-connection": {
      description:
        "apiUrl is an http(s) URL without credentials and node is set",
      labels: ["policy"],
      execute: (context: { globalArgs: VmGlobalArgs }) =>
        Promise.resolve(validateConnection(context.globalArgs)),
    },
    ...vmExtraChecks,
  },
  methods: {
    lookup: {
      description:
        "Look up VM by name, return vmid and IP if running. Needs: VM.Audit; VM.GuestAgent.Audit for the IP.",
      arguments: LookupArgs,
      execute: async (args: z.infer<typeof LookupArgs>, context: Ctx) => {
        context = keepPool(context);
        const { vmName } = args;
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Looking up VM {vmName} on node {node}", {
          vmName,
          node: g.node,
        });

        const auth = await vmAuth(g);
        const vm = await resolveVm(g, auth, vmName);
        log.info("Found VM {vmName}: vmid {vmid} [{status}]", {
          vmName,
          vmid: vm.vmid,
          status: vm.status,
        });

        let ip: string | null = null;
        if (vm.status === "running") {
          log.info("VM is running, fetching IP from guest agent", {});
          ip = await getVmIpWithRetry(
            g,
            auth,
            vm.vmid,
            15,
            3,
            (cause) =>
              log.warn("The guest agent refused the IP request: {cause}", {
                cause,
              }),
          );
          if (ip) log.info("Got IP {ip}", { ip });
          else log.warn("Could not get IP from guest agent", {});
        }

        const handle = await context.writeResource("vm", vmName, {
          vmid: vm.vmid,
          vmName,
          status: vm.status,
          ip,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    start: {
      description:
        "Start VM if stopped (idempotent), wait for IP. Needs: VM.PowerMgmt, VM.Audit; VM.GuestAgent.Audit for the IP.",
      arguments: StartArgs,
      execute: async (args: z.infer<typeof StartArgs>, context: Ctx) => {
        context = keepPool(context);
        const {
          vmName,
          waitSeconds = 120,
          pollInterval = 5,
          requireIp = true,
        } = args;
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Ensuring VM {vmName} is running on node {node}", {
          vmName,
          node: g.node,
        });

        const auth = await vmAuth(g);
        const vm = await resolveVm(g, auth, vmName);
        log.info("Found VM {vmName}: vmid {vmid} [{status}]", {
          vmName,
          vmid: vm.vmid,
          status: vm.status,
        });

        let wasStarted = false;
        if (vm.status === "stopped") {
          log.info("VM is stopped, starting", {});
          const upid = await pveCall(
            g,
            auth,
            "POST",
            nodePath(g, `/qemu/${vm.vmid}/status/start`),
            `Starting VM "${vmName}" (vmid ${vm.vmid})`,
          );
          const taskResult = await runTask(g, auth, upid);
          if (!taskResult.success) {
            throw new Error(
              `VM "${vmName}" (vmid ${vm.vmid}) start failed: ${taskResult.exitstatus}`,
            );
          }
          wasStarted = true;
          log.info("VM {vmid} started ({polls} polls)", {
            vmid: vm.vmid,
            polls: taskResult.pollCount,
          });
        } else {
          log.info("VM is already {status}", { status: vm.status });
        }

        log.info("Waiting for guest agent IP (up to {waitSeconds}s)", {
          waitSeconds,
        });
        let refused: string | null = null;
        const ip = await getVmIpWithRetry(
          g,
          auth,
          vm.vmid,
          waitSeconds,
          pollInterval,
          (cause) => {
            refused = cause;
            log.warn("The guest agent refused the IP request: {cause}", {
              cause,
            });
          },
        );
        if (ip) {
          log.info("Got IP {ip}", { ip });
        } else if (requireIp && refused) {
          throw new Error(
            `VM "${vmName}" (vmid ${vm.vmid}) is running, but Proxmox refused the guest agent IP request: ${refused}. For HTTP 403, check that the token has VM.GuestAgent.Audit.`,
          );
        } else if (requireIp) {
          throw new Error(
            `VM "${vmName}" (vmid ${vm.vmid}) is running but guest agent did not return an IP within ${waitSeconds}s. Is qemu-guest-agent installed and agent enabled in VM config?`,
          );
        } else if (refused) {
          log.warn("No guest agent IP, continuing (requireIp=false)");
        } else {
          log.warn(
            "No guest agent IP after {waitSeconds}s, continuing (requireIp=false)",
            { waitSeconds },
          );
        }

        const handle = await context.writeResource("vm", vmName, {
          vmid: vm.vmid,
          vmName,
          status: "running",
          ip,
          wasStarted,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    stop: {
      description: "Stop a VM by name. Needs: VM.PowerMgmt, VM.Audit.",
      arguments: StopArgs,
      execute: async (args: z.infer<typeof StopArgs>, context: Ctx) => {
        context = keepPool(context);
        const { vmName } = args;
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Stopping VM {vmName} on node {node}", {
          vmName,
          node: g.node,
        });

        const auth = await vmAuth(g);
        const vm = await resolveVm(g, auth, vmName);
        log.info("Found VM {vmName}: vmid {vmid} [{status}]", {
          vmName,
          vmid: vm.vmid,
          status: vm.status,
        });

        if (vm.status !== "stopped") {
          const upid = await pveCall(
            g,
            auth,
            "POST",
            nodePath(g, `/qemu/${vm.vmid}/status/stop`),
            `Stopping VM "${vmName}" (vmid ${vm.vmid})`,
          );
          log.info("Stop task initiated, waiting for completion", {});
          const taskResult = await runTask(g, auth, upid);
          if (!taskResult.success) {
            throw new Error(
              `VM "${vmName}" (vmid ${vm.vmid}) stop failed: ${taskResult.exitstatus}`,
            );
          }
          log.info("VM {vmid} stopped ({polls} polls)", {
            vmid: vm.vmid,
            polls: taskResult.pollCount,
          });
        } else {
          log.info("VM is already stopped", {});
        }

        const handle = await context.writeResource("vm", vmName, {
          vmid: vm.vmid,
          vmName,
          status: "stopped",
          ip: null,
          success: true,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    create: {
      description:
        "Create a new VM with PXE boot enabled, auto-allocating vmid (no-op if a VM with that name exists). Needs: VM.Allocate, Datastore.AllocateSpace on the disk storage, SDN.Use on the bridge.",
      arguments: CreateArgs,
      execute: async (args: z.infer<typeof CreateArgs>, context: Ctx) => {
        const { vmName } = args;
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Creating VM {vmName} on node {node}", {
          vmName,
          node: g.node,
        });

        const auth = await vmAuth(g);

        // Idempotent: Proxmox allows duplicate names, so never create a
        // second VM with the same name.
        const existing = (await listVms(g, auth)).find((v) =>
          v.name === vmName
        );
        if (existing) {
          log.info("VM {vmName} already exists as vmid {vmid}, skipping", {
            vmName,
            vmid: existing.vmid,
          });
          const handle = await context.writeResource("vm", vmName, {
            vmid: existing.vmid,
            vmName,
            status: existing.status,
            success: true,
            logs: log.text(),
            timestamp: new Date().toISOString(),
          });
          return { dataHandles: [handle] };
        }

        const vmid = parseInt(
          String(
            await pveCall(
              g,
              auth,
              "GET",
              `${g.apiUrl}/api2/json/cluster/nextid`,
              "Fetching next available VM ID",
            ),
          ),
          10,
        );
        if (!Number.isInteger(vmid)) {
          throw new Error("Proxmox returned an invalid next VM ID");
        }
        log.info("Got next VM ID {vmid}", { vmid });

        const params = buildCreateParams(vmid, args);
        log.info("Specs: {memory}MB RAM, {cores} cores, disk {disk}", {
          memory: params.get("memory"),
          cores: params.get("cores"),
          disk: params.get("scsi0") ?? "none (PXE)",
        });

        const upid = await pveCall(
          g,
          auth,
          "POST",
          nodePath(g, "/qemu"),
          `Creating VM "${vmName}"`,
          params.toString(),
        );
        log.info("VM creation task started, waiting for completion", {});
        const taskResult = await runTask(g, auth, upid);
        if (!taskResult.success) {
          throw new Error(
            `VM "${vmName}" (vmid ${vmid}) creation failed: ${taskResult.exitstatus}`,
          );
        }
        log.info("VM {vmid} ({vmName}) created ({polls} polls)", {
          vmid,
          vmName,
          polls: taskResult.pollCount,
        });

        const handle = await context.writeResource("vm", vmName, {
          vmid,
          vmName,
          status: "stopped",
          ip: null,
          success: true,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    shutdown: {
      description:
        "Shut a VM down cleanly (ACPI, or the guest agent when the VM has it on) and wait until it is stopped; no-op when it is stopped. Fails when the guest is still running after timeoutSeconds: it never forces a stop (stop does that). Needs: VM.PowerMgmt, VM.Audit.",
      arguments: ShutdownArgs,
      execute: async (args: z.infer<typeof ShutdownArgs>, context: Ctx) => {
        context = keepPool(context);
        const { vmName, timeoutSeconds } = args;
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Shutting down VM {vmName} on node {node}", {
          vmName,
          node: g.node,
        });

        const auth = await vmAuth(g);
        const vm = await resolveVm(g, auth, vmName);
        log.info("Found VM {vmName}: vmid {vmid} [{status}]", {
          vmName,
          vmid: vm.vmid,
          status: vm.status,
        });

        if (vm.status !== "stopped") {
          const upid = await pveCall(
            g,
            auth,
            "POST",
            nodePath(g, `/qemu/${vm.vmid}/status/shutdown`),
            `Shutting down VM "${vmName}" (vmid ${vm.vmid})`,
            buildShutdownParams(timeoutSeconds).toString(),
          );
          log.info("Shutdown task started; Proxmox waits up to {s}s", {
            s: timeoutSeconds,
          });
          // Proxmox ends the task at its own timeout; the margin covers the polls.
          const taskResult = await waitForTask(
            g.apiUrl,
            g.node,
            upid,
            auth,
            tlsOptions(g),
            timeoutSeconds + 60,
          );
          if (!taskResult.success) {
            throw new Error(
              `VM "${vmName}" (vmid ${vm.vmid}) did not shut down within ${timeoutSeconds}s: ${taskResult.exitstatus}`,
            );
          }
          const after = await resolveVm(g, auth, vmName);
          if (after.status !== "stopped") {
            throw new Error(
              `VM "${vmName}" (vmid ${vm.vmid}) is ${after.status} after the shutdown task`,
            );
          }
          log.info("VM {vmid} is stopped ({polls} polls)", {
            vmid: vm.vmid,
            polls: taskResult.pollCount,
          });
        } else {
          log.info("VM is already stopped", {});
        }

        const handle = await context.writeResource("vm", vmName, {
          vmid: vm.vmid,
          vmName,
          status: "stopped",
          success: true,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    delete: {
      description:
        "Stop (if running) and delete a VM by name (succeeds if already gone). For a template, waitForClonesSeconds waits until its last linked clone is gone. Needs: VM.Allocate, VM.PowerMgmt, VM.Audit.",
      arguments: DeleteArgs,
      execute: async (args: z.input<typeof DeleteArgs>, context: Ctx) => {
        const { vmName, waitForClonesSeconds } = DeleteArgs.parse(args);
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Deleting VM {vmName} on node {node}", {
          vmName,
          node: g.node,
        });

        const auth = await vmAuth(g);
        const vm = (await listVms(g, auth)).find((v) => v.name === vmName);

        if (!vm) {
          log.info("VM {vmName} not found, nothing to delete", { vmName });
          const prior = context.readResource
            ? await context.readResource(vmName)
            : null;
          if (prior && typeof prior.vmid === "number") {
            const handle = await context.writeResource("vm", vmName, {
              vmid: prior.vmid,
              vmName,
              status: "deleted",
              ip: null,
              success: true,
              logs: log.text(),
              timestamp: new Date().toISOString(),
            });
            return { dataHandles: [handle] };
          }
          return { dataHandles: [] };
        }
        log.info("Found VM {vmName}: vmid {vmid} [{status}]", {
          vmName,
          vmid: vm.vmid,
          status: vm.status,
        });

        if (vm.status !== "stopped") {
          log.info("VM is {status}, stopping first", { status: vm.status });
          const upid = await pveCall(
            g,
            auth,
            "POST",
            nodePath(g, `/qemu/${vm.vmid}/status/stop`),
            `Stopping VM "${vmName}" (vmid ${vm.vmid}) before delete`,
          );
          const stopResult = await runTask(g, auth, upid);
          log.info("VM {vmid} stop: {exitstatus}", {
            vmid: vm.vmid,
            exitstatus: stopResult.exitstatus,
          });
        }

        // DELETE goes by number only, and someone can replace the VM during a
        // long wait: remember which VM this is.
        const identity = waitForClonesSeconds > 0
          ? await vmIdentity(g, auth, vm.vmid)
          : null;
        const deadline = Date.now() + waitForClonesSeconds * 1000;
        const pause = async (why: string) => {
          const left = Math.max(0, deadline - Date.now());
          log.info("{why}, trying again for {left} s", {
            why,
            left: Math.ceil(left / 1000),
          });
          await sleep(
            Math.min(left, cloneWait.pollSeconds * 1000),
            context.signal,
          );
          // A cancelled run must not delete anything later: serve lives on.
          context.signal?.throwIfAborted();
        };
        let waiting = false;
        const canRetry = (e: unknown) =>
          waiting && e instanceof NoAnswerError && Date.now() < deadline;
        const read = async <T>(call: () => Promise<T>): Promise<T> => {
          while (true) {
            try {
              return await call();
            } catch (e) {
              if (!canRetry(e)) throw e;
              await pause((e as Error).message);
            }
          }
        };
        /** False when a VM has the number or the name. Fails when the template
         *  only left the list: on another node, or hidden from the token. */
        const isGone = async (vms: PveVm[]): Promise<boolean> => {
          if (vms.some((v) => v.vmid === vm.vmid || v.name === vmName)) {
            return false;
          }
          await read(() => assertVmidFree(g, auth, vm.vmid));
          return true;
        };
        const stillThere = async (): Promise<boolean> => {
          const vms = await read(() => listVms(g, auth));
          if (await isGone(vms)) return false;
          const now = vms.find((v) => v.vmid === vm.vmid);
          if (
            now?.name !== vmName || now.template !== 1 ||
            await read(() => vmIdentity(g, auth, vm.vmid)) !== identity
          ) {
            throw new Error(
              `vmid ${vm.vmid} is no longer the same template "${vmName}" (changed while waiting for its linked clones), not deleting it`,
            );
          }
          return true;
        };
        const attempt = async (): Promise<"gone" | "retry"> => {
          if (waiting && !await stillThere()) {
            log.info("VM {vmid} is gone already", { vmid: vm.vmid });
            return "gone";
          }
          context.signal?.throwIfAborted();
          log.info("Sending delete command for VM {vmid}", { vmid: vm.vmid });
          let upid;
          try {
            upid = await pveCall(
              g,
              auth,
              "DELETE",
              nodePath(g, `/qemu/${vm.vmid}`),
              `Deleting VM "${vmName}" (vmid ${vm.vmid})`,
            );
          } catch (e) {
            // Proxmox can have started this delete: look again before another.
            if (!canRetry(e)) throw e;
            await pause((e as Error).message);
            return "retry";
          }
          const taskResult = await read(() => runTask(g, auth, upid));
          if (taskResult.success) {
            log.info("VM {vmid} deleted ({polls} polls)", {
              vmid: vm.vmid,
              polls: taskResult.pollCount,
            });
            return "gone";
          }
          if (
            !isLinkedCloneRefusal(taskResult.exitstatus) ||
            Date.now() >= deadline
          ) {
            throw new Error(
              `VM "${vmName}" (vmid ${vm.vmid}) deletion failed: ${taskResult.exitstatus}`,
            );
          }
          if (identity === null) {
            throw new Error(
              `VM "${vmName}" (vmid ${vm.vmid}) has a linked clone, and its config has no creation time and no vmgenid, so a wait could delete another VM: delete it again when the clone is gone`,
            );
          }
          waiting = true;
          await pause(`VM ${vm.vmid} still has a linked clone`);
          return "retry";
        };

        context.signal?.throwIfAborted();
        while (true) {
          try {
            if (await attempt() === "gone") break;
          } catch (e) {
            // Someone else can delete the template between two calls of an
            // attempt, and the second one then fails.
            if (!waiting || context.signal?.aborted) throw e;
            const gone = await listVms(g, auth).then(isGone).catch(() => false);
            if (!gone) throw e;
            log.info("VM {vmid} is gone: {error}", {
              vmid: vm.vmid,
              error: (e as Error).message,
            });
            break;
          }
        }

        const handle = await context.writeResource("vm", vmName, {
          vmid: vm.vmid,
          vmName,
          status: "deleted",
          ip: null,
          success: true,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    clone: {
      description:
        "Clone a VM or template by name into a new VM, linked by default (the source must then be a template), optionally into a pool. No-op when a VM with the new name exists. Records how long the clone task took (durationMs). Needs: VM.Clone on the source; VM.Allocate on /vms/{newid} or on /pool/{pool}; Datastore.AllocateSpace on the target storage; SDN.Use on the bridge when Proxmox checks it.",
      arguments: CloneArgs,
      execute: async (args: z.infer<typeof CloneArgs>, context: Ctx) => {
        const { vmName, source } = args;
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Cloning {source} to {vmName} on node {node} ({kind})", {
          source,
          vmName,
          node: g.node,
          kind: args.linked ? "linked" : "full",
        });

        const auth = await vmAuth(g);
        const vms = await listVms(g, auth);
        // Idempotent: Proxmox allows duplicate names, so never make a second
        // VM with the same name.
        const existing = vms.find((v) => v.name === vmName);
        if (existing) {
          log.info("VM {vmName} already exists as vmid {vmid}, skipping", {
            vmName,
            vmid: existing.vmid,
          });
          const handle = await context.writeResource("vm", vmName, {
            vmid: existing.vmid,
            vmName,
            status: existing.status,
            success: true,
            logs: log.text(),
            timestamp: new Date().toISOString(),
          });
          return { dataHandles: [handle] };
        }

        const src = findVm(vms, source);
        if (args.linked && src.template !== 1) {
          throw new Error(
            `"${source}" (vmid ${src.vmid}) is not a template; a linked clone needs one (convertToTemplate), or set linked false`,
          );
        }

        let newid = args.newid;
        if (newid === undefined) {
          newid = parseInt(
            String(
              await pveCall(
                g,
                auth,
                "GET",
                `${g.apiUrl}/api2/json/cluster/nextid`,
                "Fetching next available VM ID",
              ),
            ),
            10,
          );
          if (!Number.isInteger(newid)) {
            throw new Error("Proxmox returned an invalid next VM ID");
          }
        }

        const started = Date.now();
        const upid = await pveCall(
          g,
          auth,
          "POST",
          nodePath(g, `/qemu/${src.vmid}/clone`),
          `Cloning "${source}" (vmid ${src.vmid}) to "${vmName}" (vmid ${newid})`,
          buildCloneParams(newid, args).toString(),
        );
        const taskResult = await runTask(g, auth, upid);
        const durationMs = Date.now() - started;
        if (!taskResult.success) {
          throw new Error(
            `Cloning "${source}" to "${vmName}" (vmid ${newid}) failed: ${taskResult.exitstatus}`,
          );
        }
        log.info("Cloned {source} to {vmName} (vmid {vmid}) in {ms} ms", {
          source,
          vmName,
          vmid: newid,
          ms: durationMs,
        });

        const handle = await context.writeResource("vm", vmName, {
          vmid: newid,
          vmName,
          status: "stopped",
          ip: null,
          success: true,
          source,
          ...(args.pool ? { pool: args.pool } : {}),
          linked: args.linked,
          durationMs,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    convertToTemplate: {
      description:
        "Turn a stopped VM into a template (no-op when it is one). Refuses a VM that is not stopped; it never stops it. Needs: VM.Allocate, VM.Audit.",
      arguments: ConvertToTemplateArgs,
      execute: async (
        args: z.infer<typeof ConvertToTemplateArgs>,
        context: Ctx,
      ) => {
        context = keepPool(context);
        const { vmName } = args;
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Making VM {vmName} a template on node {node}", {
          vmName,
          node: g.node,
        });

        const auth = await vmAuth(g);
        const vm = await resolveVm(g, auth, vmName);
        if (vm.template === 1) {
          log.info("VM {vmName} (vmid {vmid}) is already a template", {
            vmName,
            vmid: vm.vmid,
          });
        } else {
          if (vm.status !== "stopped") {
            throw new Error(
              `VM "${vmName}" (vmid ${vm.vmid}) is ${vm.status}; stop it before it becomes a template`,
            );
          }
          const upid = await pveCall(
            g,
            auth,
            "POST",
            nodePath(g, `/qemu/${vm.vmid}/template`),
            `Making VM "${vmName}" (vmid ${vm.vmid}) a template`,
          );
          // Newer Proxmox runs this as a task (UPID); older versions finish it inline.
          if (typeof upid === "string" && upid.startsWith("UPID:")) {
            const taskResult = await runTask(g, auth, upid);
            if (!taskResult.success) {
              throw new Error(
                `Making VM "${vmName}" (vmid ${vm.vmid}) a template failed: ${taskResult.exitstatus}`,
              );
            }
          }
          log.info("VM {vmid} is now a template", { vmid: vm.vmid });
        }

        const handle = await context.writeResource("vm", vmName, {
          vmid: vm.vmid,
          vmName,
          status: "stopped",
          template: true,
          success: true,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    setBootOrder: {
      description:
        "Set VM boot order via Proxmox API. Needs: VM.Config.Options, VM.Audit.",
      arguments: SetBootOrderArgs,
      execute: async (args: z.infer<typeof SetBootOrderArgs>, context: Ctx) => {
        context = keepPool(context);
        const { vmName, boot } = args;
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Setting boot order for VM {vmName} to {boot}", {
          vmName,
          boot,
        });

        const auth = await vmAuth(g);
        const vm = await resolveVm(g, auth, vmName);

        await pveCall(
          g,
          auth,
          "PUT",
          nodePath(g, `/qemu/${vm.vmid}/config`),
          `Setting boot order for VM "${vmName}" (vmid ${vm.vmid})`,
          new URLSearchParams({ boot }).toString(),
        );
        log.info("Boot order updated for VM {vmid}: {boot}", {
          vmid: vm.vmid,
          boot,
        });

        const handle = await context.writeResource("vm", vmName, {
          vmid: vm.vmid,
          vmName,
          boot,
          success: true,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    setConfig: {
      description:
        "Set arbitrary VM config options via Proxmox API (e.g. agent, memory, cores). Needs: the matching VM.Config.* privilege, VM.Audit.",
      arguments: SetConfigArgs,
      execute: async (args: z.infer<typeof SetConfigArgs>, context: Ctx) => {
        context = keepPool(context);
        const { vmName, config } = args;
        const configParams = new URLSearchParams();
        for (const [key, value] of Object.entries(config ?? {})) {
          configParams.set(key, String(value));
        }
        if ([...configParams].length === 0) {
          throw new Error(
            "No config params provided. Pass config options via workflow step inputs, e.g. inputs: { config: { agent: '1' } }",
          );
        }

        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Setting config on VM {vmName}: {keys}", {
          vmName,
          keys: [...configParams.keys()].join(", "),
        });

        const auth = await vmAuth(g);
        const vm = await resolveVm(g, auth, vmName);

        await pveCall(
          g,
          auth,
          "PUT",
          nodePath(g, `/qemu/${vm.vmid}/config`),
          `Setting config for VM "${vmName}" (vmid ${vm.vmid})`,
          configParams.toString(),
        );
        log.info("Config updated for VM {vmid}", { vmid: vm.vmid });

        const handle = await context.writeResource("vm", vmName, {
          vmid: vm.vmid,
          vmName,
          config: Object.fromEntries(configParams),
          success: true,
          logs: log.text(),
          timestamp: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    sync: {
      description:
        "Sync all VMs from Proxmox — writes a named resource per VM. Needs: VM.Audit (only audited VMs are listed); VM.GuestAgent.Audit for IPs.",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: Ctx) => {
        context = keepPool(context);
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Syncing all VMs from node {node}", { node: g.node });

        const auth = await vmAuth(g);
        const vms = await listVms(g, auth);
        log.info("Found {count} VMs, resolving IPs for running VMs", {
          count: vms.length,
        });

        const handles = [];
        for (const rv of vms) {
          let ip: string | null = null;
          if (rv.status === "running") {
            ip = await getVmIpWithRetry(
              g,
              auth,
              rv.vmid,
              5,
              2,
              (cause) =>
                log.warn(
                  "{vmid}: the guest agent refused the IP request: {cause}",
                  {
                    vmid: rv.vmid,
                    cause,
                  },
                ),
            );
          }
          const vmName = rv.name || `vm-${rv.vmid}`;
          log.info("{vmName} (vmid {vmid}) [{status}] ip={ip}", {
            vmName,
            vmid: rv.vmid,
            status: rv.status,
            ip: ip ?? "-",
          });
          const handle = await context.writeResource("vm", vmName, {
            vmid: rv.vmid,
            vmName,
            status: rv.status,
            ip,
            maxmem: rv.maxmem,
            maxcpu: rv.maxcpu,
            logs: log.text(),
            timestamp: new Date().toISOString(),
          });
          handles.push(handle);
        }

        log.info("Complete: {count} VMs synced", { count: handles.length });
        return { dataHandles: handles };
      },
    },

    readHostKey: {
      description:
        `Read the VM's SSH host public key, ${HOST_KEY_PATH}, through the guest agent, check it is one ssh-ed25519 key, and record it with its SHA256 fingerprint (resource hostKey, <vmName>-host-key), so an SSH step can pin it with no trust on first use. Retries for waitSeconds while the agent cannot read it. The guest must allow guest-file-open/read/close and let qemu-ga read the file. Needs: VM.GuestAgent.FileRead (VM.Monitor before Proxmox VE 9), VM.Audit.`,
      arguments: ReadHostKeyArgs,
      execute: async (
        args: z.infer<typeof ReadHostKeyArgs>,
        context: Ctx,
      ) => {
        const { vmName, waitSeconds, pollInterval } = args;
        const g = context.globalArgs;
        const log = createMethodLogger(context);
        log.info("Reading the SSH host key of VM {vmName} on node {node}", {
          vmName,
          node: g.node,
        });

        const auth = await vmAuth(g);
        const vm = await resolveVm(g, auth, vmName);
        if (vm.status !== "running") {
          throw new Error(
            `VM "${vmName}" (vmid ${vm.vmid}) is ${
              vm.status ?? "not running"
            }: the guest agent answers only while it runs`,
          );
        }
        const url = nodePath(
          g,
          `/qemu/${vm.vmid}/agent/file-read?file=${
            encodeURIComponent(HOST_KEY_PATH)
          }`,
        );
        const deadline = Date.now() + waitSeconds * 1000;
        let lastError = "";
        while (true) {
          try {
            const data = await pveCall(
              g,
              auth,
              "GET",
              url,
              `Reading ${HOST_KEY_PATH} of VM ${vmName}`,
            ) as { content?: unknown; truncated?: unknown } | null;
            if (data?.truncated) {
              throw new Error(`${HOST_KEY_PATH} was truncated`);
            }
            if (typeof data?.content !== "string") {
              throw new NoHostKeyContentError(
                `no content for ${HOST_KEY_PATH}`,
              );
            }
            // A key that the agent read but that fails the check is final:
            // no retry.
            const { hostKey, fingerprint } = await parseHostKey(data.content);
            log.info("Host key of VM {vmName}: {fingerprint}", {
              vmName,
              fingerprint,
            });
            const handle = await context.writeResource(
              "hostKey",
              `${vmName}-host-key`,
              {
                vmid: vm.vmid,
                vmName,
                path: HOST_KEY_PATH,
                hostKey,
                fingerprint,
                logs: log.text(),
                timestamp: new Date().toISOString(),
              },
            );
            return { dataHandles: [handle] };
          } catch (e) {
            const msg = e instanceof Error ? e.message : String(e);
            // Retry only what a starting guest can cause: an agent error
            // (HTTP 5xx, e.g. not running yet, or the file not made or
            // labelled yet) or an empty answer. A refused token is final.
            const retry = e instanceof NoHostKeyContentError ||
              (httpStatus(e) ?? 0) >= 500;
            if (!retry) throw e;
            lastError = msg;
          }
          if (Date.now() + pollInterval * 1000 > deadline) break;
          log.info("Guest agent could not read the key yet, retrying", {});
          await new Promise((r) => setTimeout(r, pollInterval * 1000));
        }
        throw new Error(
          `Could not read ${HOST_KEY_PATH} of VM "${vmName}" through the guest agent within ${waitSeconds}s: ${lastError}`,
        );
      },
    },

    createFromImage: {
      description:
        "Create a VM by importing a cloud image disk — handles VM creation, disk import, and cloud-init drive in one step",
      arguments: CreateFromImageArgs,
      execute: (
        args: z.output<typeof CreateFromImageArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.createFromImage(args, context),
    },
    configureCloudInit: {
      description:
        "Update cloud-init configuration on an existing VM (user, SSH keys, IP config)",
      arguments: ConfigureCloudInitArgs,
      execute: (
        args: z.output<typeof ConfigureCloudInitArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.configureCloudInit(args, context),
    },
    snapshot: {
      description: "Create a Proxmox VM snapshot",
      arguments: SnapshotArgs,
      execute: (
        args: z.output<typeof SnapshotArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.snapshot(args, context),
    },
    deleteSnapshot: {
      description: "Delete a Proxmox VM snapshot",
      arguments: DeleteSnapshotArgs,
      execute: (
        args: z.output<typeof DeleteSnapshotArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.deleteSnapshot(args, context),
    },
    moveDisk: {
      description:
        "Move a VM's disk to a different storage backend (VM should be stopped first for safety)",
      arguments: MoveDiskArgs,
      execute: (
        args: z.output<typeof MoveDiskArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.moveDisk(args, context),
    },
    listSnapshots: {
      description: "List snapshots for a Proxmox VM",
      arguments: ListSnapshotsArgs,
      execute: (
        args: z.output<typeof ListSnapshotsArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.listSnapshots(args, context),
    },
    lxcStop: {
      description: "Stop a Proxmox LXC container",
      arguments: LxcStopArgs,
      execute: (
        args: z.output<typeof LxcStopArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.lxcStop(args, context),
    },
    lxcStart: {
      description: "Start a Proxmox LXC container",
      arguments: LxcStartArgs,
      execute: (
        args: z.output<typeof LxcStartArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.lxcStart(args, context),
    },
    lxcMoveVolume: {
      description:
        "Move an LXC container's volume (rootfs or mount point) to a different storage backend",
      arguments: LxcMoveVolumeArgs,
      execute: (
        args: z.output<typeof LxcMoveVolumeArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.lxcMoveVolume(args, context),
    },
    getConfig: {
      description: "Read the raw config for a Proxmox VM or LXC container",
      arguments: GetConfigArgs,
      execute: (
        args: z.output<typeof GetConfigArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.getConfig(args, context),
    },
    migrate: {
      description:
        "Live-migrate a VM to another Proxmox node. Requires shared storage (NFS/Ceph) — disk is not copied, only VM state is transferred.",
      arguments: MigrateArgs,
      execute: (
        args: z.output<typeof MigrateArgs>,
        context: VmExtraContext,
      ) => vmExtraExecute.migrate(args, context),
    },
  },
};
