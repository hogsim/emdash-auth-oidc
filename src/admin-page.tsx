/**
 * Admin page of the `oidcAdmin()` plugin: Plugins → Single sign-on.
 *
 * Settings form, provider check, revision history with restore, and the
 * event log. Talks to the provider's admin API, which requires an
 * administrator; secrets are never sent to or shown by this page.
 */

import { Badge, Banner, Button, Switch } from "@cloudflare/kumo";
import * as React from "react";

const API = "/_emdash/api/auth/oidc/admin";

// ---------------------------------------------------------------------------
// API

type Settings = Record<string, unknown>;

interface Revision {
	revision: number;
	settings: Settings;
	at: string;
	by: { id: string; email?: string } | null;
	action: "save" | "restore";
	restoredFrom?: number;
	note?: string;
}

interface ConfigResponse {
	revision: number;
	settings: Settings;
	locked: Settings;
	defaults: Settings;
	effective: Settings | null;
	configError: string | null;
	ready: boolean;
	guardInstalled: boolean;
	envVars: { clientId: string; clientSecret: string; privateKey: string };
	credentials: { clientIdFromEnv: string | null; clientSecretSet: boolean; privateKey: { kid: string; alg: string } | { error: string } | null };
	urls: { redirectUri: string; jwksUri: string; login: string };
}

interface OidcEvent {
	at: string;
	type: string;
	actor?: { id: string; email?: string } | null;
	userId?: string;
	email?: string;
	code?: string;
	message?: string;
	revision?: number;
	ip?: string;
	details?: Record<string, unknown>;
}

interface Check {
	id: string;
	ok: boolean;
	level: "error" | "warning" | "info";
	message: string;
}

class ApiError extends Error {
	constructor(
		public status: number,
		message: string,
		public body?: Record<string, unknown>,
	) {
		super(message);
	}
}

/** The server's warning when a save would change the issuer on a site with linked accounts. */
function issuerChangeOf(e: unknown): string | null {
	const code = e instanceof ApiError ? (e.body?.error as { code?: string } | undefined)?.code : undefined;
	return code === "ISSUER_CHANGE" ? (e as ApiError).message : null;
}

async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
	const res = await fetch(`${API}/${path}`, {
		...init,
		credentials: "same-origin",
		headers: { "X-EmDash-Request": "1", ...(init.body ? { "Content-Type": "application/json" } : {}), ...(init.headers ?? {}) },
	});
	const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
	if (!res.ok) {
		const err = body.error as { message?: string } | undefined;
		throw new ApiError(res.status, err?.message ?? `HTTP ${res.status}`, body);
	}
	return body as T;
}

// ---------------------------------------------------------------------------
// Form model

const ROLES: Array<{ level: number; name: string; can: string }> = [
	{ level: 50, name: "Admin", can: "everything, including users and settings" },
	{ level: 40, name: "Editor", can: "all content" },
	{ level: 30, name: "Author", can: "their own content, and publishing it" },
	{ level: 20, name: "Contributor", can: "writing drafts" },
	{ level: 10, name: "Subscriber", can: "signing in only" },
];
const roleName = (level: unknown) => ROLES.find((r) => r.level === Number(level))?.name ?? `Level ${String(level)}`;

type FieldKind = "text" | "url" | "list" | "bool" | "int" | "select" | "roles" | "role" | "tristate";

interface FieldSpec {
	key: string;
	label: string;
	kind: FieldKind;
	help?: string;
	options?: Array<[string, string]>;
	placeholder?: string;
}

const TRUST_OPTIONS: Array<[string, string]> = [
	["true", "Always: the organisation assigns the addresses in its directory"],
	["false", "Never"],
];

/** The few settings every site needs. */
const CONNECTION: FieldSpec[] = [
	{ key: "issuer", label: "Provider address", kind: "url", placeholder: "https://sso.example.org", help: "The address of your identity provider (its “issuer”), exactly as the provider publishes it, including or excluding the final slash." },
	{ key: "clientId", label: "Client ID", kind: "text", help: "The name this site was registered under at the provider. Not a secret." },
	{ key: "label", label: "Name on the sign-in button", kind: "text", placeholder: "SSO" },
];

const ACCESS: FieldSpec[] = [
	{ key: "roleMapping", label: "Groups and their role", kind: "roles" },
	{ key: "allowedGroups", label: "Other groups that may sign in", kind: "list", placeholder: "staff, teachers", help: "Separated by commas. Members who are in none of the groups above get the role below." },
	{ key: "defaultRole", label: "Role when no group above matches", kind: "role" },
	{
		key: "ssoOnly",
		label: "These accounts can only sign in with single sign-on",
		kind: "bool",
		help: "Passkeys, email links and other sign-in methods are refused for accounts created or linked through single sign-on. Disabling someone in your directory then really closes their access. Accounts that never used single sign-on are not affected: keep one such administrator account for emergencies.",
	},
];

/** Rarely changed: collapsed by default. */
const ADVANCED: Array<{ title: string; description?: string; fields: FieldSpec[] }> = [
	{
		title: "Accounts",
		fields: [
			{ key: "autoProvision", label: "Create an account at the first sign-in", kind: "bool", help: "Off: only people who were invited or already have an account can sign in." },
			{ key: "syncRoles", label: "Update the role at every sign-in", kind: "bool", help: "The role follows the person's groups. Off: the role is set once, when the account is created." },
			{ key: "syncName", label: "Update the name at every sign-in", kind: "bool" },
			{
				key: "emailVerified",
				label: "Trust email addresses",
				kind: "tristate",
				help: "An account is only created or linked for a trusted address. If the provider says an address is not verified, it is never trusted.",
			},
		],
	},
	{
		title: "How the site proves its identity to the provider",
		fields: [
			{
				key: "tokenEndpointAuthMethod",
				label: "Method",
				kind: "select",
				options: [
					["private_key_jwt", "Private key (private_key_jwt), recommended"],
					["client_secret_basic", "Client secret, sent in a header (client_secret_basic)"],
					["client_secret_post", "Client secret, sent in the form (client_secret_post)"],
				],
			},
			{ key: "signedRequestObject", label: "Sign the sign-in requests", kind: "bool", help: "Needs the private key (RFC 9101 request objects)." },
			{ key: "clientAssertionAudience", label: "Audience of the signed proof", kind: "select", options: [["token_endpoint", "Token endpoint address"], ["issuer", "Provider address"]], help: "Only with the private key method. Change it if the provider refuses the proof." },
		],
	},
	{
		title: "Two-factor sign-in",
		description: "Ask the provider for a stronger sign-in and refuse anything weaker. The level names are defined by your provider.",
		fields: [
			{ key: "acrValues", label: "Level to ask for (acr_values)", kind: "list" },
			{ key: "requiredAcr", label: "Levels accepted (acr)", kind: "list", help: "A sign-in at another level is refused." },
			{ key: "maxAgeSeconds", label: "Ask to sign in again after (seconds)", kind: "int" },
		],
	},
	{
		title: "What the provider sends",
		fields: [
			{ key: "scopes", label: "Scopes to request, besides openid", kind: "list" },
			{ key: "emailClaim", label: "Field holding the email address", kind: "text" },
			{ key: "groupsClaim", label: "Field holding the groups", kind: "text", help: "A name, or a path such as realm_access.roles." },
			{ key: "groupsSeparator", label: "Separator between groups", kind: "text", help: "Only if the groups arrive as one text, for example “; ”." },
		],
	},
	{
		title: "Token checks",
		fields: [
			{ key: "algorithms", label: "Signature algorithms accepted", kind: "list", help: "Asymmetric only (RS*, PS*, ES*, EdDSA)." },
			{ key: "clockToleranceSeconds", label: "Clock difference tolerated (seconds)", kind: "int" },
		],
	},
];

const ADVANCED_FIELDS = ADVANCED.flatMap((g) => g.fields);
const ALL_FIELDS: FieldSpec[] = [...CONNECTION, ...ACCESS, ...ADVANCED_FIELDS];
const FIELD_BY_KEY = Object.fromEntries(ALL_FIELDS.map((f) => [f.key, f]));
const labelOf = (key: string) => FIELD_BY_KEY[key]?.label ?? key;

interface RoleRow {
	group: string;
	level: number;
}
type FormValue = string | RoleRow[];
type FormState = Record<string, FormValue>;

function toForm(settings: Settings): FormState {
	const f: FormState = {};
	for (const spec of ALL_FIELDS) {
		const v = settings[spec.key];
		if (spec.kind === "roles") {
			f[spec.key] = Object.entries((v as Record<string, number> | undefined) ?? {}).map(([group, level]) => ({ group, level }));
		} else if (v === undefined) {
			f[spec.key] = "";
		} else if (spec.kind === "list") {
			f[spec.key] = (v as string[]).join(", ");
		} else if (spec.kind === "bool" || spec.kind === "tristate") {
			f[spec.key] = v ? "true" : "false";
		} else {
			f[spec.key] = String(v);
		}
	}
	return f;
}

/** Form to settings; throws a readable message on an invalid entry. */
function fromForm(form: FormState): Settings {
	const out: Settings = {};
	for (const spec of ALL_FIELDS) {
		const raw = form[spec.key];
		if (spec.kind === "roles") {
			const rows = (Array.isArray(raw) ? raw : []).map((r) => ({ ...r, group: r.group.trim() })).filter((r) => r.group);
			const names = rows.map((r) => r.group);
			const twice = names.find((n, i) => names.indexOf(n) !== i);
			if (twice) throw new Error(`The group “${twice}” is listed twice.`);
			if (rows.length) out[spec.key] = Object.fromEntries(rows.map((r) => [r.group, r.level]));
			continue;
		}
		if (raw === "" || raw === undefined) continue;
		const s = String(raw);
		switch (spec.kind) {
			case "list":
				out[spec.key] = s
					.split(",")
					.map((x) => x.trim())
					.filter(Boolean);
				break;
			case "bool":
			case "tristate":
				out[spec.key] = s === "true";
				break;
			case "int":
			case "role":
				out[spec.key] = Number(s);
				break;
			default:
				out[spec.key] = spec.key === "groupsSeparator" ? s : s.trim();
		}
	}
	return out;
}

/** A setting's value in words: role names instead of levels, On/Off, lists. */
function pretty(key: string, v: unknown): string {
	if (v === undefined || v === null || v === "") return "—";
	const spec = FIELD_BY_KEY[key];
	if (spec?.kind === "roles" && typeof v === "object") {
		return Object.entries(v as Record<string, unknown>).map(([g, l]) => `${g} → ${roleName(l)}`).join(", ") || "—";
	}
	if (spec?.kind === "role") return roleName(v);
	if (typeof v === "boolean") return spec?.kind === "tristate" ? (v ? "Always" : "Never") : v ? "On" : "Off";
	if (spec?.kind === "select") return spec.options?.find(([k]) => k === v)?.[1] ?? String(v);
	if (Array.isArray(v)) return v.join(", ") || "—";
	if (typeof v === "object") return JSON.stringify(v);
	return String(v);
}

const when = (iso: string) => new Date(iso).toLocaleString();

// ---------------------------------------------------------------------------
// UI pieces

const LINE = "var(--color-kumo-line, #d4d4d4)";
const box: React.CSSProperties = { border: `1px solid ${LINE}`, borderRadius: 10, padding: 20, marginBottom: 16 };
const row: React.CSSProperties = { display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" };
const mono: React.CSSProperties = { fontFamily: "ui-monospace, monospace", fontSize: 12, wordBreak: "break-all" };
const muted: React.CSSProperties = { opacity: 0.7, fontSize: 13 };
const cell: React.CSSProperties = { padding: "8px 8px", borderBottom: `1px solid ${LINE}`, verticalAlign: "top", fontSize: 13 };
const control: React.CSSProperties = { padding: "8px 10px", borderRadius: 8, border: `1px solid ${LINE}`, background: "transparent", color: "inherit", font: "inherit", minWidth: 0 };
const fieldLabel: React.CSSProperties = { fontSize: 14, fontWeight: 500 };
const h2: React.CSSProperties = { fontSize: 16, fontWeight: 600, margin: "0 0 4px" };
const h3: React.CSSProperties = { fontSize: 14, fontWeight: 600, margin: "0 0 2px" };

function Section({ title, description, children }: { title: string; description?: string; children: React.ReactNode }) {
	return (
		<section style={box}>
			<h2 style={h2}>{title}</h2>
			{description ? <p style={{ ...muted, margin: "0 0 14px" }}>{description}</p> : <div style={{ height: 10 }} />}
			<div style={{ display: "grid", gap: 16 }}>{children}</div>
		</section>
	);
}

function Copyable({ value }: { value: string }) {
	const [copied, setCopied] = React.useState(false);
	const copy = async () => {
		try {
			await navigator.clipboard.writeText(value);
			setCopied(true);
			setTimeout(() => setCopied(false), 1500);
		} catch {
			// Clipboard unavailable: the value stays selectable.
		}
	};
	return (
		<span style={{ ...row, gap: 6 }}>
			<code style={{ ...mono, padding: "4px 8px", borderRadius: 6, border: `1px solid ${LINE}`, userSelect: "all" }}>{value}</code>
			<Button size="sm" variant="ghost" onClick={copy}>
				{copied ? "Copied" : "Copy"}
			</Button>
		</span>
	);
}

function RolesEditor({ rows, onChange, disabled }: { rows: RoleRow[]; onChange: (rows: RoleRow[]) => void; disabled: boolean }) {
	const set = (i: number, patch: Partial<RoleRow>) => onChange(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)));
	return (
		<div style={{ display: "grid", gap: 8 }}>
			{rows.length === 0 ? <div style={muted}>No group yet. Without one, only people who were invited or already have an account can sign in.</div> : null}
			{rows.map((r, i) => (
				<div key={i} style={{ display: "grid", gridTemplateColumns: "minmax(0, 2fr) auto minmax(0, 1fr) auto", gap: 8, alignItems: "center" }}>
					<input
						aria-label="Group name"
						value={r.group}
						disabled={disabled}
						placeholder="Group name, as the provider sends it"
						onChange={(e) => set(i, { group: e.target.value })}
						style={control}
					/>
					<span style={muted}>becomes</span>
					<select aria-label="Role" value={r.level} disabled={disabled} onChange={(e) => set(i, { level: Number(e.target.value) })} style={control}>
						{ROLES.map((role) => (
							<option key={role.level} value={role.level}>
								{role.name}
							</option>
						))}
					</select>
					<Button size="sm" variant="ghost" disabled={disabled} onClick={() => onChange(rows.filter((_, j) => j !== i))}>
						Remove
					</Button>
				</div>
			))}
			{disabled ? null : (
				<div>
					<Button size="sm" variant="outline" onClick={() => onChange([...rows, { group: "", level: 40 }])}>
						Add a group
					</Button>
				</div>
			)}
			<div style={{ ...muted, fontSize: 12 }}>{ROLES.map((r) => `${r.name}: ${r.can}`).join(" · ")}</div>
		</div>
	);
}

function Field({ spec, value, onChange, locked, fallback }: { spec: FieldSpec; value: FormValue; onChange: (v: FormValue) => void; locked: boolean; fallback: unknown }) {
	const badge = locked ? <Badge variant="neutral">Set in code</Badge> : null;
	const help = spec.help ? <div style={muted}>{spec.help}</div> : null;
	const heading = (
		<div style={{ ...row, gap: 6 }}>
			<span style={fieldLabel}>{spec.label}</span>
			{badge}
		</div>
	);
	if (spec.kind === "roles") {
		return (
			<div style={{ display: "grid", gap: 6 }}>
				{heading}
				<div style={muted}>Members of a group get its role. Someone in several groups gets the highest one.</div>
				<RolesEditor rows={Array.isArray(value) ? value : []} onChange={onChange} disabled={locked} />
			</div>
		);
	}
	const v = String(value ?? "");
	if (spec.kind === "bool") {
		const checked = v === "" ? Boolean(fallback) : v === "true";
		return (
			<div style={{ display: "grid", gap: 2 }}>
				<div style={{ ...row, gap: 8 }}>
					<Switch label={spec.label} checked={checked} disabled={locked} onCheckedChange={(c: boolean) => onChange(c ? "true" : "false")} />
					{badge}
				</div>
				{help}
			</div>
		);
	}
	if (spec.kind === "select" || spec.kind === "tristate" || spec.kind === "role") {
		const options: Array<[string, string]> =
			spec.kind === "tristate"
				? [["", "Only when the provider confirms them"], ...TRUST_OPTIONS]
				: spec.kind === "role"
					? [["", `${roleName(fallback)} (default)`], ...ROLES.map((r): [string, string] => [String(r.level), `${r.name}: ${r.can}`])]
					: [["", `Default: ${spec.options?.find(([k]) => k === fallback)?.[1] ?? String(fallback ?? "")}`], ...(spec.options ?? [])];
		return (
			<label style={{ display: "grid", gap: 6 }}>
				{heading}
				<select value={v} disabled={locked} onChange={(e) => onChange(e.target.value)} style={control}>
					{options.map(([k, l]) => (
						<option key={k} value={k}>
							{l}
						</option>
					))}
				</select>
				{help}
			</label>
		);
	}
	const fallbackText = Array.isArray(fallback) ? fallback.join(", ") : fallback === undefined || fallback === null ? "" : String(fallback);
	return (
		<label style={{ display: "grid", gap: 6 }}>
			{heading}
			<input
				value={v}
				disabled={locked}
				placeholder={spec.placeholder ?? (fallbackText ? `${fallbackText} (default)` : "")}
				type={spec.kind === "int" ? "number" : spec.kind === "url" ? "url" : "text"}
				onChange={(e) => onChange(e.target.value)}
				style={control}
			/>
			{help}
		</label>
	);
}

function Step({ state, title, children }: { state: "done" | "todo" | "info"; title: string; children?: React.ReactNode }) {
	const colour = state === "done" ? "#16a34a" : state === "todo" ? "#d97706" : "currentColor";
	return (
		<li style={{ display: "grid", gridTemplateColumns: "22px minmax(0, 1fr)", gap: 10, alignItems: "start" }}>
			<span
				aria-hidden
				style={{ width: 20, height: 20, borderRadius: 10, border: `2px solid ${colour}`, color: state === "done" ? "#fff" : colour, background: state === "done" ? colour : "transparent", fontSize: 12, lineHeight: "16px", textAlign: "center", fontWeight: 700, opacity: state === "info" ? 0.6 : 1, marginTop: 1 }}
			>
				{state === "done" ? "✓" : state === "todo" ? "!" : "i"}
			</span>
			<div style={{ display: "grid", gap: 4 }}>
				<div style={fieldLabel}>
					{title} <span style={{ ...muted, fontWeight: 400 }}>{state === "done" ? "· done" : state === "todo" ? "· to do" : ""}</span>
				</div>
				{children}
			</div>
		</li>
	);
}

// ---------------------------------------------------------------------------
// Page

type Tab = "settings" | "history" | "log";

export function SettingsPage() {
	const [tab, setTab] = React.useState<Tab>("settings");
	const [config, setConfig] = React.useState<ConfigResponse | null>(null);
	const [error, setError] = React.useState<string | null>(null);

	const reload = React.useCallback(async () => {
		try {
			setConfig(await api<ConfigResponse>("config"));
			setError(null);
		} catch (e) {
			setError(e instanceof Error ? e.message : String(e));
		}
	}, []);
	React.useEffect(() => {
		void reload();
	}, [reload]);

	const tabs: Array<[Tab, string]> = [
		["settings", "Settings"],
		["history", "History"],
		["log", "Activity"],
	];
	return (
		<div style={{ maxWidth: 860, padding: 16 }}>
			<h1 style={{ fontSize: 22, fontWeight: 600, margin: "0 0 4px" }}>Single sign-on</h1>
			<p style={{ ...muted, margin: "0 0 16px" }}>Let people sign in to this site with your organisation's accounts (OpenID Connect).</p>
			<div style={{ display: "flex", gap: 4, borderBottom: `1px solid ${LINE}`, marginBottom: 20 }}>
				{tabs.map(([t, label]) => (
					<button
						key={t}
						type="button"
						onClick={() => setTab(t)}
						style={{ padding: "8px 14px", border: "none", background: "none", color: "inherit", font: "inherit", cursor: "pointer", fontWeight: tab === t ? 600 : 400, opacity: tab === t ? 1 : 0.7, borderBottom: tab === t ? "2px solid currentColor" : "2px solid transparent", marginBottom: -1 }}
					>
						{label}
					</button>
				))}
			</div>
			{error ? <Banner variant="error" title="Could not load" description={error} /> : null}
			{!config && !error ? <p>Loading…</p> : null}
			{config && tab === "settings" ? <SettingsTab config={config} onSaved={reload} /> : null}
			{config && tab === "history" ? <HistoryTab config={config} onRestored={reload} /> : null}
			{config && tab === "log" ? <LogTab /> : null}
		</div>
	);
}

function SettingsTab({ config, onSaved }: { config: ConfigResponse; onSaved: () => Promise<void> }) {
	const [form, setForm] = React.useState<FormState>(() => toForm(config.settings));
	const [note, setNote] = React.useState("");
	const [busy, setBusy] = React.useState<"save" | "test" | null>(null);
	const [message, setMessage] = React.useState<{ variant: "default" | "error" | "alert"; text: string } | null>(null);
	const [checks, setChecks] = React.useState<Check[] | null>(null);
	const [issuerChange, setIssuerChange] = React.useState<string | null>(null);
	React.useEffect(() => setForm(toForm(config.settings)), [config]);

	const draft = (): Settings | null => {
		try {
			return fromForm(form);
		} catch (e) {
			setMessage({ variant: "error", text: e instanceof Error ? e.message : String(e) });
			return null;
		}
	};

	const save = async (confirmIssuerChange = false) => {
		const settings = draft();
		if (!settings) return;
		setBusy("save");
		setMessage(null);
		setIssuerChange(null);
		try {
			const r = await api<{ revision: number }>("config", {
				method: "PUT",
				body: JSON.stringify({ settings, baseRevision: config.revision, note: note || undefined, ...(confirmIssuerChange ? { confirmIssuerChange: true } : {}) }),
			});
			setNote("");
			setMessage({ variant: "default", text: `Saved (version ${r.revision}). The change is already in effect.` });
			await onSaved();
		} catch (e) {
			const warning = issuerChangeOf(e);
			if (warning) setIssuerChange(warning);
			else setMessage({ variant: "error", text: e instanceof Error ? e.message : String(e) });
		} finally {
			setBusy(null);
		}
	};

	const test = async () => {
		const settings = draft();
		if (!settings) return;
		setBusy("test");
		setChecks(null);
		setMessage(null);
		try {
			const r = await api<{ ok: boolean; checks: Check[] }>("test", { method: "POST", body: JSON.stringify({ settings }) });
			setChecks(r.checks);
		} catch (e) {
			setChecks([{ id: "test", ok: false, level: "error", message: e instanceof Error ? e.message : String(e) }]);
		} finally {
			setBusy(null);
		}
	};

	const lockedKeys = Object.keys(config.locked);
	const lockedForm = React.useMemo(() => toForm(config.locked), [config.locked]);
	const copyCodeValues = () => {
		setForm((f) => ({ ...f, ...Object.fromEntries(lockedKeys.map((k) => [k, lockedForm[k] ?? ""])) }));
		setNote((n) => n || "Copy options from code");
		setMessage({ variant: "default", text: "Values copied from the code. Save to keep them here." });
	};

	const field = (spec: FieldSpec) => {
		const locked = spec.key in config.locked;
		return (
			<Field
				key={spec.key}
				spec={spec}
				value={locked ? (lockedForm[spec.key] ?? "") : (form[spec.key] ?? "")}
				locked={locked}
				fallback={config.defaults[spec.key]}
				onChange={(v) => setForm((f) => ({ ...f, [spec.key]: v }))}
			/>
		);
	};

	// What is saved (code options included): the checklist describes the running site.
	const saved: Settings = { ...config.settings, ...config.locked };
	const method = String(saved.tokenEndpointAuthMethod ?? config.defaults.tokenEndpointAuthMethod);
	const usesKey = method === "private_key_jwt" || (saved.signedRequestObject ?? config.defaults.signedRequestObject) === true;
	const usesSecret = method !== "private_key_jwt";
	const key = config.credentials.privateKey;
	const keyOk = Boolean(key && "kid" in key);
	const hasIssuer = Boolean(saved.issuer);
	const hasClientId = Boolean(config.credentials.clientIdFromEnv || saved.clientId);
	const hasSecrets = (!usesKey || keyOk) && (!usesSecret || config.credentials.clientSecretSet);
	const groupCount = Object.keys((saved.roleMapping as object | undefined) ?? {}).length + ((saved.allowedGroups as unknown[] | undefined)?.length ?? 0);
	const todo = [hasIssuer, hasClientId, hasSecrets].filter((x) => !x).length;
	const active = config.ready && !config.configError;

	const ssoOnlyWanted = "ssoOnly" in config.locked ? config.locked.ssoOnly === true : form.ssoOnly === "true";
	let dirty = false;
	try {
		dirty = JSON.stringify(fromForm(form)) !== JSON.stringify(fromForm(toForm(config.settings)));
	} catch {
		dirty = true;
	}
	const advancedSet = ADVANCED_FIELDS.filter((f) => f.key in config.locked || (form[f.key] ?? "") !== "").length;
	const failed = checks?.filter((c) => !c.ok && c.level === "error").length ?? 0;

	return (
		<>
			<section style={{ ...box, borderWidth: 2, borderColor: active ? "#16a34a" : "#d97706" }}>
				<div style={{ ...row, justifyContent: "space-between" }}>
					<h2 style={{ ...h2, margin: 0 }}>{active ? "Single sign-on is working" : "Single sign-on is not working yet"}</h2>
					<Badge variant={active ? "success" : "warning"}>{active ? "Active" : todo > 0 ? `${todo} step${todo > 1 ? "s" : ""} left` : "Not active"}</Badge>
				</div>
				<p style={{ ...muted, margin: "4px 0 14px" }}>
					{active
						? `The sign-in page shows a “${String(config.effective?.label ?? "SSO")}” button.`
						: (config.configError && hasIssuer ? `${config.configError}. ` : "") + "Here is what it needs, in order."}
				</p>
				<ol style={{ listStyle: "none", padding: 0, margin: 0, display: "grid", gap: 14 }}>
					<Step state={hasIssuer ? "done" : "todo"} title="1. The address of your identity provider">
						{hasIssuer ? <div style={mono}>{String(saved.issuer)}</div> : <div style={muted}>Enter it under Connection below, then save.</div>}
					</Step>
					<Step state={hasClientId ? "done" : "todo"} title="2. This site registered at the provider">
						<div style={muted}>Ask the provider's administrator to register this site as a client (“relying party”) with this return address, and to give you the client ID:</div>
						<Copyable value={config.urls.redirectUri} />
						{hasClientId ? <div style={muted}>Client ID: <span style={mono}>{String(config.credentials.clientIdFromEnv ?? saved.clientId)}</span></div> : <div style={muted}>Then enter the client ID under Connection below.</div>}
					</Step>
					<Step state={hasSecrets ? "done" : "todo"} title={usesKey && !usesSecret ? "3. The site's private key" : "3. The secret shared with the provider"}>
						<div style={muted}>Secrets are never typed into this page. They are stored with the site's hosting settings, where only the server can read them.</div>
						{usesSecret ? (
							<div style={{ ...row, gap: 6 }}>
								<span style={muted}>Client secret, stored as</span> <code style={mono}>{config.envVars.clientSecret}</code>
								<Badge variant={config.credentials.clientSecretSet ? "success" : "warning"}>{config.credentials.clientSecretSet ? "present" : "missing"}</Badge>
							</div>
						) : null}
						{usesKey ? (
							<>
								<div style={{ ...row, gap: 6 }}>
									<span style={muted}>Private key, stored as</span> <code style={mono}>{config.envVars.privateKey}</code>
									{key && "kid" in key ? <Badge variant="success">{`present (${key.kid}, ${key.alg})`}</Badge> : key && "error" in key ? <Badge variant="error">{key.error}</Badge> : <Badge variant="warning">missing</Badge>}
								</div>
								<div style={muted}>The provider reads the matching public key at:</div>
								<Copyable value={config.urls.jwksUri} />
							</>
						) : null}
						{hasSecrets ? null : <div style={muted}>On Cloudflare: Workers → this site → Settings → Variables and secrets, or <code style={mono}>npx wrangler secret put {usesSecret ? config.envVars.clientSecret : config.envVars.privateKey}</code>. Then reload this page.</div>}
					</Step>
					<Step state={groupCount > 0 ? "done" : "info"} title="4. Who may sign in">
						<div style={muted}>
							{groupCount > 0
								? `${groupCount} group${groupCount > 1 ? "s" : ""} of your directory may sign in. Manage them under “Who can sign in” below.`
								: "Optional. No group is listed yet: only people who were invited or already have an account can sign in. Add groups under “Who can sign in” below."}
						</div>
					</Step>
				</ol>
				<div style={{ ...row, marginTop: 16 }}>
					<Button variant="secondary" onClick={test} disabled={busy !== null || !(hasIssuer || form.issuer)}>
						{busy === "test" ? "Testing…" : "Test the connection"}
					</Button>
					<span style={muted}>Contacts the provider with the settings shown below, saved or not. Nothing is changed.</span>
				</div>
				{checks ? (
					<div style={{ marginTop: 12 }}>
						<div style={fieldLabel}>{failed > 0 ? `${failed} problem${failed > 1 ? "s" : ""} found` : "The provider answers and is compatible"}</div>
						<ul style={{ margin: "8px 0 0", paddingLeft: 0, listStyle: "none", display: "grid", gap: 6 }}>
							{checks.map((c) => (
								<li key={c.id + c.message} style={{ ...row, alignItems: "flex-start", flexWrap: "nowrap" }}>
									<Badge variant={c.ok ? "success" : c.level === "error" ? "error" : "warning"}>{c.ok ? "OK" : c.level === "error" ? "Problem" : "Advice"}</Badge>
									<span style={{ fontSize: 13 }}>{c.message}</span>
								</li>
							))}
						</ul>
					</div>
				) : null}
			</section>

			{lockedKeys.length > 0 ? (
				<Section
					title="Some settings are fixed in the site's code"
					description="They are marked “Set in code” and cannot be changed here. To manage them from this page: copy them, save, then have them removed from the site's configuration."
				>
					<div style={row}>
						<Button variant="outline" onClick={copyCodeValues} disabled={busy !== null}>
							Copy the values from the code
						</Button>
						<span style={muted}>{lockedKeys.map(labelOf).join(", ")}</span>
					</div>
				</Section>
			) : null}

			<Section title="Connection" description="Where people are sent to sign in.">
				{CONNECTION.map(field)}
			</Section>

			<Section title="Who can sign in" description="Decide who gets an account on this site, and what they may do, from the groups of your directory.">
				{ACCESS.map(field)}
				{ssoOnlyWanted && !config.guardInstalled ? (
					<Banner
						variant="alert"
						title="“Only with single sign-on” is not enforced on this site"
						description="It needs one more line in the site's configuration: oidcGuard() in the Astro integrations, after emdash(). Until the site is redeployed with it, passkeys and other sign-in methods keep working for these accounts."
					/>
				) : null}
			</Section>

			<details style={{ ...box, padding: 0 }}>
				<summary style={{ padding: 20, cursor: "pointer", fontSize: 16, fontWeight: 600 }}>
					Advanced settings <span style={{ ...muted, fontWeight: 400 }}>· rarely needed{advancedSet > 0 ? ` · ${advancedSet} changed from the default` : ""}</span>
				</summary>
				<div style={{ padding: "0 20px 20px", display: "grid", gap: 24 }}>
					{ADVANCED.map((group) => (
						<div key={group.title} style={{ display: "grid", gap: 14 }}>
							<div>
								<h3 style={h3}>{group.title}</h3>
								{group.description ? <div style={muted}>{group.description}</div> : null}
							</div>
							{group.fields.map(field)}
						</div>
					))}
				</div>
			</details>

			<section style={box}>
				<label style={{ display: "grid", gap: 6 }}>
					<span style={fieldLabel}>Note about this change (optional)</span>
					<input value={note} onChange={(e) => setNote(e.target.value)} placeholder="For example: add the editors group" style={control} />
					<span style={muted}>Shown in the history, so a change can be understood and undone later.</span>
				</label>
				<div style={{ ...row, marginTop: 14 }}>
					<Button variant="primary" onClick={() => save()} disabled={busy !== null || !dirty}>
						{busy === "save" ? "Saving…" : "Save"}
					</Button>
					<span style={muted}>{dirty ? "Unsaved changes." : "No changes to save."}</span>
				</div>
				{issuerChange ? (
					<div style={{ marginTop: 12 }}>
						<Banner variant="alert" title="Not saved: this changes the provider address" description={issuerChange} />
						<div style={{ ...row, marginTop: 8 }}>
							<Button variant="destructive" onClick={() => save(true)} disabled={busy !== null}>
								Same directory: change the address and save
							</Button>
							<Button variant="ghost" onClick={() => setIssuerChange(null)}>
								Cancel
							</Button>
						</div>
					</div>
				) : null}
				{message ? (
					<div style={{ marginTop: 12 }}>
						<Banner variant={message.variant} description={message.text} />
					</div>
				) : null}
			</section>
		</>
	);
}

function HistoryTab({ config, onRestored }: { config: ConfigResponse; onRestored: () => Promise<void> }) {
	const [items, setItems] = React.useState<Revision[]>([]);
	const [cursor, setCursor] = React.useState<string | undefined>();
	const [open, setOpen] = React.useState<number | null>(null);
	const [confirm, setConfirm] = React.useState<number | null>(null);
	const [message, setMessage] = React.useState<{ variant: "default" | "error"; text: string } | null>(null);
	const [issuerChange, setIssuerChange] = React.useState<{ revision: number; text: string } | null>(null);

	const load = React.useCallback(async (next?: string) => {
		const r = await api<{ items: Revision[]; cursor?: string }>(`history${next ? `?cursor=${encodeURIComponent(next)}` : ""}`);
		setItems((old) => (next ? [...old, ...r.items] : r.items));
		setCursor(r.cursor);
	}, []);
	React.useEffect(() => {
		load().catch((e) => setMessage({ variant: "error", text: String(e instanceof Error ? e.message : e) }));
	}, [load, config.revision]);

	const restore = async (revision: number, confirmIssuerChange = false) => {
		try {
			const r = await api<{ revision: number }>("restore", {
				method: "POST",
				body: JSON.stringify({ revision, baseRevision: config.revision, ...(confirmIssuerChange ? { confirmIssuerChange: true } : {}) }),
			});
			setMessage({ variant: "default", text: `Version ${revision} is active again (saved as version ${r.revision}).` });
			setConfirm(null);
			setIssuerChange(null);
			await onRestored();
		} catch (e) {
			const warning = issuerChangeOf(e);
			if (warning) setIssuerChange({ revision, text: warning });
			else setMessage({ variant: "error", text: e instanceof Error ? e.message : String(e) });
		}
	};

	if (items.length === 0) return <p style={muted}>Nothing has been saved from this page yet. Every save will appear here and can be brought back.</p>;
	const issuerWarning = issuerChange ? (
		<div style={{ marginBottom: 12 }}>
			<Banner variant="alert" title={`Version ${issuerChange.revision} not restored: it changes the provider address`} description={issuerChange.text} />
			<div style={{ ...row, marginTop: 8 }}>
				<Button variant="destructive" onClick={() => restore(issuerChange.revision, true)}>
					Same directory: change the address and restore
				</Button>
				<Button variant="ghost" onClick={() => setIssuerChange(null)}>
					Cancel
				</Button>
			</div>
		</div>
	) : null;
	return (
		<>
			{issuerWarning}
			{message ? <Banner variant={message.variant} description={message.text} /> : null}
			<p style={{ ...muted, margin: "0 0 4px" }}>Every save is kept. Restoring a version saves it again as the newest one, so nothing is lost.</p>
			<table style={{ width: "100%", borderCollapse: "collapse", marginTop: 12 }}>
				<thead>
					<tr>
						{["Version", "Date", "By", "What changed", ""].map((h) => (
							<th key={h} style={{ ...cell, textAlign: "left", fontWeight: 600 }}>
								{h}
							</th>
						))}
					</tr>
				</thead>
				<tbody>
					{items.map((r, i) => {
						const previous = items[i + 1];
						return (
							<React.Fragment key={r.revision}>
								<tr>
									<td style={cell}>
										{r.revision} {r.revision === config.revision ? <Badge variant="success">in use</Badge> : null}
									</td>
									<td style={cell}>{when(r.at)}</td>
									<td style={cell}>{r.by?.email ?? r.by?.id ?? "—"}</td>
									<td style={cell}>
										{r.action === "restore" ? `Version ${r.restoredFrom} restored` : previous ? diffKeys(previous.settings, r.settings).map(labelOf).join(", ") || "Nothing" : "First settings"}
										{r.note ? <div style={muted}>“{r.note}”</div> : null}
									</td>
									<td style={{ ...cell, whiteSpace: "nowrap" }}>
										<Button size="sm" variant="ghost" onClick={() => setOpen(open === r.revision ? null : r.revision)}>
											{open === r.revision ? "Hide" : "Details"}
										</Button>
										{r.revision !== config.revision ? (
											confirm === r.revision ? (
												<>
													<Button size="sm" variant="destructive" onClick={() => restore(r.revision)}>
														Yes, use version {r.revision} again
													</Button>
													<Button size="sm" variant="ghost" onClick={() => setConfirm(null)}>
														Cancel
													</Button>
												</>
											) : (
												<Button size="sm" variant="outline" onClick={() => setConfirm(r.revision)}>
													Restore
												</Button>
											)
										) : null}
									</td>
								</tr>
								{open === r.revision ? (
									<tr>
										<td colSpan={5} style={cell}>
											<table style={{ borderCollapse: "collapse" }}>
												<tbody>
													{Object.entries(r.settings).map(([k, v]) => (
														<tr key={k}>
															<td style={{ ...cell, ...muted }}>{labelOf(k)}</td>
															<td style={cell}>{pretty(k, v)}</td>
														</tr>
													))}
												</tbody>
											</table>
										</td>
									</tr>
								) : null}
							</React.Fragment>
						);
					})}
				</tbody>
			</table>
			{cursor ? (
				<div style={{ marginTop: 12 }}>
					<Button variant="ghost" onClick={() => load(cursor)}>
						Older versions
					</Button>
				</div>
			) : null}
		</>
	);
}

function diffKeys(a: Settings, b: Settings): string[] {
	return [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k])).sort();
}

const FILTERS: Array<[string, string]> = [
	["", "Everything"],
	["signin.", "Sign-ins"],
	["signin.refused", "Refused"],
	["signin.error", "Errors"],
	["config.", "Settings changes"],
];

const EVENT_LABELS: Record<string, [string, "success" | "warning" | "error" | "info"]> = {
	"signin.success": ["Signed in", "success"],
	"signin.refused": ["Refused", "warning"],
	"signin.error": ["Error", "error"],
	"config.saved": ["Settings saved", "info"],
	"config.restored": ["Settings restored", "info"],
};

/** Why a sign-in did not go through, in words. */
const CODE_HELP: Record<string, string> = {
	not_in_group: "The person is in none of the groups that may sign up.",
	not_allowed: "The person is in none of the groups allowed to sign in.",
	setup_requires_admin_group: "Only a member of an Admin group can complete the site's first setup.",
	account_disabled: "The account is disabled on this site.",
	oidc_denied: "The provider refused or the person cancelled.",
	invalid_state: "The sign-in expired or was finished in another browser.",
	invalid_issuer: "The answer did not come from the configured provider.",
	oidc_token_invalid: "The provider's answer could not be verified.",
	sso_required: "This account is linked to single sign-on and tried another sign-in method.",
	signup_not_allowed: "No account exists for this person and none may be created.",
};

const DETAIL_LABELS: Record<string, string> = {
	ip: "IP address",
	userId: "Account",
	role: "Role",
	groupsReceived: "Groups received from the provider",
	groupsMatched: "Groups recognised",
	groups: "Group names received",
	emailVerifiedClaim: "Email verified, according to the provider",
	emailVerified: "Email treated as verified",
	changed: "Settings changed",
	restoredFrom: "Restored from version",
	issuerChange: "Provider address changed",
};

function detailValue(key: string, v: unknown): string {
	if (key === "role") return roleName(v);
	if (key === "changed" && Array.isArray(v)) return v.map((k) => labelOf(String(k))).join(", ") || "Nothing";
	if (key === "issuerChange" && v && typeof v === "object") return `${String((v as { from?: unknown }).from)} → ${String((v as { to?: unknown }).to)}`;
	if (typeof v === "boolean") return v ? "Yes" : "No";
	if (Array.isArray(v)) return v.join(", ") || "None";
	if (v && typeof v === "object") return JSON.stringify(v);
	return String(v);
}

function LogTab() {
	const [type, setType] = React.useState("");
	const [items, setItems] = React.useState<OidcEvent[]>([]);
	const [cursor, setCursor] = React.useState<string | undefined>();
	const [open, setOpen] = React.useState<number | null>(null);
	const [error, setError] = React.useState<string | null>(null);

	const load = React.useCallback(
		async (next?: string) => {
			const q = new URLSearchParams();
			if (type) q.set("type", type);
			if (next) q.set("cursor", next);
			const r = await api<{ items: OidcEvent[]; cursor?: string }>(`events?${q}`);
			setItems((old) => (next ? [...old, ...r.items] : r.items));
			setCursor(r.cursor);
		},
		[type],
	);
	React.useEffect(() => {
		setOpen(null);
		load().catch((e) => setError(String(e instanceof Error ? e.message : e)));
	}, [load]);

	return (
		<>
			<div style={row}>
				{FILTERS.map(([k, l]) => (
					<Button key={k} size="sm" variant={type === k ? "primary" : "ghost"} onClick={() => setType(k)}>
						{l}
					</Button>
				))}
				<Button size="sm" variant="outline" onClick={() => load()}>
					Refresh
				</Button>
			</div>
			<p style={muted}>Sign-ins and settings changes of the last 90 days. Passwords, tokens and secrets are never recorded. Click a line for details.</p>
			{error ? <Banner variant="error" description={error} /> : null}
			{items.length === 0 ? <p style={muted}>Nothing to show.</p> : null}
			<table style={{ width: "100%", borderCollapse: "collapse" }}>
				<tbody>
					{items.map((e, i) => {
						const [label, variant] = EVENT_LABELS[e.type] ?? [e.type, "info"];
						const details = Object.entries({ ip: e.ip, userId: e.userId, ...e.details }).filter(([, v]) => v !== undefined);
						return (
							<React.Fragment key={e.at + i}>
								<tr onClick={() => setOpen(open === i ? null : i)} style={{ cursor: "pointer" }}>
									<td style={{ ...cell, whiteSpace: "nowrap" }}>{when(e.at)}</td>
									<td style={cell}>
										<Badge variant={variant}>{label}</Badge>
									</td>
									<td style={cell}>{e.type.startsWith("config.") ? `${e.actor?.email ?? e.actor?.id ?? "—"} · version ${e.revision}` : (e.email ?? "—")}</td>
									<td style={cell}>{e.code ? (CODE_HELP[e.code] ?? e.message ?? e.code) : (e.message ?? "")}</td>
								</tr>
								{open === i ? (
									<tr>
										<td colSpan={4} style={cell}>
											<table style={{ borderCollapse: "collapse" }}>
												<tbody>
													{e.code ? (
														<tr>
															<td style={{ ...cell, ...muted, borderBottom: "none" }}>Reason</td>
															<td style={{ ...cell, borderBottom: "none" }}>
																<span style={mono}>{e.code}</span> {e.message ? `· ${e.message}` : ""}
															</td>
														</tr>
													) : null}
													{details.map(([k, v]) => (
														<tr key={k}>
															<td style={{ ...cell, ...muted, borderBottom: "none" }}>{DETAIL_LABELS[k] ?? k}</td>
															<td style={{ ...cell, borderBottom: "none" }}>{detailValue(k, v)}</td>
														</tr>
													))}
												</tbody>
											</table>
										</td>
									</tr>
								) : null}
							</React.Fragment>
						);
					})}
				</tbody>
			</table>
			{cursor ? (
				<div style={{ marginTop: 12 }}>
					<Button variant="ghost" onClick={() => load(cursor)}>
						Older events
					</Button>
				</div>
			) : null}
		</>
	);
}

export const pages: Record<string, React.ComponentType> = {
	"/settings": SettingsPage,
};
