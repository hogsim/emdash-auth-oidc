/**
 * Login button for the EmDash admin (login page, setup wizard, invites).
 *
 * The admin renders `<LoginButton />` without the provider's label, so the
 * button reads it from the provider's public info route.
 */

import { LinkButton } from "@cloudflare/kumo";
import * as React from "react";

const LOGIN = "/_emdash/api/auth/oidc/login";
const INFO = "/_emdash/api/auth/oidc/info";

function KeyIcon({ className }: { className?: string }) {
	return (
		<svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} aria-hidden="true">
			<circle cx="8" cy="15" r="4" />
			<path d="M10.85 12.15 19 4M18 5l2 2M15 8l2 2" />
		</svg>
	);
}

export function LoginButton({ inviteToken }: { inviteToken?: string } = {}) {
	const [label, setLabel] = React.useState("SSO");
	React.useEffect(() => {
		let live = true;
		fetch(INFO)
			.then((r) => (r.ok ? r.json() : null))
			.then((d: { label?: unknown } | null) => {
				if (live && typeof d?.label === "string" && d.label) setLabel(d.label);
			})
			.catch(() => {});
		return () => {
			live = false;
		};
	}, []);
	const href = inviteToken ? `${LOGIN}?invite=${encodeURIComponent(inviteToken)}` : LOGIN;
	return (
		<LinkButton href={href} variant="outline" className="w-full justify-center">
			<KeyIcon className="h-5 w-5" />
			<span>{label}</span>
		</LinkButton>
	);
}
