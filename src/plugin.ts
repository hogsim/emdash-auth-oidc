/**
 * Runtime entry of the admin-page plugin (`oidcAdmin()`). The plugin only
 * contributes the admin page; it has no hooks, routes or capabilities.
 */

import { definePlugin } from "emdash";

import { ADMIN_PAGES, ADMIN_PLUGIN_ID, VERSION } from "./plugin-meta.js";

export function createPlugin() {
	return definePlugin({
		id: ADMIN_PLUGIN_ID,
		version: VERSION,
		capabilities: [],
		admin: { pages: ADMIN_PAGES },
	});
}

export default createPlugin;
