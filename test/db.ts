/** Fresh in-memory EmDash 1.7 database (real migrations, SQLite). */

import { runMigrations } from "emdash/db";
import { createDialect } from "emdash/db/sqlite";
import { Kysely } from "kysely";

export async function freshDb(): Promise<Kysely<any>> {
	const db = new Kysely<any>({ dialect: createDialect({ url: "file::memory:" }) });
	await runMigrations(db as never);
	return db;
}
