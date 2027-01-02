import { readdirSync, readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

import { drizzle } from 'drizzle-orm/sqlite-proxy';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
	epochMillisecondsSchema,
	uuid7Schema,
	type AtomicRunOutcome,
	type AtomicStatementGroup,
	type SignInPlatform,
} from '#sign-in-core/contracts/sign-in-platform';
import { fleetPermissionPolicyDigest } from '#sign-in-core/organizations/fleet-permission-policy-digest';
import { organizationIdSchema, personIdSchema } from '#sign-in-core/storage/models/sign-in-store';
import { signInSchema } from '#sign-in-core/storage/sign-in-schema';
import { createSignInStore } from '#sign-in-core/storage/sign-in-store';

const organizationId = organizationIdSchema.parse('22222222-2222-7222-8222-222222222222');
const personId = personIdSchema.parse('22222222-2222-7222-8222-222222222223');
const sessionId = uuid7Schema.parse('22222222-2222-7222-8222-222222222224');
const subjectId = uuid7Schema.parse('22222222-2222-7222-8222-222222222225');
const nowMs = 2_208_988_800_000;
const sqlParamSchema = z.array(z.union([z.number(), z.string(), z.null()]));

describe('readCliOrSessionPersonFleetSnapshot D1 batching', () => {
	it('batches readCliOrSessionPersonFleetSnapshot with unique D1 aliases and strict revoked precedence', async () => {
		const sqlite = new DatabaseSync(':memory:');
		try {
			const migrations = 'packages/sign-in-core/drizzle';
			for (const file of readdirSync(migrations)
				.filter((name) => name.endsWith('.sql'))
				.toSorted())
				sqlite.exec(readFileSync(`${migrations}/${file}`, 'utf8'));

			let idSequence = 100;
			let inBatch = false;
			let roundTrips = 0;
			const readBatches: number[] = [];
			const resetCounters = (): void => {
				roundTrips = 0;
				readBatches.length = 0;
			};

			const database = drizzle(
				async (sql, params) => {
					if (!inBatch) roundTrips += 1;
					const statement = sqlite.prepare(sql);
					if (inBatch && /^\s*select\b/iu.test(sql)) {
						const cols = statement.columns().map((column) => column.name);
						const dups = cols.filter((name, index) => cols.indexOf(name) !== index);
						if (dups.length > 0)
							throw new Error(`Duplicate SQL column names in D1 batch: ${dups.join(', ')}`);
					}
					statement.setReturnArrays(true);
					return { rows: statement.all(...sqlParamSchema.parse(params)) };
				},
				{ schema: signInSchema },
			);

			const runTransactionBatch = async (
				mode: 'deferred' | 'immediate',
				group: AtomicStatementGroup,
			): Promise<AtomicRunOutcome> => {
				roundTrips += 1;
				if (mode === 'deferred') readBatches.push(group.length);
				inBatch = true;
				sqlite.exec(mode === 'deferred' ? 'BEGIN DEFERRED' : 'BEGIN IMMEDIATE');
				try {
					const rows = await Promise.all(
						group.map(async (statement) => z.array(z.unknown()).parse(await statement.all())),
					);
					sqlite.exec('COMMIT');
					return { kind: 'committed', rows };
				} catch {
					sqlite.exec('ROLLBACK');
					return { kind: 'failed', reason: 'database-error' };
				} finally {
					inBatch = false;
				}
			};

			const platform: SignInPlatform = {
				requestLimiter: { allow: async () => ({ kind: 'allowed' }) },
				clock: { now: () => epochMillisecondsSchema.parse(nowMs) },
				deadlines: {
					start: () => ({ signal: new AbortController().signal, cancel: (): void => undefined }),
				},
				ids: {
					nextId: () => {
						idSequence += 1;
						return uuid7Schema.parse(
							`11111111-1111-7111-8111-${String(idSequence).padStart(12, '0')}`,
						);
					},
				},
				runAtomically: (group) => runTransactionBatch('immediate', group),
				runReadBatch: (group) => runTransactionBatch('deferred', group),
				centralClient: {
					readStatementDigest: async () => ({ kind: 'unavailable', reason: 'unavailable' }),
					pushAuthorizationRevision: async () => ({ kind: 'unknown', reason: 'unavailable' }),
					provisionOrganization: async () => ({ kind: 'unknown', reason: 'unavailable' }),
				},
				log: (): void => undefined,
				crypto: globalThis.crypto,
			};

			sqlite
				.prepare(
					"INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt,twoFactorEnabled) VALUES(?,'Owner','owner@example.invalid',1,0,0,1)",
				)
				.run(personId);
			sqlite
				.prepare(
					"INSERT INTO organization(id,name,slug,createdAt,fleetState) VALUES(?,'primary-org','primary-org',0,'ready')",
				)
				.run(organizationId);
			sqlite
				.prepare(
					"INSERT INTO member(id,organizationId,userId,role,createdAt) VALUES('member-primary',?,?,'owner',0)",
				)
				.run(organizationId, personId);
			sqlite
				.prepare(
					"INSERT INTO organization_authorization_revisions(id,revision,state,permission_policy_digest,acknowledged_revision,next_attempt_at,created_at,updated_at) VALUES(?,7,'active',?,7,0,0,0)",
				)
				.run(organizationId, fleetPermissionPolicyDigest);
			sqlite
				.prepare(
					"INSERT INTO person_organization_authorization_revisions(id,organization_id,person_id,revision,state,acknowledged_revision,next_attempt_at,created_at,updated_at) VALUES(?,?,?,3,'inactive',3,0,0,0)",
				)
				.run(subjectId, organizationId, personId);
			sqlite
				.prepare(
					"INSERT INTO session(id,userId,activeOrganizationId,token,expiresAt,createdAt,updatedAt) VALUES(?,?,?,'sample-session-token',?,0,0)",
				)
				.run(sessionId, personId, organizationId, nowMs + 3_600_000);
			sqlite
				.prepare(
					"INSERT INTO oauthClient(id,clientId,name,redirectUris,createdAt,updatedAt) VALUES('cli-client','owner-fleet-cli-local','CLI','[\"http://127.0.0.1/callback\"]',0,0)",
				)
				.run();

			const liveId = uuid7Schema.parse('33333333-3333-7333-8333-333333333331');
			const revokedId = uuid7Schema.parse('33333333-3333-7333-8333-333333333332');
			const approvingLiveId = uuid7Schema.parse('33333333-3333-7333-8333-333333333333');
			const approvingRevokedId = uuid7Schema.parse('33333333-3333-7333-8333-333333333334');
			const insertLogin = sqlite.prepare(
				"INSERT INTO person_cli_login(id,user_id,client_id,organization_id,dpop_jkt,approving_session_id,expires_at,revoked_at,created_at,updated_at) VALUES(?,?,'owner-fleet-cli-local',?,?,?,?,?,0,0)",
			);
			for (const [id, jkt, revokedAt] of [
				[liveId, 'jkt-live', null],
				[revokedId, 'jkt-revoked', nowMs - 1_000],
				[approvingLiveId, 'jkt-approving-live', null],
				[approvingRevokedId, 'jkt-approving-revoked', nowMs - 1_000],
			] as const)
				insertLogin.run(id, personId, organizationId, jkt, sessionId, nowMs + 60_000, revokedAt);

			const store = createSignInStore({
				openDatabase: () => database,
				platform,
				ownerEmail: 'owner@example.invalid',
			});
			const auth = store.authorizations;
			const expectedAuthorities = {
				subject: { id: subjectId, revision: 3, state: 'inactive' },
				organizationFence: { revision: 7, state: 'active' },
			};

			resetCounters();
			const modern = await auth.readCliOrSessionPersonFleetSnapshot(
				personId,
				liveId,
				organizationId,
				'jkt-live',
			);
			expect(roundTrips).toBe(1);
			expect(readBatches).toEqual([3]);
			expect(modern).toMatchObject({ kind: 'available', value: expectedAuthorities });

			resetCounters();
			const legacy = await auth.readCliOrSessionPersonFleetSnapshot(
				personId,
				sessionId,
				organizationId,
				'jkt-approving-live',
			);
			expect(roundTrips).toBe(1);
			expect(legacy).toMatchObject({ kind: 'available', value: expectedAuthorities });

			resetCounters();
			const fallback = await auth.readCliOrSessionPersonFleetSnapshot(
				personId,
				sessionId,
				organizationId,
				'jkt-unmatched',
			);
			expect(roundTrips).toBe(1);
			expect(fallback).toMatchObject({ kind: 'available', value: expectedAuthorities });

			const revokedNamed = await auth.readCliOrSessionPersonFleetSnapshot(
				personId,
				revokedId,
				organizationId,
				'jkt-revoked',
			);
			expect(revokedNamed).toEqual({ kind: 'available', value: null });
			expect(
				await auth.readCliOrSessionPersonFleetSnapshot(
					personId,
					sessionId,
					organizationId,
					'jkt-approving-revoked',
				),
			).toEqual({ kind: 'available', value: null });

			const { runReadBatch: _ignoredBatch, ...sequentialPlatform } = platform;
			const sequential = createSignInStore({
				openDatabase: () => database,
				platform: sequentialPlatform,
				ownerEmail: 'owner@example.invalid',
			});
			expect(
				await sequential.authorizations.readCliOrSessionPersonFleetSnapshot(
					personId,
					revokedId,
					organizationId,
					'jkt-revoked',
				),
			).toEqual(revokedNamed);
			expect(
				await sequential.authorizations.readCliOrSessionPersonFleetSnapshot(
					personId,
					sessionId,
					organizationId,
					'jkt-approving-live',
				),
			).toEqual(legacy);
		} finally {
			sqlite.close();
		}
	});
});
