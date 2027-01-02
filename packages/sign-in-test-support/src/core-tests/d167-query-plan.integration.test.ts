import { fileURLToPath } from 'node:url';

import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import { migrate } from 'drizzle-orm/better-sqlite3/migrator';
import { expect, it } from 'vitest';
import { z } from 'zod';

import {
	epochMillisecondsSchema,
	type AtomicRunner,
} from '../../../sign-in-core/src/contracts/sign-in-platform';
import { createAuthorizationRevisionDeliveryStore } from '../../../sign-in-core/src/storage/authorization-revision-delivery-store';
import { listPendingDeviceCodesForApprover } from '../../../sign-in-core/src/storage/device-code-store';
import { readFleetCallReadinessBatch } from '../../../sign-in-core/src/storage/fleet-call-readiness/fleet-call-readiness-batch';
import {
	organizationIdSchema,
	personIdSchema,
} from '../../../sign-in-core/src/storage/models/sign-in-store';
import { createOrganizationMembershipStore } from '../../../sign-in-core/src/storage/organization-membership-store';
import { createPersonSessionStore } from '../../../sign-in-core/src/storage/person-session-store';
import {
	deviceCode,
	member,
	oauthClient,
	organization,
	organizationAuthorizationRevisions,
	personCliLogin,
	personOrganizationAuthorizationRevisions,
	session,
	signInSchema,
	user,
} from '../../../sign-in-core/src/storage/sign-in-schema';
import { createStorageCaseContext } from '../storage-cases/storage-case-context';

interface CapturedStatement {
	readonly query: string;
	readonly parameters: unknown[];
}
interface QueryPlan {
	readonly query: string;
	readonly details: readonly string[];
}
interface QueryPlanOptions {
	readonly allowTemporaryOrderBy?: boolean;
}

function expectEfficientPlans(plans: readonly QueryPlan[], options: QueryPlanOptions = {}): void {
	for (const plan of plans) {
		expect(
			plan.details.filter(
				(detail) =>
					/\bSCAN\b/u.test(detail) ||
					(detail.includes('USE TEMP B-TREE') &&
						!(options.allowTemporaryOrderBy === true && detail === 'USE TEMP B-TREE FOR ORDER BY')),
			),
			plan.query,
		).toEqual([]);
	}
}

function explainStatements(
	connection: Database.Database,
	statements: readonly CapturedStatement[],
): QueryPlan[] {
	return statements.map(({ query, parameters }) => ({
		query,
		details: z
			.array(z.object({ detail: z.string() }))
			.parse(connection.prepare(`EXPLAIN QUERY PLAN ${query}`).all(...parameters))
			.map((row) => row.detail),
	}));
}

function expectIndexedSearch(plans: readonly QueryPlan[], table: string, index: string): void {
	const expected = new RegExp(
		`\\bSEARCH ${table} (?:EXISTS )?USING (?:COVERING )?INDEX ${index}\\b`,
		'u',
	);
	expect(
		plans.some((plan) => plan.details.some((detail) => expected.test(detail))),
		`Expected ${table} using ${index}: ${JSON.stringify(plans)}`,
	).toBe(true);
}

it('uses the clean-start indexes for hot store queries on real SQLite', async () => {
	const connection = new Database(':memory:');
	const statements: CapturedStatement[] = [];
	const atomicGroupSizes: number[] = [];
	const readBatchGroupSizes: number[] = [];
	const database = drizzle(connection, {
		schema: signInSchema,
		logger: {
			logQuery: (query: string, parameters: unknown[]): void => {
				statements.push({ query, parameters });
			},
		},
	});
	const runAtomically: AtomicRunner = async (group) => {
		try {
			atomicGroupSizes.push(group.length);
			const execute = connection.transaction(() =>
				group.map((statement) => z.array(z.unknown()).parse(statement.all())),
			);
			return { kind: 'committed', rows: execute.immediate() };
		} catch {
			return { kind: 'failed', reason: 'database-error' };
		}
	};
	const runReadBatch: AtomicRunner = async (group) => {
		try {
			readBatchGroupSizes.push(group.length);
			const execute = connection.transaction(() =>
				group.map((statement) => z.array(z.unknown()).parse(statement.all())),
			);
			return { kind: 'committed', rows: execute.deferred() };
		} catch {
			return { kind: 'failed', reason: 'database-error' };
		}
	};
	const now = epochMillisecondsSchema.parse(2_208_988_800_000);
	const organizationId = organizationIdSchema.parse('019f0000-0000-7000-8000-00000000d240');
	const personId = personIdSchema.parse('019f0000-0000-7000-8000-00000000d241');
	try {
		migrate(database, {
			migrationsFolder: fileURLToPath(new URL('../../../sign-in-core/drizzle/', import.meta.url)),
		});
		const timestamp = new Date(now);
		await database.insert(user).values({
			id: personId,
			name: 'Person',
			email: 'fixture@example.invalid',
			emailVerified: true,
			createdAt: timestamp,
			updatedAt: timestamp,
		});
		await database.insert(organization).values({
			id: organizationId,
			name: 'Organization',
			slug: 'organization',
			createdAt: timestamp,
		});
		await database.insert(member).values({
			id: 'membership',
			organizationId,
			userId: personId,
			role: 'member',
			createdAt: timestamp,
		});
		// Keep the hot deletion path on complete clean-start state rather than backfill recovery.
		await database.insert(organizationAuthorizationRevisions).values({
			id: organizationId,
			revision: 1,
			state: 'active',
			permissionPolicyDigest: 'a'.repeat(64),
			nextAttemptAt: now,
			createdAt: now,
			updatedAt: now,
		});
		await database.insert(personOrganizationAuthorizationRevisions).values({
			id: personId,
			organizationId,
			personId,
			revision: 1,
			state: 'active',
			nextAttemptAt: now,
			createdAt: now,
			updatedAt: now,
		});
		await database.insert(session).values({
			id: personId,
			userId: personId,
			token: 'token',
			activeOrganizationId: organizationId,
			createdAt: timestamp,
			updatedAt: timestamp,
			expiresAt: new Date(now + 60_000),
		});
		await database.insert(deviceCode).values(
			Array.from({ length: 51 }, (_, index) => ({
				id: `device-${String(index).padStart(2, '0')}`,
				deviceCode: `opaque-device-${String(index)}`,
				userCode: `code-${String(index)}`,
				userId: 'approver',
				organizationId,
				clientId: 'router-client',
				status: 'pending',
				expiresAt: new Date(now + 60_000 + index),
				machineId: `machine-${String(index)}`,
				machineLabel: `Machine ${String(index)}`,
			})),
		);
		await database.insert(oauthClient).values({
			id: 'oauth-client-id',
			clientId: 'owner-fleet-cli-local',
			name: 'Owner Fleet CLI',
			redirectUris: JSON.stringify(['http://127.0.0.1/callback']),
			createdAt: timestamp,
			updatedAt: timestamp,
		});
		await database.insert(personCliLogin).values({
			id: '019f0000-0000-7000-8000-00000000d242',
			userId: personId,
			clientId: 'owner-fleet-cli-local',
			organizationId,
			dpopJkt: 'dpop-jkt-plan',
			approvingSessionId: personId,
			expiresAt: new Date(now + 60_000),
			createdAt: timestamp,
			updatedAt: timestamp,
		});
		const context = createStorageCaseContext({
			openDatabase: () => database,
			runAtomically,
			runReadBatch,
		});
		const revisions = createAuthorizationRevisionDeliveryStore({
			openDatabase: () => database,
			platform: { clock: { now: () => now }, runAtomically },
		});
		const memberships = createOrganizationMembershipStore({
			openDatabase: () => database,
			platform: { runAtomically },
		});
		const sessions = createPersonSessionStore({
			openDatabase: () => database,
			platform: context.platform,
			ownerEmail: 'owner@example.invalid',
		});
		const capture = async (
			operation: () => Promise<unknown>,
			options: QueryPlanOptions = {},
		): Promise<QueryPlan[]> => {
			statements.length = 0;
			await operation();
			const plans = explainStatements(connection, statements);
			expectEfficientPlans(plans, options);
			return plans;
		};
		let devices: Awaited<ReturnType<typeof listPendingDeviceCodesForApprover>> = [];
		const devicePlans = await capture(async () => {
			devices = await listPendingDeviceCodesForApprover({
				openDatabase: () => database,
				organizationId,
				approver: 'approver',
				routerClientId: 'router-client',
				now,
			});
		});
		const deviceStatements = [...statements];
		expect(devices).toHaveLength(50);
		expect(devices[0]?.userCode).toBe('code-0');
		expect(devices.at(-1)?.userCode).toBe('code-49');
		expectIndexedSearch(devicePlans, 'deviceCode', 'deviceCode_approver_pending_idx');
		const duePlans = await capture(async () => {
			expect((await revisions.readPending({ kind: 'due', limit: 50 })).kind).toBe('available');
		});
		expect(atomicGroupSizes.at(-1)).toBe(2);
		expectIndexedSearch(
			duePlans,
			'organization_authorization_revisions',
			'organization_pending_revision_idx',
		);
		expectIndexedSearch(
			duePlans,
			'person_organization_authorization_revisions',
			'person_pending_revision_idx',
		);
		const checkOrganizationPending = async (
			kind: 'due' | 'all-unacknowledged-for-organization',
		): Promise<void> => {
			const plans = await capture(async () => {
				expect((await revisions.readPending({ kind, organizationId, limit: 50 })).kind).toBe(
					'available',
				);
			});
			expectIndexedSearch(
				plans,
				'organization_authorization_revisions',
				'sqlite_autoindex_organization_authorization_revisions_1',
			);
			expectIndexedSearch(
				plans,
				'person_organization_authorization_revisions',
				'person_pending_organization_revision_idx',
			);
		};
		await checkOrganizationPending('due');
		await checkOrganizationPending('all-unacknowledged-for-organization');
		const peoplePlans = await capture(
			async () => {
				expect((await memberships.listOrganizationPeople({ organizationId, offset: 0 })).kind).toBe(
					'available',
				);
			},
			{ allowTemporaryOrderBy: true },
		);
		expect(atomicGroupSizes.at(-1)).toBe(3);
		expectIndexedSearch(peoplePlans, 'member', 'member_organizationId_userId_idx');
		expectIndexedSearch(peoplePlans, 'invitation', 'invitation_organizationId_idx');
		const memberPlans = await capture(async () => {
			expect((await memberships.readMemberRole({ organizationId, personId })).kind).toBe(
				'available',
			);
		});
		expectIndexedSearch(memberPlans, 'member', 'member_organizationId_userId_idx');
		const emailPlans = await capture(async () => {
			expect(
				(
					await memberships.readActiveOrganizationMemberByEmail({
						organizationId,
						email: 'fixture@example.invalid',
					})
				).kind,
			).toBe('available');
		});
		expectIndexedSearch(emailPlans, 'member', 'member_organizationId_userId_idx');
		expectIndexedSearch(emailPlans, 'user', 'user_lower_email_uidx');
		const readyPlans = await capture(async () => {
			expect((await memberships.readyOrganizationIds()).kind).toBe('available');
		});
		expectIndexedSearch(readyPlans, 'organization', 'organization_fleetState_idx');
		const checkSessionRead = async (read: () => Promise<unknown>): Promise<void> => {
			const plans = await capture(async () => {
				await read();
			});
			expectIndexedSearch(plans, 'session', 'sqlite_autoindex_session_1');
			expectIndexedSearch(plans, 'user', 'sqlite_autoindex_user_1');
		};
		await checkSessionRead(async () =>
			expect((await sessions.readPersonSession(personId, personId)).kind).toBe('available'),
		);
		await checkSessionRead(async () =>
			expect((await sessions.readPersonSessionWithStatus(personId, personId)).kind).toBe(
				'available',
			),
		);
		const activePlans = await capture(async () => {
			expect(
				(await sessions.isPersonOrganizationSessionActive(personId, personId, organizationId)).kind,
			).toBe('available');
		});
		expectIndexedSearch(activePlans, 'member', 'member_organizationId_userId_idx');
		const snapshotPlans = await capture(async () => {
			expect(
				(
					await context.store.authorizations.readPersonFleetSnapshot(
						personId,
						personId,
						organizationId,
					)
				).kind,
			).toBe('available');
		});
		expectIndexedSearch(snapshotPlans, 'session', 'sqlite_autoindex_session_1');
		expectIndexedSearch(snapshotPlans, 'user', 'sqlite_autoindex_user_1');
		expectIndexedSearch(snapshotPlans, 'member', 'member_organizationId_userId_idx');
		expectIndexedSearch(
			snapshotPlans,
			'person_organization_authorization_revisions',
			'person_authorization_pair',
		);
		expectIndexedSearch(
			snapshotPlans,
			'organization_authorization_revisions',
			'sqlite_autoindex_organization_authorization_revisions_1',
		);
		// Fleet-call readiness batch: 4-SELECT batch; only the small full-table jwks query scans.
		statements.length = 0;
		expect(
			(
				await readFleetCallReadinessBatch({
					openDatabase: () => database,
					platform: context.platform,
					organizationId,
				})
			).kind,
		).toBe('available');
		expect(readBatchGroupSizes.at(-1)).toBe(4);
		const readinessPlans = explainStatements(connection, statements);
		const jwksPlans = readinessPlans.filter((plan) => /\bfrom ["`]?jwks["`]?\b/iu.test(plan.query));
		const indexedReadinessPlans = readinessPlans.filter(
			(plan) => !/\bfrom ["`]?jwks["`]?\b/iu.test(plan.query),
		);
		expect(jwksPlans).toHaveLength(1);
		expect(indexedReadinessPlans).toHaveLength(3);
		expectEfficientPlans(indexedReadinessPlans);
		expectIndexedSearch(indexedReadinessPlans, 'organization', 'sqlite_autoindex_organization_1');
		expectIndexedSearch(
			indexedReadinessPlans,
			'organization_authorization_revisions',
			'sqlite_autoindex_organization_authorization_revisions_1',
		);
		expectIndexedSearch(
			indexedReadinessPlans,
			'person_organization_authorization_revisions',
			'person_pending_organization_revision_idx',
		);
		// Batched CLI or session snapshot: 3-SELECT batch (named login, approving login, session).
		const cliBatchPlans = await capture(
			async () => {
				expect(
					(
						await context.store.authorizations.readCliOrSessionPersonFleetSnapshot(
							personId,
							personId,
							organizationId,
							'dpop-jkt-plan',
						)
					).kind,
				).toBe('available');
			},
			{ allowTemporaryOrderBy: true },
		);
		expect(readBatchGroupSizes.at(-1)).toBe(3);
		expectIndexedSearch(cliBatchPlans, 'person_cli_login', 'sqlite_autoindex_person_cli_login_1');
		expectIndexedSearch(
			cliBatchPlans,
			'person_cli_login',
			'person_cli_login_approving_session_idx',
		);
		expectIndexedSearch(cliBatchPlans, 'session', 'sqlite_autoindex_session_1');
		const synchronizationPlans = await capture(async () => {
			expect(
				(await revisions.readSynchronization({ kind: 'personEverywhere', personId })).kind,
			).toBe('available');
		});
		expectIndexedSearch(
			synchronizationPlans,
			'person_organization_authorization_revisions',
			'person_authorization_subjects',
		);
		const providerPlans = await capture(async () => {
			expect((await sessions.providerEmailAllowed('missing@example.invalid', true)).kind).toBe(
				'available',
			);
		});
		expectIndexedSearch(providerPlans, 'user', 'user_email_unique');
		expectIndexedSearch(providerPlans, 'member', 'member_userId_idx');
		expectIndexedSearch(providerPlans, 'invitation', 'invitation_email_idx');
		const deletePlans = await capture(async () => {
			expect((await sessions.deleteSession(personId)).kind).toBe('available');
		});
		expectIndexedSearch(
			deletePlans,
			'person_organization_authorization_revisions',
			'person_authorization_subjects',
		);
		// The join can choose the user primary key; this predicate separately proves the expression index is usable.
		const expressionPlans = explainStatements(connection, [
			{
				query: 'SELECT id FROM user WHERE lower(email) = ?',
				parameters: ['fixture@example.invalid'],
			},
		]);
		expectEfficientPlans(expressionPlans);
		expectIndexedSearch(expressionPlans, 'user', 'user_lower_email_uidx');
		// Node SQLite proves index usability here; Cloudflare D1 has its own SQLite version and ANALYZE statistics.
		connection.exec('DROP INDEX deviceCode_approver_pending_idx');
		const droppedPlans = explainStatements(connection, deviceStatements);
		expect(() =>
			expectIndexedSearch(droppedPlans, 'deviceCode', 'deviceCode_approver_pending_idx'),
		).toThrow();
	} finally {
		connection.close();
	}
});

it('refuses scans on joined tables and permits only explicitly allowed ORDER BY temporary sorting', () => {
	const connection = new Database(':memory:');
	try {
		connection.exec(`
			CREATE TABLE indexed_rows (id INTEGER PRIMARY KEY, sort_key INTEGER);
			CREATE TABLE unindexed_rows (value INTEGER);
		`);
		const joinedPlans = explainStatements(connection, [
			{
				query:
					'SELECT indexed_rows.id FROM indexed_rows CROSS JOIN unindexed_rows WHERE indexed_rows.id = ?',
				parameters: [1],
			},
		]);
		expect(joinedPlans[0]?.details.some((detail) => /\bSEARCH indexed_rows\b/u.test(detail))).toBe(
			true,
		);
		expect(() => expectEfficientPlans(joinedPlans)).toThrow();
		expect(() => expectEfficientPlans(joinedPlans, { allowTemporaryOrderBy: true })).toThrow();
		const sortedPlans = explainStatements(connection, [
			{
				query: 'SELECT sort_key FROM indexed_rows WHERE id > ? ORDER BY sort_key',
				parameters: [0],
			},
		]);
		expect(sortedPlans[0]?.details).toContain('USE TEMP B-TREE FOR ORDER BY');
		expect(() => expectEfficientPlans(sortedPlans)).toThrow();
		expect(() => expectEfficientPlans(sortedPlans, { allowTemporaryOrderBy: true })).not.toThrow();
		const distinctPlans = explainStatements(connection, [
			{
				query: 'SELECT DISTINCT sort_key FROM indexed_rows WHERE id > ?',
				parameters: [0],
			},
		]);
		expect(distinctPlans[0]?.details).toContain('USE TEMP B-TREE FOR DISTINCT');
		expect(() => expectEfficientPlans(distinctPlans, { allowTemporaryOrderBy: true })).toThrow();
	} finally {
		connection.close();
	}
});
