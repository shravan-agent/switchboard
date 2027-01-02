import { readdirSync, readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

import { getCookies } from 'better-auth/cookies';
import { makeSignature } from 'better-auth/crypto';
import type { ResolvedSigningKey } from 'better-auth/plugins/jwt';
import { drizzle } from 'drizzle-orm/sqlite-proxy';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
	createAuthBffService,
	type AuthBffService,
} from '#sign-in-core/better-auth/auth-bff-service';
import {
	createOrganizationFleetCallRunner,
	createPersonLinkMintProvider,
} from '#sign-in-core/better-auth/organization-fleet-call-guard';
import {
	createSignInHttpHandler,
	type SignInHttpConfiguration,
} from '#sign-in-core/better-auth/sign-in-http-handler';
import { readSignInJwksResponse } from '#sign-in-core/better-auth/sign-in-jwks-response';
import type { CentralLinkClient } from '#sign-in-core/central-link/central-link-client';
import { signInConfigurationSchema } from '#sign-in-core/contracts/deployment-configuration';
import {
	personLinkTokenClaimsSchema,
	personLinkTokenType,
	type PersonLinkTokenClaims,
} from '#sign-in-core/contracts/person-link-token';
import {
	epochMillisecondsSchema,
	uuid7Schema,
	type AtomicRunOutcome,
	type AtomicRunner,
	type AtomicStatementGroup,
	type SignInPlatform,
	type Uuid7,
} from '#sign-in-core/contracts/sign-in-platform';
import { fleetPermissionPolicyDigest } from '#sign-in-core/organizations/fleet-permission-policy-digest';
import { organizationIdSchema, personIdSchema } from '#sign-in-core/storage/models/sign-in-store';
import { signInSchema } from '#sign-in-core/storage/sign-in-schema';
import { createSignInStore } from '#sign-in-core/storage/sign-in-store';

const issuer = 'http://127.0.0.1:9000';
const organizationId = organizationIdSchema.parse('22222222-2222-7222-8222-222222222222');
const secondOrganizationId = organizationIdSchema.parse('22222222-2222-7222-8222-222222222232');
const personId = personIdSchema.parse('22222222-2222-7222-8222-222222222223');
const sessionId = uuid7Schema.parse('22222222-2222-7222-8222-222222222224');
const subjectId = uuid7Schema.parse('22222222-2222-7222-8222-222222222225');
const secondSubjectId = uuid7Schema.parse('22222222-2222-7222-8222-222222222235');
const webLinkAudience = 'https://central.example.invalid/ws-web';
const nowMs = 2_208_988_800_000;
const nowSeconds = Math.floor(nowMs / 1000);
const providerSecret = 'test-only-provider-secret-'.repeat(3);
const endSessionSigningKey = 'test-only-end-session-key-'.repeat(3);
const webClientId = 'first-party-web-local';
const webClientSecret = 'test-only-web-client-secret-'.repeat(3);
const sqlParamSchema = z.array(z.union([z.number(), z.string(), z.null()]));
const isWriteSql = (sql: string): boolean => /^\s*(?:insert|update|delete)\b/iu.test(sql);

function recoveryClient(digestChar: string, signingKeyId: string): Partial<CentralLinkClient> {
	let reads = 0;
	return {
		readStatementDigest: async () => {
			reads += 1;
			return reads === 1
				? { kind: 'none' }
				: {
						kind: 'current',
						digest: digestChar.repeat(64),
						expiresAt: nowSeconds + 90 * 86_400,
						signingKeyId,
					};
		},
		provisionOrganization: async () => ({ kind: 'provisioned' }),
		pushAuthorizationRevision: async (push) => ({
			kind: 'acknowledged',
			acknowledgedRevision: push.revision,
		}),
	};
}

function buildWebClaims(jti: Uuid7, targetOrgId: string = organizationId): PersonLinkTokenClaims {
	return personLinkTokenClaimsSchema.parse({
		token_profile: 'person-ws-web',
		iss: issuer,
		aud: webLinkAudience,
		sub: personId,
		jti,
		sid: sessionId,
		organization_id: organizationIdSchema.parse(targetOrgId),
		authorization_subject_id: subjectId,
		person_revision: 1,
		organization_revision: 1,
		permission_policy_digest: fleetPermissionPolicyDigest,
		permissions: ['organization:view'],
		session_expires_at_ms: nowMs + 3_600_000,
		authorization_snapshot_at_ms: nowMs,
		authorization_snapshot_valid_until_ms: nowMs + 300_000,
		iat: nowSeconds,
		exp: nowSeconds + 60,
	});
}

interface DriverCounters {
	roundTrips: number;
	writes: number;
	readonly allExecutedSql: string[];
	readonly readBatches: number[];
	readonly atomicBatches: number[];
	reset: () => void;
}

interface MintBatchFixture {
	readonly sqlite: DatabaseSync;
	readonly counters: DriverCounters;
	readonly cookie: string;
	readonly kid: string;
	readonly httpConfiguration: SignInHttpConfiguration;
	readonly bff: AuthBffService;
	readonly mintDirect: (opts?: {
		readonly cookie?: string | undefined;
		readonly orgId?: string;
	}) => Promise<Response>;
	readonly verifyWebToken: (
		token: string,
		expectedOrgId?: string,
	) => Promise<{ readonly kid: string | undefined; readonly claims: PersonLinkTokenClaims }>;
	readonly setCentralClient: (overrides: Partial<CentralLinkClient>) => void;
	readonly setReadBatchInterceptor: (
		interceptor:
			| ((group: AtomicStatementGroup, run: AtomicRunner) => Promise<AtomicRunOutcome>)
			| null,
	) => void;
	readonly close: () => void;
}

async function createMintBatchFixture(options?: {
	readonly warmJwks?: boolean;
	readonly stampConfirmed?: boolean;
	readonly stampDue?: boolean;
	readonly pendingRevisions?: boolean;
	readonly fleetState?: 'ready' | 'settingUp';
	readonly assertUniqueBatchColumns?: boolean;
}): Promise<MintBatchFixture> {
	const warmJwks = options?.warmJwks ?? true;
	const stampConfirmed = options?.stampConfirmed ?? true;
	const stampDue = options?.stampDue ?? false;
	const pendingRevisions = options?.pendingRevisions ?? false;
	const fleetState = options?.fleetState ?? 'ready';
	const sqlite = new DatabaseSync(':memory:');
	const migrations = 'packages/sign-in-core/drizzle';
	for (const file of readdirSync(migrations)
		.filter((name) => name.endsWith('.sql'))
		.toSorted())
		sqlite.exec(readFileSync(`${migrations}/${file}`, 'utf8'));

	let idSequence = 100;
	let inBatch = false;
	let batchLock: Promise<void> = Promise.resolve();
	let readBatchInterceptor:
		| ((group: AtomicStatementGroup, run: AtomicRunner) => Promise<AtomicRunOutcome>)
		| null = null;
	const allExecutedSql: string[] = [];
	const readBatches: number[] = [];
	const atomicBatches: number[] = [];
	const counters: DriverCounters = {
		roundTrips: 0,
		writes: 0,
		allExecutedSql,
		readBatches,
		atomicBatches,
		reset(): void {
			counters.roundTrips = 0;
			counters.writes = 0;
			allExecutedSql.length = 0;
			readBatches.length = 0;
			atomicBatches.length = 0;
		},
	};

	const database = drizzle(
		async (sql, params) => {
			allExecutedSql.push(sql);
			if (isWriteSql(sql)) counters.writes += 1;
			if (!inBatch) counters.roundTrips += 1;
			const statement = sqlite.prepare(sql);
			if (inBatch && options?.assertUniqueBatchColumns === true && /^\s*select\b/iu.test(sql)) {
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
		const previous = batchLock;
		const next = Promise.withResolvers<void>();
		batchLock = next.promise;
		await previous;
		counters.roundTrips += 1;
		if (mode === 'deferred') readBatches.push(group.length);
		else atomicBatches.push(group.length);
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
			next.resolve();
		}
	};

	let centralClient: CentralLinkClient = {
		readStatementDigest: async () => ({ kind: 'unavailable', reason: 'unavailable' }),
		pushAuthorizationRevision: async () => ({ kind: 'unknown', reason: 'unavailable' }),
		provisionOrganization: async () => ({ kind: 'unknown', reason: 'unavailable' }),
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
				return uuid7Schema.parse(`11111111-1111-7111-8111-${String(idSequence).padStart(12, '0')}`);
			},
		},
		runAtomically: (group) => runTransactionBatch('immediate', group),
		runReadBatch: (group) =>
			readBatchInterceptor !== null
				? readBatchInterceptor(group, (inner) => runTransactionBatch('deferred', inner))
				: runTransactionBatch('deferred', group),
		centralClient: {
			readStatementDigest: (request) => centralClient.readStatementDigest(request),
			pushAuthorizationRevision: (push, callOptions) =>
				centralClient.pushAuthorizationRevision(push, callOptions),
			provisionOrganization: (request) => centralClient.provisionOrganization(request),
		},
		log: (): void => undefined,
		crypto: globalThis.crypto,
	};

	const configuration = signInConfigurationSchema.parse({
		issuer,
		mode: 'private',
		ownerEmail: 'owner@example.invalid',
		toolPortalOrigin: 'https://portal.invalid',
		managementAudience: 'https://portal.invalid/management',
		centralIdentityAudience: 'https://central.example.invalid/identity',
		centralAdminAudience: 'https://central.example.invalid/admin',
		centralWebLinkAudience: webLinkAudience,
		centralCliLinkAudience: 'https://central.example.invalid/ws-cli',
		centralWebSocketOrigin: 'ws://127.0.0.1:9100',
		centralPublicOrigin: 'http://127.0.0.1:9100',
		adminPageClientId: 'admin-page-local',
		ownerFleetCliClientId: 'owner-fleet-cli-local',
		organizationStatementLifetimeSeconds: 10_368_000,
		organizationIds: [organizationId, secondOrganizationId],
		ownerCliClientId: 'owner-cli',
		ownerCliRedirectUri: 'http://127.0.0.1/callback',
		turnstile: { kind: 'local', siteKey: 'test-only-site-key' },
		machineLogin: {
			routerClientId: '11111111-1111-7111-8111-111111111114',
			machineAudience: 'https://central.example.invalid/machine',
			linkUrlTemplate: 'https://central.example.invalid/organizations/{organization_id}',
		},
		firstPartyWebClients: [
			{
				clientId: webClientId,
				origin: 'https://app.example.invalid',
				callbackPath: '/auth/callback',
				postLogoutRedirectPath: '/auth/signed-out',
				audience: 'https://app.example.invalid',
				tokenEndpointAuthMethod: 'client_secret_basic',
				allowedAcrValues: ['urn:switchboard:2fa:any'],
			},
		],
	});

	const store = createSignInStore({
		openDatabase: () => database,
		platform,
		ownerEmail: configuration.ownerEmail,
	});
	const httpConfiguration: SignInHttpConfiguration = {
		openDatabase: () => database,
		store,
		platform,
		configuration,
		secret: providerSecret,
		endSessionSigningKey,
		firstPartyWebClientSecrets: { [webClientId]: webClientSecret },
		turnstileSecret: { kind: 'missing' },
		google: { clientId: 'test-google', clientSecret: 'test-only-google-secret' },
		github: { clientId: 'test-github', clientSecret: 'test-only-github-secret' },
	};

	let kid = '';
	if (warmJwks) {
		await createPersonLinkMintProvider(httpConfiguration).api.signPersonLinkToken({
			body: buildWebClaims(platform.ids.nextId()),
		});
		kid = z
			.object({ id: z.string() })
			.parse(sqlite.prepare('SELECT id FROM jwks LIMIT 1').get()).id;
	}

	sqlite
		.prepare(
			"INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt,twoFactorEnabled) VALUES(?,'Owner','owner@example.invalid',1,0,0,1)",
		)
		.run(personId);
	const stampExpiry = stampDue ? nowSeconds + 59 * 86_400 : nowSeconds + 90 * 86_400;
	for (const [orgId, slug, subjId] of [
		[organizationId, 'primary-org', subjectId],
		[secondOrganizationId, 'secondary-org', secondSubjectId],
	] as const) {
		sqlite
			.prepare(
				'INSERT INTO organization(id,name,slug,createdAt,fleetState,fleetStampDigest,fleetStampExpiresAt,fleetStampSigningKeyId) VALUES(?,?,?,?,?,?,?,?)',
			)
			.run(
				orgId,
				slug,
				slug,
				0,
				fleetState,
				stampConfirmed ? 'a'.repeat(64) : null,
				stampConfirmed ? stampExpiry : null,
				stampConfirmed ? kid : null,
			);
		sqlite
			.prepare(
				"INSERT INTO member(id,organizationId,userId,role,createdAt) VALUES(?,?,?,'owner',0)",
			)
			.run(`member-${slug}`, orgId, personId);
		sqlite
			.prepare(
				"INSERT INTO organization_authorization_revisions(id,revision,state,permission_policy_digest,acknowledged_revision,next_attempt_at,created_at,updated_at) VALUES(?,1,'active',?,?,0,0,0)",
			)
			.run(orgId, fleetPermissionPolicyDigest, pendingRevisions ? 0 : 1);
		sqlite
			.prepare(
				"INSERT INTO person_organization_authorization_revisions(id,organization_id,person_id,revision,state,acknowledged_revision,next_attempt_at,created_at,updated_at) VALUES(?,?,?,1,'active',?,0,0,0)",
			)
			.run(subjId, orgId, personId, pendingRevisions ? 0 : 1);
	}
	sqlite
		.prepare(
			"INSERT INTO session(id,userId,activeOrganizationId,token,expiresAt,createdAt,updatedAt) VALUES(?,?,?,'sample-session-token',?,0,0)",
		)
		.run(sessionId, personId, organizationId, nowMs + 3_600_000);

	const signature = await makeSignature('sample-session-token', providerSecret);
	const cookie = `${getCookies({ baseURL: issuer }).sessionToken.name}=${encodeURIComponent(`sample-session-token.${signature}`)}`;
	const handler = createSignInHttpHandler(httpConfiguration);
	const bff = createAuthBffService(httpConfiguration);
	counters.reset();

	return {
		sqlite,
		counters,
		cookie,
		kid,
		httpConfiguration,
		bff,
		mintDirect: async (mintOptions) => {
			const headerCookie =
				mintOptions !== undefined && 'cookie' in mintOptions ? mintOptions.cookie : cookie;
			const targetOrg = mintOptions?.orgId ?? organizationId;
			return handler(
				new Request(`${issuer}/api/fleet/organizations/${targetOrg}/ws/web-token`, {
					method: 'POST',
					headers: {
						'content-type': 'application/json',
						origin: issuer,
						...(headerCookie === undefined ? {} : { cookie: headerCookie }),
					},
					body: '{}',
				}),
			);
		},
		verifyWebToken: async (token, expectedOrgId = organizationId) => {
			const jwkSet = createLocalJWKSet(
				z
					.object({ keys: z.array(z.looseObject({ kty: z.string() })) })
					.parse(await (await readSignInJwksResponse(httpConfiguration)).json()),
			);
			const verified = await jwtVerify(token, jwkSet, {
				issuer,
				audience: webLinkAudience,
				typ: personLinkTokenType,
				algorithms: ['EdDSA'],
				currentDate: new Date(nowMs),
			});
			const claims = personLinkTokenClaimsSchema.parse(verified.payload);
			expect(claims.organization_id).toBe(expectedOrgId);
			expect(claims.sub).toBe(personId);
			expect(claims.sid).toBe(sessionId);
			return { kid: verified.protectedHeader.kid, claims };
		},
		setCentralClient: (overrides) => {
			centralClient = { ...centralClient, ...overrides };
		},
		setReadBatchInterceptor: (interceptor) => {
			readBatchInterceptor = interceptor;
		},
		close: (): void => {
			sqlite.close();
		},
	};
}

describe('ws/web-token D1 batching', () => {
	it('mints direct HTTP ws/web-token in exactly 2 round-trips and 0 writes with verified JWT', async () => {
		const fx = await createMintBatchFixture();
		try {
			const response = await fx.mintDirect();
			expect(response.status).toBe(200);
			const body = z.object({ token: z.string(), url: z.string() }).parse(await response.json());
			expect(fx.counters.roundTrips).toBe(2);
			expect(fx.counters.writes).toBe(0);
			expect(fx.counters.readBatches).toEqual([4]);
			expect(fx.counters.atomicBatches).toEqual([]);
			expect(
				fx.counters.allExecutedSql.some((sql) => /\boauthClient\b|\boauthResource\b/iu.test(sql)),
			).toBe(false);
			expect((await fx.verifyWebToken(body.token)).kid).toBe(fx.kid);
		} finally {
			fx.close();
		}
	});

	it('mints split-origin AuthBff.mintPersonLinkWebToken in exactly 2 round-trips and 0 writes', async () => {
		const fx = await createMintBatchFixture();
		try {
			const result = await fx.bff.mintPersonLinkWebToken({
				sub: personId,
				sid: sessionId,
				organizationId,
			});
			expect(result.ok).toBe(true);
			if (!result.ok) throw new Error('Expected BFF mint success');
			expect(fx.counters.roundTrips).toBe(2);
			expect(fx.counters.writes).toBe(0);
			expect(fx.counters.readBatches).toEqual([4]);
			expect(fx.counters.atomicBatches).toEqual([]);
			expect(
				fx.counters.allExecutedSql.some((sql) => /\boauthClient\b|\boauthResource\b/iu.test(sql)),
			).toBe(false);
			expect((await fx.verifyWebToken(result.token)).kid).toBe(fx.kid);
		} finally {
			fx.close();
		}
	});

	it('rejects missing and forged cookies through the full HTTP handler with 0 DB round-trips', async () => {
		const fx = await createMintBatchFixture();
		try {
			expect((await fx.mintDirect({ cookie: undefined })).status).toBe(401);
			const dot = fx.cookie.lastIndexOf('.') + 1;
			const rawSig = decodeURIComponent(fx.cookie.slice(dot));
			const forged =
				fx.cookie.slice(0, dot) +
				encodeURIComponent((rawSig.startsWith('A') ? 'B' : 'A') + rawSig.slice(1));
			expect((await fx.mintDirect({ cookie: forged })).status).toBe(401);
			expect(fx.counters.roundTrips).toBe(0);
			expect(fx.counters.writes).toBe(0);
		} finally {
			fx.close();
		}
	});

	it.each([
		['expired session', 'UPDATE session SET expiresAt = 0', 401, 'session-expired'],
		['revoked session', 'DELETE FROM session', 401, 'session-revoked'],
		['unverified email', 'UPDATE user SET emailVerified = 0', 401, 'session-revoked'],
		['non-member', 'DELETE FROM member', 401, 'session-revoked'],
		[
			'non-member with null active org',
			'UPDATE session SET activeOrganizationId = NULL; DELETE FROM member',
			403,
			'role-insufficient',
		],
	] as const)(
		'refuses %s in 1 round-trip without reading jwks, organization stamp, or pending revisions',
		async (_label, mutation, httpStatus, bffRefusal) => {
			const fx = await createMintBatchFixture();
			try {
				fx.sqlite.exec(mutation);
				fx.counters.reset();
				expect((await fx.mintDirect()).status).toBe(httpStatus);
				expect(fx.counters.roundTrips).toBe(1);
				expect(fx.counters.writes).toBe(0);
				expect(fx.counters.readBatches).toEqual([]);
				expect(
					fx.counters.allExecutedSql.some((sql) =>
						/\bfrom ["`]?(?:jwks|organization)["`]?\b/iu.test(sql),
					),
				).toBe(false);

				fx.counters.reset();
				expect(
					await fx.bff.mintPersonLinkWebToken({ sub: personId, sid: sessionId, organizationId }),
				).toEqual({ ok: false, refusal: { kind: bffRefusal } });
				expect(fx.counters.roundTrips).toBe(1);
				expect(fx.counters.writes).toBe(0);
				expect(fx.counters.readBatches).toEqual([]);
				expect(
					fx.counters.allExecutedSql.some((sql) =>
						/\bfrom ["`]?(?:jwks|organization)["`]?\b/iu.test(sql),
					),
				).toBe(false);
			} finally {
				fx.close();
			}
		},
	);

	it('F1: re-reads and pushes a person revision committed during stamp seed or due renewal', async () => {
		const seedFx = await createMintBatchFixture({ stampConfirmed: false });
		try {
			const pushes: string[] = [];
			seedFx.setCentralClient({
				readStatementDigest: async () => {
					seedFx.sqlite
						.prepare(
							"UPDATE person_organization_authorization_revisions SET revision = 2, state = 'inactive' WHERE id = ?",
						)
						.run(subjectId);
					return {
						kind: 'current',
						digest: 'a'.repeat(64),
						expiresAt: nowSeconds + 90 * 86_400,
						signingKeyId: seedFx.kid,
					};
				},
				pushAuthorizationRevision: async (push) => {
					pushes.push(`${push.kind}:${push.revision}:${push.state}`);
					return { kind: 'acknowledged', acknowledgedRevision: push.revision };
				},
			});
			expect((await seedFx.mintDirect()).status).toBe(200);
			expect(pushes).toEqual(['person:2:inactive']);
			expect(
				z
					.object({ fleetStampDigest: z.string() })
					.parse(
						seedFx.sqlite
							.prepare('SELECT fleetStampDigest FROM organization WHERE id = ?')
							.get(organizationId),
					).fleetStampDigest,
			).toBe('a'.repeat(64));
		} finally {
			seedFx.close();
		}

		const dueFx = await createMintBatchFixture({ stampDue: true });
		try {
			const pushes: string[] = [];
			dueFx.setCentralClient({
				provisionOrganization: async () => {
					dueFx.sqlite
						.prepare(
							"UPDATE person_organization_authorization_revisions SET revision = 2, state = 'inactive' WHERE id = ?",
						)
						.run(subjectId);
					return { kind: 'provisioned' };
				},
				pushAuthorizationRevision: async (push) => {
					pushes.push(`${push.kind}:${push.revision}:${push.state}`);
					return { kind: 'acknowledged', acknowledgedRevision: push.revision };
				},
			});
			expect((await dueFx.mintDirect()).status).toBe(200);
			expect(pushes).toEqual(['person:2:inactive']);
		} finally {
			dueFx.close();
		}
	});

	it('drains batched pending revisions in order and holds 503 with nothing signed on refusal', async () => {
		const fx = await createMintBatchFixture({ pendingRevisions: true });
		try {
			const refusedPushes: string[] = [];
			fx.setCentralClient({
				pushAuthorizationRevision: async (push) => {
					refusedPushes.push(`${push.kind}:${push.revision}`);
					return { kind: 'refused', reason: 'conflict' };
				},
			});
			const held = await fx.mintDirect();
			expect(held.status).toBe(503);
			expect(await held.json()).toEqual({ error: 'central-link-unavailable' });
			expect(refusedPushes).toEqual(['organization:1']);

			const acceptedPushes: string[] = [];
			fx.setCentralClient({
				pushAuthorizationRevision: async (push) => {
					acceptedPushes.push(`${push.kind}:${push.revision}`);
					return { kind: 'acknowledged', acknowledgedRevision: push.revision };
				},
			});
			const ok = await fx.mintDirect();
			expect(ok.status).toBe(200);
			expect(acceptedPushes).toEqual(['organization:1', 'person:1']);
			await fx.verifyWebToken(z.object({ token: z.string() }).parse(await ok.json()).token);
		} finally {
			fx.close();
		}
	});

	it('F5: bootstraps empty jwks without stale revisions, signs legacy null alg/crv, and fails closed on corrupt jwks', async () => {
		const emptyFx = await createMintBatchFixture({
			warmJwks: false,
			stampConfirmed: false,
			fleetState: 'settingUp',
		});
		try {
			const pushes: string[] = [];
			let bumped = false;
			emptyFx.setReadBatchInterceptor(async (group, run) => {
				const outcome = await run(group);
				if (!bumped) {
					bumped = true;
					emptyFx.sqlite
						.prepare(
							"UPDATE person_organization_authorization_revisions SET revision = 2, state = 'inactive' WHERE id = ?",
						)
						.run(subjectId);
				}
				return outcome;
			});
			emptyFx.setCentralClient({
				readStatementDigest: async () => ({ kind: 'unavailable', reason: 'unavailable' }),
				pushAuthorizationRevision: async (push) => {
					pushes.push(`${push.kind}:${push.revision}`);
					return { kind: 'acknowledged', acknowledgedRevision: push.revision };
				},
			});
			const res = await emptyFx.mintDirect();
			expect(res.status).toBe(200);
			expect(pushes).toEqual(['person:2']);
			await emptyFx.verifyWebToken(z.object({ token: z.string() }).parse(await res.json()).token);
		} finally {
			emptyFx.close();
		}

		const legacyFx = await createMintBatchFixture();
		try {
			legacyFx.sqlite
				.prepare('UPDATE jwks SET alg = NULL, crv = NULL, expiresAt = NULL WHERE id = ?')
				.run(legacyFx.kid);
			legacyFx.counters.reset();
			const ok = await legacyFx.mintDirect();
			expect(ok.status).toBe(200);
			expect(legacyFx.counters.roundTrips).toBe(2);
			expect(legacyFx.counters.writes).toBe(0);
			const verified = await legacyFx.verifyWebToken(
				z.object({ token: z.string() }).parse(await ok.json()).token,
			);
			expect(verified.kid).toBe(legacyFx.kid);

			legacyFx.sqlite
				.prepare(
					"INSERT INTO jwks(id,publicKey,privateKey,createdAt,expiresAt,alg,crv) VALUES('corrupt','{}','{}',0,NULL,'INVALID_ALG',NULL)",
				)
				.run();
			const corrupt = await legacyFx.mintDirect();
			expect(corrupt.status).toBe(503);
			expect(await corrupt.json()).toEqual({ error: 'central-link-unavailable' });
		} finally {
			legacyFx.close();
		}
	});

	it('fails closed 503 on runReadBatch failure', async () => {
		const fx = await createMintBatchFixture();
		try {
			fx.setReadBatchInterceptor(async () => ({ kind: 'failed', reason: 'database-error' }));
			const failed = await fx.mintDirect();
			expect(failed.status).toBe(503);
			expect(await failed.json()).toEqual({ error: 'central-link-unavailable' });
		} finally {
			fx.close();
		}
	});

	it.each([0, 1, 2, 3] as const)(
		'fails closed 503 on unparseable row in readiness batch slice %d',
		async (sliceIndex) => {
			const fx = await createMintBatchFixture();
			try {
				fx.setReadBatchInterceptor(async (group, run) => {
					const outcome = await run(group);
					if (outcome.kind !== 'committed') return outcome;
					return {
						kind: 'committed',
						rows: outcome.rows.map((slice, index) =>
							index === sliceIndex ? [{ unexpected: true }] : slice,
						),
					};
				});
				const corrupt = await fx.mintDirect();
				expect(corrupt.status).toBe(503);
				expect(await corrupt.json()).toEqual({ error: 'central-link-unavailable' });
			} finally {
				fx.close();
			}
		},
	);

	it('isolates resolved keys across recovery rotation, failed recovery prepare, and concurrent mints', async () => {
		const fx = await createMintBatchFixture();
		try {
			let prepareCalls = 0;
			let rotatedKid = '';
			fx.setCentralClient(recoveryClient('b', fx.kid));
			const baseRunReadBatch = fx.httpConfiguration.platform.runReadBatch;
			fx.setReadBatchInterceptor(async (group, run) => {
				prepareCalls += 1;
				if (prepareCalls === 2) {
					fx.sqlite.prepare('DELETE FROM jwks').run();
					await createPersonLinkMintProvider({
						...fx.httpConfiguration,
						platform: { ...fx.httpConfiguration.platform, runReadBatch: baseRunReadBatch },
					}).api.signPersonLinkToken({
						body: buildWebClaims(fx.httpConfiguration.platform.ids.nextId()),
					});
					rotatedKid = z
						.object({ id: z.string() })
						.parse(fx.sqlite.prepare('SELECT id FROM jwks LIMIT 1').get()).id;
				}
				return run(group);
			});
			let resolvedKey: ResolvedSigningKey | undefined;
			let sendCount = 0;
			const outcome = await createOrganizationFleetCallRunner(fx.httpConfiguration, {
				onResolvedSigningKey: (key) => {
					resolvedKey = key ?? undefined;
				},
			})({
				organizationId,
				send: async () => {
					sendCount += 1;
					if (sendCount === 1) return { kind: 'central-503' as const };
					const signed = await createPersonLinkMintProvider({
						...fx.httpConfiguration,
						readResolvedKey: () => resolvedKey,
					}).api.signPersonLinkToken({
						body: buildWebClaims(fx.httpConfiguration.platform.ids.nextId()),
					});
					return { kind: 'signed' as const, token: signed.token };
				},
				answeredUnavailable: (answer) => answer.kind === 'central-503',
				atDeadline: { kind: 'central-503' as const },
			});
			expect(rotatedKid).not.toBe('');
			expect(rotatedKid).not.toBe(fx.kid);
			expect(outcome.kind).toBe('sent');
			if (outcome.kind !== 'sent' || outcome.answer.kind !== 'signed')
				throw new Error('Expected signed token after recovery');
			expect((await fx.verifyWebToken(outcome.answer.token)).kid).toBe(rotatedKid);

			// Failed second prepare clears key and never retries signing with first prepare's key.
			let failNextBatch = false;
			fx.setCentralClient(recoveryClient('c', rotatedKid));
			fx.setReadBatchInterceptor(async (group, run) =>
				failNextBatch ? { kind: 'failed', reason: 'database-error' } : run(group),
			);
			let clearedKey: ResolvedSigningKey | undefined;
			let attempts = 0;
			await createOrganizationFleetCallRunner(fx.httpConfiguration, {
				onResolvedSigningKey: (key) => {
					clearedKey = key ?? undefined;
				},
			})({
				organizationId,
				send: async () => {
					attempts += 1;
					failNextBatch = true;
					return { kind: 'central-503' as const };
				},
				answeredUnavailable: (answer) => answer.kind === 'central-503',
				atDeadline: { kind: 'central-503' as const },
			});
			expect(attempts).toBe(1);
			expect(clearedKey).toBeUndefined();
		} finally {
			fx.close();
		}

		// Two concurrent mints isolate request-scoped key cells even if JWKS rotates mid-flight.
		const concurrentFx = await createMintBatchFixture();
		try {
			concurrentFx.sqlite
				.prepare(
					'UPDATE person_organization_authorization_revisions SET acknowledged_revision = 0 WHERE id = ?',
				)
				.run(subjectId);
			const firstJwks = z
				.object({ keys: z.array(z.looseObject({ kty: z.string() })) })
				.parse(await (await readSignInJwksResponse(concurrentFx.httpConfiguration)).json());
			const firstEnteredPush = Promise.withResolvers<void>();
			const allowFirstPushFinish = Promise.withResolvers<void>();
			concurrentFx.setCentralClient({
				pushAuthorizationRevision: async (push) => {
					firstEnteredPush.resolve();
					await allowFirstPushFinish.promise;
					return { kind: 'acknowledged', acknowledgedRevision: push.revision };
				},
			});
			const firstPromise = concurrentFx.mintDirect({ orgId: organizationId });
			await firstEnteredPush.promise;
			// Rotate JWKS to a brand-new key K2 while request 1 is paused after resolving K1.
			concurrentFx.sqlite.prepare('DELETE FROM jwks').run();
			await createPersonLinkMintProvider(concurrentFx.httpConfiguration).api.signPersonLinkToken({
				body: buildWebClaims(concurrentFx.httpConfiguration.platform.ids.nextId()),
			});
			const rotatedConcurrentKid = z
				.object({ id: z.string() })
				.parse(concurrentFx.sqlite.prepare('SELECT id FROM jwks LIMIT 1').get()).id;
			const secondJwks = z
				.object({ keys: z.array(z.looseObject({ kty: z.string() })) })
				.parse(await (await readSignInJwksResponse(concurrentFx.httpConfiguration)).json());
			const secondRes = await concurrentFx.mintDirect({ orgId: secondOrganizationId });
			allowFirstPushFinish.resolve();
			const firstRes = await firstPromise;
			expect(firstRes.status).toBe(200);
			expect(secondRes.status).toBe(200);
			expect(rotatedConcurrentKid).not.toBe(concurrentFx.kid);
			const combinedJwkSet = createLocalJWKSet({
				keys: [...firstJwks.keys, ...secondJwks.keys],
			});
			const verifyCombined = async (token: string, expectedOrg: string): Promise<string> => {
				const verified = await jwtVerify(token, combinedJwkSet, {
					issuer,
					audience: webLinkAudience,
					typ: personLinkTokenType,
					algorithms: ['EdDSA'],
					currentDate: new Date(nowMs),
				});
				expect(personLinkTokenClaimsSchema.parse(verified.payload).organization_id).toBe(
					expectedOrg,
				);
				return z.string().parse(verified.protectedHeader.kid);
			};
			expect(
				await verifyCombined(
					z.object({ token: z.string() }).parse(await firstRes.json()).token,
					organizationId,
				),
			).toBe(concurrentFx.kid);
			expect(
				await verifyCombined(
					z.object({ token: z.string() }).parse(await secondRes.json()).token,
					secondOrganizationId,
				),
			).toBe(rotatedConcurrentKid);
		} finally {
			concurrentFx.close();
		}
	});

	it('batches readCliOrSessionPersonFleetSnapshot with unique D1 aliases and strict revoked precedence', async () => {
		const fx = await createMintBatchFixture({ assertUniqueBatchColumns: true });
		try {
			const liveId = uuid7Schema.parse('33333333-3333-7333-8333-333333333331');
			const revokedId = uuid7Schema.parse('33333333-3333-7333-8333-333333333332');
			const approvingLiveId = uuid7Schema.parse('33333333-3333-7333-8333-333333333333');
			const approvingRevokedId = uuid7Schema.parse('33333333-3333-7333-8333-333333333334');
			fx.sqlite
				.prepare(
					"INSERT INTO oauthClient(id,clientId,name,redirectUris,createdAt,updatedAt) VALUES('cli-client','owner-fleet-cli-local','CLI','[\"http://127.0.0.1/callback\"]',0,0)",
				)
				.run();
			fx.sqlite
				.prepare(
					"UPDATE organization_authorization_revisions SET revision = 7, state = 'active' WHERE id = ?",
				)
				.run(organizationId);
			fx.sqlite
				.prepare(
					"UPDATE person_organization_authorization_revisions SET revision = 3, state = 'inactive' WHERE id = ?",
				)
				.run(subjectId);
			const insertLogin = fx.sqlite.prepare(
				"INSERT INTO person_cli_login(id,user_id,client_id,organization_id,dpop_jkt,approving_session_id,expires_at,revoked_at,created_at,updated_at) VALUES(?,?,'owner-fleet-cli-local',?,?,?,?,?,0,0)",
			);
			for (const [id, jkt, revokedAt] of [
				[liveId, 'jkt-live', null],
				[revokedId, 'jkt-revoked', nowMs - 1_000],
				[approvingLiveId, 'jkt-approving-live', null],
				[approvingRevokedId, 'jkt-approving-revoked', nowMs - 1_000],
			] as const)
				insertLogin.run(id, personId, organizationId, jkt, sessionId, nowMs + 60_000, revokedAt);

			const auth = fx.httpConfiguration.store.authorizations;
			const expectedAuthorities = {
				subject: { id: subjectId, revision: 3, state: 'inactive' },
				organizationFence: { revision: 7, state: 'active' },
			};
			fx.counters.reset();
			const modern = await auth.readCliOrSessionPersonFleetSnapshot(
				personId,
				liveId,
				organizationId,
				'jkt-live',
			);
			expect(fx.counters.roundTrips).toBe(1);
			expect(fx.counters.readBatches).toEqual([3]);
			expect(modern).toMatchObject({ kind: 'available', value: expectedAuthorities });

			fx.counters.reset();
			const legacy = await auth.readCliOrSessionPersonFleetSnapshot(
				personId,
				sessionId,
				organizationId,
				'jkt-approving-live',
			);
			expect(fx.counters.roundTrips).toBe(1);
			expect(legacy).toMatchObject({ kind: 'available', value: expectedAuthorities });

			fx.counters.reset();
			const fallback = await auth.readCliOrSessionPersonFleetSnapshot(
				personId,
				sessionId,
				organizationId,
				'jkt-unmatched',
			);
			expect(fx.counters.roundTrips).toBe(1);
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

			const { runReadBatch: _ignoredBatch, ...sequentialPlatform } = fx.httpConfiguration.platform;
			const sequential = createSignInStore({
				openDatabase: fx.httpConfiguration.openDatabase,
				platform: sequentialPlatform,
				ownerEmail: fx.httpConfiguration.configuration.ownerEmail,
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
			fx.close();
		}
	});
});
