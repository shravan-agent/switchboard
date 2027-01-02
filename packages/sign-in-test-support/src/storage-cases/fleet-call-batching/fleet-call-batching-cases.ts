import {
	createCentralLinkClient,
	createSignInStore,
	epochMillisecondsSchema,
	fleetPermissionPolicyDigest,
	jwks,
	member,
	oauthClient,
	organization,
	organizationAuthorizationRevisions as organizationFence,
	organizationIdSchema,
	personCliLogin,
	personIdSchema,
	personLinkTokenClaimsSchema,
	personOrganizationAuthorizationRevisions as personFence,
	session,
	signInConfigurationSchema,
	uuid7Schema,
	type AuthorizationRevisionPush,
} from '@agent-collaboration/sign-in-core';
import {
	createAuthBffService,
	createOrganizationFleetCallGuard,
	createOrganizationFleetCallRunner,
	createPersonLinkMintProvider,
	createSignInHttpHandler,
	readSignInJwksResponse,
	type SignInHttpConfiguration,
} from '@agent-collaboration/sign-in-core/better-auth';
import { getCookies } from 'better-auth/cookies';
import { makeSignature } from 'better-auth/crypto';
import type { ResolvedSigningKey } from 'better-auth/plugins/jwt';
import { eq } from 'drizzle-orm';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { z } from 'zod';

import type { StorageCaseContext } from '#sign-in-test-support/storage-cases/storage-case-context';
import type { StorageCaseDefinition } from '#sign-in-test-support/storage-cases/storage-case-registry';
import {
	createStoragePerson,
	resetStorageCase,
} from '#sign-in-test-support/storage-cases/storage-case-utilities';
import { storageProviderProperties } from '#sign-in-test-support/storage-cases/storage-provider-fixture';
import { createManualDeadlines } from '#sign-in-test-support/test-fixtures/manual-deadlines';

async function seedWarmSigningKey(
	context: StorageCaseContext,
	configuration: SignInHttpConfiguration,
): Promise<{ readonly kid: string; readonly jwksJson: { readonly keys: readonly unknown[] } }> {
	const response = await readSignInJwksResponse(configuration);
	const parsed = z
		.object({ keys: z.array(z.looseObject({ kty: z.string(), kid: z.string() })) })
		.parse(await response.json());
	const first = parsed.keys[0];
	if (first !== undefined) return { kid: first.kid, jwksJson: parsed };
	// Bootstrap one key through the production lightweight signer.
	const provider = createPersonLinkMintProvider(configuration);
	const nowMs = context.platform.clock.now();
	const nowSeconds = Math.floor(nowMs / 1000);
	const organizationId = organizationIdSchema.parse(context.platform.ids.nextId());
	const personId = personIdSchema.parse(context.platform.ids.nextId());
	await provider.api.signPersonLinkToken({
		body: personLinkTokenClaimsSchema.parse({
			token_profile: 'person-ws-web',
			iss: configuration.configuration.issuer,
			aud: configuration.configuration.centralWebLinkAudience,
			sub: personId,
			jti: context.platform.ids.nextId(),
			sid: context.platform.ids.nextId(),
			organization_id: organizationId,
			authorization_subject_id: context.platform.ids.nextId(),
			person_revision: 1,
			organization_revision: 1,
			permission_policy_digest: fleetPermissionPolicyDigest,
			permissions: ['organization:view'],
			session_expires_at_ms: nowMs + 3_600_000,
			authorization_snapshot_at_ms: nowMs,
			authorization_snapshot_valid_until_ms: nowMs + 300_000,
			iat: nowSeconds,
			exp: nowSeconds + 60,
		}),
	});
	const after = z
		.object({ keys: z.array(z.looseObject({ kty: z.string(), kid: z.string() })) })
		.parse(await (await readSignInJwksResponse(configuration)).json());
	const created = after.keys[0];
	if (created === undefined) throw new Error('Expected bootstrapped JWKS signing key');
	return { kid: created.kid, jwksJson: after };
}

/**
 * F1 deciding test on both real SQLite and real D1: a ready organization with no confirmed stamp
 * takes the `seed` step, commits a person revision bump during `readStatementDigest`, and ends on
 * pass 2 with `renewal.kind === 'current'`. The guard must NOT trust the prefetched empty pending
 * revisions from pass 1; it must re-read and push the new revision before returning `ready`.
 */
async function seedWithInterleavedRevocationPushesBeforeReady(
	context: StorageCaseContext,
): Promise<unknown> {
	await resetStorageCase(context);
	const organizationId = organizationIdSchema.parse(context.platform.ids.nextId());
	const personId = context.platform.ids.nextId();
	const subjectId = context.platform.ids.nextId();
	const now = context.platform.clock.now();
	const nowSeconds = Math.floor(now / 1000);
	const base = storageProviderProperties(context, organizationId);
	const { kid } = await seedWarmSigningKey(context, base);
	await context
		.openDatabase()
		.insert(organization)
		.values({
			id: organizationId,
			name: 'Seeded org',
			slug: `seeded-org-${organizationId}`,
			createdAt: new Date(now),
			fleetState: 'ready',
		});
	await context.openDatabase().insert(organizationFence).values({
		id: organizationId,
		revision: 1,
		state: 'active',
		permissionPolicyDigest: fleetPermissionPolicyDigest,
		acknowledgedRevision: 1,
		nextAttemptAt: now,
		createdAt: now,
		updatedAt: now,
	});
	await context.openDatabase().insert(personFence).values({
		id: subjectId,
		organizationId,
		personId,
		revision: 1,
		state: 'active',
		acknowledgedRevision: 1,
		nextAttemptAt: now,
		createdAt: now,
		updatedAt: now,
	});
	const pushes: AuthorizationRevisionPush[] = [];
	const manual = createManualDeadlines();
	const stampClient = createCentralLinkClient({
		fetch: async () => new Response(null, { status: 503 }),
	});
	const configuration: SignInHttpConfiguration = {
		...base,
		platform: {
			...base.platform,
			deadlines: manual.deadlines,
			centralClient: {
				...stampClient,
				readStatementDigest: async () => {
					// Commit a person revocation while Central is answering the seed digest lookup.
					await context
						.openDatabase()
						.update(personFence)
						.set({ revision: 2, state: 'inactive', updatedAt: now })
						.where(eq(personFence.id, subjectId));
					return {
						kind: 'current',
						digest: 'a'.repeat(64),
						expiresAt: nowSeconds + 90 * 86_400,
						signingKeyId: kid,
					};
				},
				pushAuthorizationRevision: async (push) => {
					pushes.push(push);
					return { kind: 'acknowledged', acknowledgedRevision: push.revision };
				},
			},
		},
	};
	const batchesBefore = context.readBatchCount();
	const readiness = await createOrganizationFleetCallGuard(configuration)(organizationId);
	const batchesAfter = context.readBatchCount();
	const finalPersonRows = await context
		.openDatabase()
		.select({
			revision: personFence.revision,
			acknowledgedRevision: personFence.acknowledgedRevision,
		})
		.from(personFence)
		.where(eq(personFence.id, subjectId));
	return {
		usedReadBatch: batchesAfter > batchesBefore,
		kind: readiness.kind,
		renewal: readiness.renewal.kind,
		revisions: readiness.revisions,
		pushes: pushes.map((push) => `${push.kind}:${push.revision}:${push.state}`),
		finalPersonRows,
	};
}

/**
 * F3 deciding test on both real SQLite and real D1 (`d1ToRawMapping`): batched
 * `readCliOrSessionPersonFleetSnapshot` preserves every distinct same-named column (`session.id`
 * vs `personFence.id`, `personFence.revision` vs `organizationFence.revision`, `personFence.state`
 * vs `organizationFence.state`), enforces strict revoked/expired CLI precedence over a live
 * browser session, and matches the sequential fallback (`runReadBatch: undefined`) identically.
 */
async function cliSnapshotBatchAliasesAndPrecedence(context: StorageCaseContext): Promise<unknown> {
	await resetStorageCase(context);
	const now = context.platform.clock.now();
	const nowDate = new Date(now);
	const personId = await createStoragePerson(context, 'cli-batch-owner@example.invalid');
	const organizationId = organizationIdSchema.parse(context.platform.ids.nextId());
	const sessionId = uuid7Schema.parse(context.platform.ids.nextId());
	const subjectId = uuid7Schema.parse(context.platform.ids.nextId());
	const liveLoginId = uuid7Schema.parse(context.platform.ids.nextId());
	const revokedLoginId = uuid7Schema.parse(context.platform.ids.nextId());
	const expiredLoginId = uuid7Schema.parse(context.platform.ids.nextId());
	const approvingLiveLoginId = uuid7Schema.parse(context.platform.ids.nextId());
	const approvingRevokedLoginId = uuid7Schema.parse(context.platform.ids.nextId());
	const clientId = 'owner-fleet-cli-local';
	const dpopLive = 'dpop-jkt-live';
	const dpopRevoked = 'dpop-jkt-revoked';
	const dpopUnmatched = 'dpop-jkt-unmatched';
	await context
		.openDatabase()
		.insert(organization)
		.values({
			id: organizationId,
			name: 'CLI Batch Org',
			slug: `cli-batch-${organizationId}`,
			createdAt: nowDate,
		});
	await context.openDatabase().insert(member).values({
		id: context.platform.ids.nextId(),
		organizationId,
		userId: personId,
		role: 'owner',
		createdAt: nowDate,
	});
	await context
		.openDatabase()
		.insert(oauthClient)
		.values({
			id: context.platform.ids.nextId(),
			clientId,
			name: 'Owner Fleet CLI',
			redirectUris: JSON.stringify(['http://127.0.0.1/callback']),
			createdAt: nowDate,
			updatedAt: nowDate,
		});
	await context
		.openDatabase()
		.insert(session)
		.values({
			id: sessionId,
			token: 'cli-batch-browser-token',
			userId: personId,
			activeOrganizationId: organizationId,
			secondFactorAt: now - 5_000,
			secondFactorMethod: 'passkey',
			expiresAt: new Date(now + 3_600_000),
			createdAt: nowDate,
			updatedAt: nowDate,
		});
	await context.openDatabase().insert(organizationFence).values({
		id: organizationId,
		revision: 7,
		state: 'active',
		permissionPolicyDigest: fleetPermissionPolicyDigest,
		acknowledgedRevision: 7,
		nextAttemptAt: now,
		createdAt: now,
		updatedAt: now,
	});
	await context.openDatabase().insert(personFence).values({
		id: subjectId,
		organizationId,
		personId,
		revision: 3,
		state: 'inactive',
		acknowledgedRevision: 3,
		nextAttemptAt: now,
		createdAt: now,
		updatedAt: now,
	});
	const loginBase = {
		userId: personId,
		clientId,
		organizationId,
		secondFactorAt: now - 30_000,
		secondFactorMethod: 'app',
		approvingSessionId: sessionId,
		createdAt: nowDate,
		updatedAt: nowDate,
	};
	await context
		.openDatabase()
		.insert(personCliLogin)
		.values([
			{
				...loginBase,
				id: liveLoginId,
				dpopJkt: 'dpop-named-live',
				expiresAt: new Date(now + 7_200_000),
				revokedAt: null,
			},
			{
				...loginBase,
				id: revokedLoginId,
				dpopJkt: 'dpop-named-revoked',
				expiresAt: new Date(now + 7_200_000),
				revokedAt: new Date(now - 1_000),
			},
			{
				...loginBase,
				id: expiredLoginId,
				dpopJkt: 'dpop-named-expired',
				expiresAt: new Date(now - 1_000),
				revokedAt: null,
			},
			{
				...loginBase,
				id: approvingLiveLoginId,
				dpopJkt: dpopLive,
				expiresAt: new Date(now + 7_200_000),
				revokedAt: null,
			},
			{
				...loginBase,
				id: approvingRevokedLoginId,
				dpopJkt: dpopRevoked,
				expiresAt: new Date(now + 7_200_000),
				revokedAt: new Date(now - 1_000),
			},
		]);

	const { runReadBatch: _ignoredBatch, ...sequentialPlatform } = context.platform;
	const sequentialStore = createSignInStore({
		openDatabase: context.openDatabase,
		platform: sequentialPlatform,
		ownerEmail: 'storage-owner@example.invalid',
	});
	const runCaseSet = async (
		authorizations: StorageCaseContext['store']['authorizations'],
	): Promise<unknown> => {
		const bySessionFallback = await authorizations.readCliOrSessionPersonFleetSnapshot(
			personId,
			sessionId,
			organizationId,
			dpopUnmatched,
		);
		const byNamedLive = await authorizations.readCliOrSessionPersonFleetSnapshot(
			personId,
			liveLoginId,
			organizationId,
			'dpop-named-live',
		);
		const byApprovingLive = await authorizations.readCliOrSessionPersonFleetSnapshot(
			personId,
			sessionId,
			organizationId,
			dpopLive,
		);
		const byNamedRevoked = await authorizations.readCliOrSessionPersonFleetSnapshot(
			personId,
			revokedLoginId,
			organizationId,
			'dpop-named-revoked',
		);
		const byNamedExpired = await authorizations.readCliOrSessionPersonFleetSnapshot(
			personId,
			expiredLoginId,
			organizationId,
			'dpop-named-expired',
		);
		const byApprovingRevoked = await authorizations.readCliOrSessionPersonFleetSnapshot(
			personId,
			sessionId,
			organizationId,
			dpopRevoked,
		);
		return {
			bySessionFallback:
				bySessionFallback.kind === 'available' ? bySessionFallback.value : bySessionFallback,
			byNamedLive: byNamedLive.kind === 'available' ? byNamedLive.value : byNamedLive,
			byApprovingLive:
				byApprovingLive.kind === 'available' ? byApprovingLive.value : byApprovingLive,
			byNamedRevoked: byNamedRevoked.kind === 'available' ? byNamedRevoked.value : byNamedRevoked,
			byNamedExpired: byNamedExpired.kind === 'available' ? byNamedExpired.value : byNamedExpired,
			byApprovingRevoked:
				byApprovingRevoked.kind === 'available' ? byApprovingRevoked.value : byApprovingRevoked,
		};
	};
	const batchesBefore = context.readBatchCount();
	const batched = await runCaseSet(context.store.authorizations);
	const batchesUsed = context.readBatchCount() - batchesBefore;
	const sequential = await runCaseSet(sequentialStore.authorizations);
	const parsedBatched = z
		.object({
			bySessionFallback: z.object({
				memberRole: z.string().nullable(),
				subject: z.object({
					id: z.string(),
					revision: z.number(),
					state: z.string(),
				}),
				organizationFence: z.object({
					revision: z.number(),
					state: z.string(),
					permissionPolicyDigest: z.string(),
				}),
			}),
			byNamedLive: z.object({
				subject: z.object({ id: z.string(), revision: z.number(), state: z.string() }),
				organizationFence: z.object({ revision: z.number(), state: z.string() }),
				confirmation: z.object({ kind: z.literal('confirmed'), method: z.string() }),
			}),
			byApprovingLive: z.object({
				subject: z.object({ id: z.string(), revision: z.number(), state: z.string() }),
				organizationFence: z.object({ revision: z.number(), state: z.string() }),
			}),
			byNamedRevoked: z.null(),
			byNamedExpired: z.null(),
			byApprovingRevoked: z.null(),
		})
		.parse(batched);
	return {
		batchesUsed,
		matchesSequentialFallback: JSON.stringify(batched) === JSON.stringify(sequential),
		distinctSubjectIdPreserved:
			parsedBatched.bySessionFallback.subject.id === subjectId &&
			parsedBatched.bySessionFallback.subject.id !== sessionId,
		distinctRevisionsPreserved:
			parsedBatched.bySessionFallback.subject.revision === 3 &&
			parsedBatched.bySessionFallback.organizationFence.revision === 7 &&
			parsedBatched.byNamedLive.subject.revision === 3 &&
			parsedBatched.byNamedLive.organizationFence.revision === 7 &&
			parsedBatched.byApprovingLive.subject.revision === 3 &&
			parsedBatched.byApprovingLive.organizationFence.revision === 7,
		distinctStatesPreserved:
			parsedBatched.bySessionFallback.subject.state === 'inactive' &&
			parsedBatched.bySessionFallback.organizationFence.state === 'active' &&
			parsedBatched.byNamedLive.subject.state === 'inactive' &&
			parsedBatched.byNamedLive.organizationFence.state === 'active',
		fresherApprovingSessionConfirmationUsed: parsedBatched.byNamedLive.confirmation.method,
		refusedRevokedAndExpiredLogins:
			parsedBatched.byNamedRevoked === null &&
			parsedBatched.byNamedExpired === null &&
			parsedBatched.byApprovingRevoked === null,
	};
}

/**
 * F5 deciding test on both real SQLite and real D1: a stored JWKS row with nullable `alg`, `crv`,
 * and `expiresAt` still parses and signs a verifiable token through the batched readiness path,
 * while a corrupt JWKS row alongside a valid key fails closed as `row-unparseable`.
 */
async function legacyNullableJwksRowSignsAndCorruptRowFailsClosed(
	context: StorageCaseContext,
): Promise<unknown> {
	await resetStorageCase(context);
	const now = context.platform.clock.now();
	const nowSeconds = Math.floor(now / 1000);
	const organizationId = organizationIdSchema.parse(context.platform.ids.nextId());
	const personId = personIdSchema.parse(context.platform.ids.nextId());
	const base = storageProviderProperties(context, organizationId);
	const { kid, jwksJson } = await seedWarmSigningKey(context, base);
	// Simulate a legacy stored key written before alg/crv columns were populated.
	await context
		.openDatabase()
		.update(jwks)
		.set({ alg: null, crv: null, expiresAt: null })
		.where(eq(jwks.id, kid));
	await context
		.openDatabase()
		.insert(organization)
		.values({
			id: organizationId,
			name: 'Legacy JWKS Org',
			slug: `legacy-jwks-${organizationId}`,
			createdAt: new Date(now),
			fleetState: 'ready',
			fleetStampDigest: 'b'.repeat(64),
			fleetStampExpiresAt: nowSeconds + 90 * 86_400,
			fleetStampSigningKeyId: kid,
		});
	await context.openDatabase().insert(organizationFence).values({
		id: organizationId,
		revision: 1,
		state: 'active',
		permissionPolicyDigest: fleetPermissionPolicyDigest,
		acknowledgedRevision: 1,
		nextAttemptAt: now,
		createdAt: now,
		updatedAt: now,
	});
	let resolvedKey: ResolvedSigningKey | undefined;
	const batchesBefore = context.readBatchCount();
	const runner = createOrganizationFleetCallRunner(base, {
		onResolvedSigningKey: (key) => {
			resolvedKey = key ?? undefined;
		},
	});
	const outcome = await runner({
		organizationId,
		send: async () => {
			const signer = createPersonLinkMintProvider({
				...base,
				readResolvedKey: () => resolvedKey,
			});
			return signer.api.signPersonLinkToken({
				body: personLinkTokenClaimsSchema.parse({
					token_profile: 'person-ws-web',
					iss: base.configuration.issuer,
					aud: base.configuration.centralWebLinkAudience,
					sub: personId,
					jti: context.platform.ids.nextId(),
					sid: context.platform.ids.nextId(),
					organization_id: organizationId,
					authorization_subject_id: context.platform.ids.nextId(),
					person_revision: 1,
					organization_revision: 1,
					permission_policy_digest: fleetPermissionPolicyDigest,
					permissions: ['organization:view'],
					session_expires_at_ms: now + 3_600_000,
					authorization_snapshot_at_ms: now,
					authorization_snapshot_valid_until_ms: now + 300_000,
					iat: nowSeconds,
					exp: nowSeconds + 60,
				}),
			});
		},
		answeredUnavailable: () => false,
		atDeadline: { token: '' },
	});
	const batchesAfter = context.readBatchCount();
	let verifiedLegacyKid: string | null = null;
	if (outcome.kind === 'sent') {
		const jwkSet = createLocalJWKSet(
			z.object({ keys: z.array(z.looseObject({ kty: z.string() })) }).parse(jwksJson),
		);
		const verified = await jwtVerify(outcome.answer.token, jwkSet, {
			issuer: base.configuration.issuer,
			audience: base.configuration.centralWebLinkAudience,
			typ: 'at+jwt',
			algorithms: ['EdDSA'],
			currentDate: new Date(epochMillisecondsSchema.parse(now)),
		});
		verifiedLegacyKid = verified.protectedHeader.kid ?? null;
	}
	// Insert a corrupt row beside the valid key: signing state must fail closed.
	await context
		.openDatabase()
		.insert(jwks)
		.values({
			id: context.platform.ids.nextId(),
			publicKey: '{"kty":"OKP"}',
			privateKey: '{}',
			createdAt: new Date(now - 10_000),
			expiresAt: null,
			alg: 'UNSUPPORTED_ALG',
			crv: null,
		});
	const corruptReadiness = await createOrganizationFleetCallGuard(base)(organizationId);
	return {
		usedReadBatch: batchesAfter > batchesBefore,
		legacySent: outcome.kind === 'sent',
		verifiedLegacyKidMatches: verifiedLegacyKid === kid,
		corruptReadiness,
	};
}

/**
 * F4 deciding dual-host test (real D1 binding on workerd + real SQLite on Node): steady-state
 * direct HTTP and AuthBff ws/web-token mints execute in exactly 2 driver round-trips and 0 writes
 * with production-like machineLogin + firstPartyWebClients enabled, while missing cookies do 0 RTs
 * and expired sessions do 1 RT.
 */
async function steadyStateMintRoundTripsAndWrites(context: StorageCaseContext): Promise<unknown> {
	await resetStorageCase(context);
	const now = context.platform.clock.now();
	const nowSeconds = Math.floor(now / 1000);
	const organizationId = organizationIdSchema.parse(context.platform.ids.nextId());
	const sessionId = uuid7Schema.parse(context.platform.ids.nextId());
	const subjectId = context.platform.ids.nextId();
	const webClientId = 'storage-first-party-web';
	const base = storageProviderProperties(context, organizationId);
	const httpConfiguration: SignInHttpConfiguration = {
		...base,
		endSessionSigningKey: 'test-only-storage-end-session-'.repeat(3),
		firstPartyWebClientSecrets: { [webClientId]: 'test-only-web-secret-'.repeat(3) },
		configuration: signInConfigurationSchema.parse({
			...base.configuration,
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
		}),
	};
	const { kid, jwksJson } = await seedWarmSigningKey(context, httpConfiguration);
	const personId = await createStoragePerson(context, 'driver-count@example.invalid');
	await context
		.openDatabase()
		.insert(organization)
		.values({
			id: organizationId,
			name: 'Driver Count Org',
			slug: `driver-count-${organizationId}`,
			createdAt: new Date(now),
			fleetState: 'ready',
			fleetStampDigest: 'a'.repeat(64),
			fleetStampExpiresAt: nowSeconds + 90 * 86_400,
			fleetStampSigningKeyId: kid,
		});
	await context
		.openDatabase()
		.insert(member)
		.values({
			id: context.platform.ids.nextId(),
			organizationId,
			userId: personId,
			role: 'owner',
			createdAt: new Date(now),
		});
	await context.openDatabase().insert(organizationFence).values({
		id: organizationId,
		revision: 1,
		state: 'active',
		permissionPolicyDigest: fleetPermissionPolicyDigest,
		acknowledgedRevision: 1,
		nextAttemptAt: now,
		createdAt: now,
		updatedAt: now,
	});
	await context.openDatabase().insert(personFence).values({
		id: subjectId,
		organizationId,
		personId,
		revision: 1,
		state: 'active',
		acknowledgedRevision: 1,
		nextAttemptAt: now,
		createdAt: now,
		updatedAt: now,
	});
	const sessionToken = 'storage-driver-count-session-token';
	await context
		.openDatabase()
		.insert(session)
		.values({
			id: sessionId,
			userId: personId,
			activeOrganizationId: organizationId,
			token: sessionToken,
			expiresAt: new Date(now + 3_600_000),
			createdAt: new Date(now),
			updatedAt: new Date(now),
		});
	const issuer = httpConfiguration.configuration.issuer;
	const signature = await makeSignature(sessionToken, httpConfiguration.secret);
	const cookie = `${getCookies({ baseURL: issuer }).sessionToken.name}=${encodeURIComponent(`${sessionToken}.${signature}`)}`;
	const handler = createSignInHttpHandler(httpConfiguration);
	const bff = createAuthBffService(httpConfiguration);
	const jwkSet = createLocalJWKSet(
		z.object({ keys: z.array(z.looseObject({ kty: z.string() })) }).parse(jwksJson),
	);
	const verifyKid = async (token: string): Promise<string | null> => {
		const verified = await jwtVerify(token, jwkSet, {
			issuer,
			audience: httpConfiguration.configuration.centralWebLinkAudience,
			typ: 'at+jwt',
			algorithms: ['EdDSA'],
			currentDate: new Date(epochMillisecondsSchema.parse(now)),
		});
		const claims = personLinkTokenClaimsSchema.parse(verified.payload);
		return claims.organization_id === organizationId && claims.sub === personId
			? (verified.protectedHeader.kid ?? null)
			: null;
	};
	const mintUrl = `${issuer}/api/fleet/organizations/${organizationId}/ws/web-token`;

	// 1. Direct HTTP steady state
	context.resetDriverTrips();
	const directRes = await handler(
		new Request(mintUrl, {
			method: 'POST',
			headers: { 'content-type': 'application/json', origin: issuer, cookie },
			body: '{}',
		}),
	);
	const directTrips = context.driverTrips();
	const directToken =
		directRes.status === 200
			? z.object({ token: z.string() }).parse(await directRes.json()).token
			: '';
	const directKidMatches = directToken !== '' && (await verifyKid(directToken)) === kid;

	// 2. Split-origin AuthBff steady state
	context.resetDriverTrips();
	const bffRes = await bff.mintPersonLinkWebToken({
		sub: personId,
		sid: sessionId,
		organizationId,
	});
	const bffTrips = context.driverTrips();
	const bffKidMatches = bffRes.ok && (await verifyKid(bffRes.token)) === kid;

	// 3. Direct HTTP missing cookie (0 RTs, 0 writes)
	context.resetDriverTrips();
	const missingCookieRes = await handler(
		new Request(mintUrl, {
			method: 'POST',
			headers: { 'content-type': 'application/json', origin: issuer },
			body: '{}',
		}),
	);
	const missingCookieTrips = context.driverTrips();

	// 4. Direct HTTP expired session (1 RT, 0 writes)
	await context
		.openDatabase()
		.update(session)
		.set({ expiresAt: new Date(now - 1000) })
		.where(eq(session.id, sessionId));
	context.resetDriverTrips();
	const expiredSessionRes = await handler(
		new Request(mintUrl, {
			method: 'POST',
			headers: { 'content-type': 'application/json', origin: issuer, cookie },
			body: '{}',
		}),
	);
	const expiredSessionTrips = context.driverTrips();

	return {
		direct: { status: directRes.status, trips: directTrips, kidMatches: directKidMatches },
		bff: { ok: bffRes.ok, trips: bffTrips, kidMatches: bffKidMatches },
		missingCookie: { status: missingCookieRes.status, trips: missingCookieTrips },
		expiredSession: { status: expiredSessionRes.status, trips: expiredSessionTrips },
	};
}

export const fleetCallBatchingCases: readonly StorageCaseDefinition[] = [
	{
		name: 'fleet call batching: a person revision committed during stamp seed is re-read and pushed before ready (F1)',
		expected: {
			usedReadBatch: true,
			kind: 'ready',
			renewal: 'current',
			revisions: { kind: 'delivered', acknowledged: 1, deferred: 0, discrepancies: 0 },
			pushes: ['person:2:inactive'],
			finalPersonRows: [{ revision: 2, acknowledgedRevision: 2 }],
		},
		run: seedWithInterleavedRevocationPushesBeforeReady,
	},
	{
		name: 'fleet call batching: batched CLI snapshot keeps distinct aliased columns on D1 and enforces revoked-login precedence (F2, F3)',
		expected: {
			batchesUsed: 6,
			matchesSequentialFallback: true,
			distinctSubjectIdPreserved: true,
			distinctRevisionsPreserved: true,
			distinctStatesPreserved: true,
			fresherApprovingSessionConfirmationUsed: 'passkey',
			refusedRevokedAndExpiredLogins: true,
		},
		run: cliSnapshotBatchAliasesAndPrecedence,
	},
	{
		name: 'fleet call batching: legacy nullable jwks rows still sign and corrupt jwks rows fail closed (F5)',
		expected: {
			usedReadBatch: true,
			legacySent: true,
			verifiedLegacyKidMatches: true,
			corruptReadiness: {
				kind: 'unavailable',
				renewal: { kind: 'store-unavailable', reason: 'row-unparseable' },
				revisions: { kind: 'not-attempted' },
			},
		},
		run: legacyNullableJwksRowSignsAndCorruptRowFailsClosed,
	},
	{
		name: 'fleet call batching: steady-state direct HTTP and AuthBff ws/web-token mints run in exactly 2 round-trips and 0 writes (F4)',
		expected: {
			direct: { status: 200, trips: { roundTrips: 2, writes: 0, batches: 1 }, kidMatches: true },
			bff: { ok: true, trips: { roundTrips: 2, writes: 0, batches: 1 }, kidMatches: true },
			missingCookie: { status: 401, trips: { roundTrips: 0, writes: 0, batches: 0 } },
			expiredSession: { status: 401, trips: { roundTrips: 1, writes: 0, batches: 0 } },
		},
		run: steadyStateMintRoundTripsAndWrites,
	},
];
