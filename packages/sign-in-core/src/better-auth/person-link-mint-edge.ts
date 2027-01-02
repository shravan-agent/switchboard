import {
	createDpopReplayStore,
	isDpopProofError,
	verifyDpopProof,
	verifyJwsAccessToken,
	type DpopReplayStore,
	type VerifiedDpopProof,
} from '@better-auth/core/oauth2';
import { z } from 'zod';

import { fleetPermissionsForRole } from '#sign-in-core/better-auth/fleet-permission-policy';
import type { SignInProvider } from '#sign-in-core/better-auth/provider-configuration';
import { verifiedSessionCookie } from '#sign-in-core/better-auth/shell-session-plugin';
import type { SignInConfiguration } from '#sign-in-core/contracts/deployment-configuration';
import { personFleetTokenClaimsSchema } from '#sign-in-core/contracts/person-fleet-token';
import {
	centralPersonLinkUrl,
	personLinkTokenAnswerSchema,
	type PersonLinkTokenAnswer,
} from '#sign-in-core/contracts/person-link-mint';
import type { PersonLinkClient } from '#sign-in-core/contracts/person-link-token';
import { uuid7Schema, type SignInPlatform } from '#sign-in-core/contracts/sign-in-platform';
import {
	noopSignInTracer,
	runSignInTracedOperation,
	scrubSignInSpanRoute,
	type SignInTracer,
} from '#sign-in-core/contracts/sign-in-tracing';
import type { RunOrganizationFleetCall } from '#sign-in-core/organizations/organization-fleet-call';
import { mintGuardedPersonLink } from '#sign-in-core/person-link/person-link-guarded-mint';
import { readPersonLinkMintBody } from '#sign-in-core/person-link/person-link-mint-body';
import {
	decidePersonLinkMint,
	type PersonLinkBrowserAuthentication,
	type PersonLinkCliAuthentication,
	type PersonLinkMintRefusal,
	type PersonLinkMintPorts,
} from '#sign-in-core/person-link/person-link-mint-route';
import { privateResponseHeaders } from '#sign-in-core/response-release/private-response';
import { personIdSchema, type SignInStore } from '#sign-in-core/storage/models/sign-in-store';

const publishedJwksSchema = z.object({ keys: z.array(z.looseObject({ kty: z.string() })) });
type PublishedJwks = z.infer<typeof publishedJwksSchema>;

/** Every mint answer, refusal or token, is private to its caller and never sniffed or shared. */
const personLinkMintHeaders = privateResponseHeaders;

/**
 * The one algorithm a CLI mint proof may use: the CLI's proof key is ES256 (person-proof-key.ts),
 * so a proof under any other algorithm is not the CLI's.
 */
const personLinkMintProofAlgorithms = ['ES256'] as const;

export type PersonMintAuthProvider = {
	readonly $context: Promise<{
		readonly internalAdapter: Parameters<typeof createDpopReplayStore>[0];
	}>;
	readonly api: Pick<SignInProvider['api'], 'getJwks'>;
};

export type PersonLinkMintProvider = PersonMintAuthProvider & {
	readonly api: Pick<SignInProvider['api'], 'getJwks' | 'signPersonLinkToken'>;
};

/** Both mint families authenticate against the same live session and proof stores. */
export interface PersonMintEdge<TProvider extends PersonMintAuthProvider = SignInProvider> {
	readonly request: Request;
	readonly secret: string;
	readonly configuration: SignInConfiguration;
	readonly platform: Pick<SignInPlatform, 'clock' | 'ids'>;
	readonly store: Pick<SignInStore, 'persons' | 'authorizations'>;
	readonly provider: TProvider;
	/** The organization's fleet-call guard run, which every authorized mint goes through. */
	readonly runFleetCall: RunOrganizationFleetCall;
	readonly tracer?: SignInTracer | undefined;
}
export function createPersonMintPorts(
	props: PersonMintEdge<PersonMintAuthProvider>,
): PersonLinkMintPorts {
	const { request, configuration, platform } = props;
	const tracer = props.tracer ?? noopSignInTracer;
	const spanAttributes = { 'url.route': scrubSignInSpanRoute(new URL(request.url).pathname) };

	return {
		clock: platform.clock,
		ids: platform.ids,
		permissionsForRole: fleetPermissionsForRole,
		authenticateBrowserSession: (organizationId): Promise<PersonLinkBrowserAuthentication> =>
			runSignInTracedOperation(
				async () => {
					try {
						const token = await verifiedSessionCookie(
							request.headers,
							configuration.issuer,
							props.secret,
						);
						if (!token) return { kind: 'refused' };
						const result = await props.store.authorizations.readBrowserPersonFleetSnapshotByToken(
							token,
							organizationId,
						);
						if (result.kind === 'store-unavailable') return { kind: 'unavailable' };
						if (!result.value) return { kind: 'refused' };
						return { kind: 'authenticated', ...result.value };
					} catch {
						return { kind: 'unavailable' };
					}
				},
				(run) => tracer.withSpan('sign-in.person-link-mint.browser-session', spanAttributes, run),
			),
		async authenticateCliCredential({ accessToken, proof }): Promise<PersonLinkCliAuthentication> {
			// The token is the person-fleet token sign-in issued: its EdDSA signature against this
			// deployment's own JWKS, its issuer, the admin audience and its closed profile.
			// This deployment's published keys, read from the provider's own JWKS endpoint; a read
			// the store cannot answer is sign-in unavailable, never a refused credential.
			const jwks = observedJwksRead(async () =>
				publishedJwksSchema.parse(await props.provider.api.getJwks()),
			);
			let claims;
			try {
				claims = personFleetTokenClaimsSchema.safeParse(
					await verifyJwsAccessToken(accessToken, {
						jwksFetch: jwks.read,
						verifyOptions: {
							issuer: configuration.issuer,
							audience: configuration.centralAdminAudience,
							typ: 'at+jwt',
							// H2: sign-in signs only Ed25519; no other algorithm is ever accepted.
							algorithms: ['EdDSA'],
							currentDate: new Date(platform.clock.now()),
						},
					}),
				);
			} catch {
				return jwks.startedWithoutAnswer() ? { kind: 'unavailable' } : { kind: 'refused' };
			}
			if (!claims.success) return { kind: 'refused' };
			try {
				const context = await props.provider.$context;
				await verifyPersonLinkMintProof({
					proof,
					url: new URL(new URL(request.url).pathname, configuration.issuer).toString(),
					accessToken,
					expectedJkt: claims.data.cnf.jkt,
					nowSeconds: Math.floor(platform.clock.now() / 1000),
					replayStore: replayStoreCoveringLastAcceptedSecond(
						createDpopReplayStore(context.internalAdapter),
					),
				});
			} catch (error) {
				return isDpopProofError(error) ? { kind: 'refused' } : { kind: 'unavailable' };
			}
			const personId = personIdSchema.safeParse(claims.data.sub);
			const sessionId = uuid7Schema.safeParse(claims.data.sid);
			// The token's signed organization travels with the caller: the route mints for no other.
			return personId.success && sessionId.success
				? {
						kind: 'authenticated',
						caller: {
							personId: personId.data,
							sessionId: sessionId.data,
							dpopJkt: claims.data.cnf.jkt,
						},
						organizationId: claims.data.organization_id,
					}
				: { kind: 'refused' };
		},
		async readAuthorizationSnapshot(caller, organizationId) {
			return caller.dpopJkt === undefined
				? props.store.authorizations.readPersonFleetSnapshot(
						caller.personId,
						caller.sessionId,
						organizationId,
					)
				: props.store.authorizations.readCliOrSessionPersonFleetSnapshot(
						caller.personId,
						caller.sessionId,
						organizationId,
						caller.dpopJkt,
					);
		},
	};
}
export async function respondToPersonLinkMint(
	props: PersonMintEdge<PersonLinkMintProvider> & {
		readonly client: PersonLinkClient;
		readonly organizationSegment: string;
	},
): Promise<Response> {
	const { request, configuration } = props;
	const tracer = props.tracer ?? noopSignInTracer;
	const spanAttributes = { 'url.route': scrubSignInSpanRoute(new URL(request.url).pathname) };
	const decision = await decidePersonLinkMint({
		request: {
			method: request.method,
			client: props.client,
			organizationSegment: props.organizationSegment,
			headers: request.headers,
			readBody: async () => readPersonLinkMintBody(request),
		},
		configuration,
		ports: createPersonMintPorts(props),
	});
	const result = await runSignInTracedOperation(
		async () =>
			mintGuardedPersonLink({
				decision,
				runFleetCall: props.runFleetCall,
				async signToken(claims) {
					try {
						const signed = await props.provider.api.signPersonLinkToken({ body: claims });
						return { kind: 'signed', token: signed.token };
					} catch {
						return { kind: 'unavailable' };
					}
				},
			}),
		(run) => tracer.withSpan('sign-in.person-link-mint.authorize-and-sign', spanAttributes, run),
	);
	if (result.kind === 'refuse') return personLinkMintRefusalResponse(result);
	const answer: PersonLinkTokenAnswer = personLinkTokenAnswerSchema.parse({
		token: result.token,
		url: centralPersonLinkUrl({
			centralWebSocketOrigin: configuration.centralWebSocketOrigin,
			organizationId: result.organizationId,
			client: props.client,
		}),
	});
	return Response.json(answer, { status: 200, headers: personLinkMintHeaders });
}

/**
 * A CLI mint's proof, by Better Auth's own DPoP check as the token endpoint runs it: this POST and
 * this route's exact URL, the token's hash and key, a stored one-time `jti`, and only the CLI's
 * own algorithm (ES256). Rejects with a DPoP proof error when the proof is refused.
 */
export async function verifyPersonLinkMintProof(props: {
	readonly proof: string;
	readonly url: string;
	readonly accessToken: string;
	readonly expectedJkt: string;
	readonly nowSeconds: number;
	readonly replayStore: DpopReplayStore;
}): Promise<VerifiedDpopProof> {
	return verifyDpopProof({
		proofJwt: props.proof,
		method: 'POST',
		url: props.url,
		accessToken: props.accessToken,
		expectedJkt: props.expectedJkt,
		requireAth: true,
		nowSeconds: props.nowSeconds,
		signingAlgorithms: personLinkMintProofAlgorithms,
		replayStore: props.replayStore,
	});
}

/**
 * A JWKS read the token verifier may start, and whether one it started never answered a key
 * set: the store failed, timed out or answered something that is not a key set.
 */
export function observedJwksRead(read: () => Promise<PublishedJwks>): {
	readonly read: () => Promise<PublishedJwks>;
	readonly startedWithoutAnswer: () => boolean;
} {
	let state: 'not-started' | 'started' | 'answered' = 'not-started';
	return {
		read: async (): Promise<PublishedJwks> => {
			state = 'started';
			const jwks = await read();
			state = 'answered';
			return jwks;
		},
		startedWithoutAnswer: (): boolean => state === 'started',
	};
}

/**
 * Keeps every DPoP replay marker one full second past the last instant its proof is accepted.
 *
 * Better Auth 1.7.11 accepts a proof through the whole second `iat + maxAge`: it refuses only when
 * `nowSeconds - iat > proofMaxAgeSeconds` (`@better-auth/core/dist/oauth2/dpop.mjs:171`). But it
 * reserves the replay marker until `(iat + maxAge) * 1000` ms, the start of that second (`:185`).
 * Verification cleanup deletes rows by millisecond time (`expiresAt < now`), so during that last
 * accepted second a used proof's marker can already be gone and the same proof reserved again.
 *
 * Remove when upstream aligns acceptance and retention. The defect, its evidence, how to recreate
 * it and the removal check are in `dpop-replay-window.workaround.md` beside this file.
 */
export function replayStoreCoveringLastAcceptedSecond(store: DpopReplayStore): DpopReplayStore {
	return {
		reserve: (reservation) =>
			store.reserve({
				...reservation,
				expiresAt: new Date(reservation.expiresAt.getTime() + 1000),
			}),
	};
}

export function personLinkMintRefusalResponse(refusal: PersonLinkMintRefusal): Response {
	return Response.json(
		{ error: refusal.reason },
		{
			status: refusal.status,
			headers: {
				...personLinkMintHeaders,
				...(refusal.status === 405 ? { allow: 'POST' } : {}),
			},
		},
	);
}
