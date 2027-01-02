import { getCookies } from 'better-auth/cookies';
import { makeSignature } from 'better-auth/crypto';
import type { ResolvedSigningKey } from 'better-auth/plugins/jwt';
import { eq } from 'drizzle-orm';
import { z } from 'zod';

import {
	authBffSessionSchema,
	organizationBffActionSchema,
	organizationBffPayloadSchemas,
	type AuthBffResult,
	type AuthBffRefusal,
	type OrganizationBffAnswer,
} from '#sign-in-core/better-auth/auth-bff-contracts';
import { mintEndSessionProof } from '#sign-in-core/better-auth/end-session-proof';
import { fleetPermissionsForRole } from '#sign-in-core/better-auth/fleet-permission-policy';
import {
	createOrganizationFleetCallRunner,
	createOrganizationRevisionDrainTarget,
	createPersonLinkMintProvider,
} from '#sign-in-core/better-auth/organization-fleet-call-guard';
import {
	createSignInHttpHandler,
	type SignInHttpConfiguration,
	type SignInHttpHandlerOptions,
} from '#sign-in-core/better-auth/sign-in-http-handler';
import {
	readSignedInNavigationAccount,
	resolveSignedInNavigationTarget,
	respondToSignedInNavigation,
	routeContextDestination,
	type SignedInNavigationAccount,
} from '#sign-in-core/better-auth/sign-in-navigation';
import { requireStoredValue } from '#sign-in-core/better-auth/store-result-adapters';
import { deriveOriginTopology } from '#sign-in-core/contracts/deployment-configuration';
import { trustedSignInClientAddressHeader } from '#sign-in-core/contracts/sign-in-client-address';
import { switchboardEndSessionPath } from '#sign-in-core/contracts/sign-in-navigation';
import { runAuthorizationRevisionDrain } from '#sign-in-core/organizations/authorization-revision-drainer';
import { fleetPermissionPolicyDigest } from '#sign-in-core/organizations/fleet-permission-policy-digest';
import { decidePersonLinkClaims } from '#sign-in-core/organizations/person-link-claims';
import {
	signedInRouteAnswerSchema,
	type SignedInAppState,
} from '#sign-in-core/pages/islands/sign-in-island-state';
import { mintGuardedPersonLink } from '#sign-in-core/person-link/person-link-guarded-mint';
import { refusalForClaims } from '#sign-in-core/person-link/person-link-mint-route';
import { admitSignInRequest } from '#sign-in-core/request-limits/sign-in-request-admission';
import type { LiveOwnerSession } from '#sign-in-core/storage/models/person-session-records';
import {
	organizationIdSchema,
	type OrganizationId,
} from '#sign-in-core/storage/models/sign-in-store';
import { invitation } from '#sign-in-core/storage/sign-in-schema';

type SessionInput = z.infer<typeof authBffSessionSchema>;
const unavailable = (): { readonly ok: false; readonly refusal: AuthBffRefusal } => ({
	ok: false,
	refusal: { kind: 'unavailable' },
});

/** Private BFF calls accept domain operations; the auth host retains all identity and mutation owners. */
export function createAuthBffService(
	configuration: SignInHttpConfiguration,
	options?: Pick<SignInHttpHandlerOptions, 'deferAfterResponse' | 'tracer'>,
): {
	verifySession: (
		input: SessionInput & { readonly activeOrganizationId?: OrganizationId },
	) => Promise<
		AuthBffResult<{
			readonly account: SignedInNavigationAccount;
			readonly activeOrganizationId: OrganizationId | null;
			readonly authSessionExpiresAtMs: number;
		}>
	>;
	readSignedInRouteContext: (
		input: SessionInput & { readonly route: string },
	) => Promise<AuthBffResult<{ readonly context: SignedInAppState }>>;
	mintPersonLinkWebToken: (
		input: SessionInput & { readonly organizationId: OrganizationId },
	) => Promise<AuthBffResult<{ readonly token: string; readonly expiresAt: number }>>;
	executeOrganizationAction: (
		input: SessionInput & { readonly action: z.infer<typeof organizationBffActionSchema> },
	) => Promise<OrganizationBffAnswer>;
	revokeSession: (
		input: SessionInput & { readonly postLogoutRedirectUri: string },
	) => Promise<AuthBffResult<{ readonly endSessionProof: string; readonly endSessionUrl: string }>>;
} {
	const sessionCookieName = getCookies({ baseURL: configuration.configuration.issuer }).sessionToken
		.name;
	async function liveSession(
		input: SessionInput,
	): Promise<AuthBffResult<{ readonly current: LiveOwnerSession }>> {
		const parsed = authBffSessionSchema.safeParse(input);
		if (!parsed.success) return { ok: false, refusal: { kind: 'session-revoked' } };
		const status = requireStoredValue(
			await configuration.store.persons.readPersonSessionWithStatus(
				parsed.data.sub,
				parsed.data.sid,
			),
		);
		switch (status.kind) {
			case 'live':
				return { ok: true, current: status.current };
			case 'expired':
				return { ok: false, refusal: { kind: 'session-expired' } };
			case 'revoked':
				return { ok: false, refusal: { kind: 'session-revoked' } };
			default:
				return status satisfies never;
		}
	}
	async function authenticatedRequest(
		current: LiveOwnerSession,
		path: string,
		body?: object,
	): Promise<Response> {
		const signature = await makeSignature(current.session.token, configuration.secret);
		const headers = new Headers({
			cookie: `${sessionCookieName}=${encodeURIComponent(`${current.session.token}.${signature}`)}`,
			origin: configuration.configuration.issuer,
			'sec-fetch-site': 'same-origin',
			[trustedSignInClientAddressHeader]: 'bff-person:' + current.user.id,
		});
		if (body !== undefined) headers.set('content-type', 'application/json');
		return createSignInHttpHandler(
			configuration,
			options,
		)(
			new Request(new URL(path, configuration.configuration.issuer), {
				method: body === undefined ? 'GET' : 'POST',
				headers,
				...(body === undefined ? {} : { body: JSON.stringify(body) }),
			}),
		);
	}
	async function admitBff(input: SessionInput, path: string): Promise<AuthBffRefusal | null> {
		const admission = await admitSignInRequest({
			request: new Request(new URL(path, configuration.configuration.issuer), {
				headers: { [trustedSignInClientAddressHeader]: 'bff-person:' + input.sub },
			}),
			platform: configuration.platform,
		});
		return admission.kind === 'allowed' ? null : responseRefusal(admission.response);
	}
	async function responseRefusal(response: Response): Promise<AuthBffRefusal | null> {
		if (response.ok) return null;
		if (response.status === 401 || response.status === 303) return { kind: 'session-revoked' };
		if (response.status === 429) {
			const retry = z.coerce
				.number()
				.int()
				.positive()
				.safeParse(response.headers.get('retry-after'));
			return { kind: 'rate-limited', retryAfterSeconds: retry.success ? retry.data : 60 };
		}
		if (response.status === 403) {
			const body = z
				.object({
					message: z.string().optional(),
					code: z.string().optional(),
					kind: z.string().optional(),
				})
				.safeParse(
					await response
						.clone()
						.json()
						.catch(() => null),
				);
			if (body.success && body.data.kind === 'redirect') return { kind: 'not-member' };
			return body.success &&
				(body.data.message === 'secondFactorRequired' ||
					body.data.code === 'SECOND_FACTOR_REQUIRED')
				? { kind: 'second-factor-required', maxAgeSeconds: 900, acr: 'urn:switchboard:2fa:any' }
				: { kind: 'role-insufficient' };
		}
		return { kind: 'unavailable' };
	}
	async function actionReply<Kind extends keyof typeof organizationBffPayloadSchemas, Payload>(
		kind: Kind,
		current: LiveOwnerSession,
		path: string,
		body: object | undefined,
		schema: z.ZodType<Payload>,
	): Promise<
		AuthBffResult<{ readonly action: Kind; readonly status: number; readonly payload: Payload }>
	> {
		const response = await authenticatedRequest(current, path, body);
		const refusal = await responseRefusal(response);
		if (refusal !== null) return { ok: false, refusal };
		const payload = schema.parse(await response.json());
		if (typeof payload === 'object' && payload !== null && 'kind' in payload) {
			if (payload.kind === 'unavailable') return unavailable();
			if (payload.kind === 'signed-out') return { ok: false, refusal: { kind: 'session-revoked' } };
			if (payload.kind === 'refused') return { ok: false, refusal: { kind: 'role-insufficient' } };
		}
		return { ok: true, action: kind, status: response.status, payload };
	}
	return {
		async verifySession(input) {
			try {
				const parsed = authBffSessionSchema
					.extend({ activeOrganizationId: organizationIdSchema.optional() })
					.parse(input);
				const live = await liveSession({ sid: parsed.sid, sub: parsed.sub });
				if (!live.ok) return live;
				if (
					parsed.activeOrganizationId !== undefined &&
					requireStoredValue(
						await configuration.store.organizations.readMemberRole({
							organizationId: parsed.activeOrganizationId,
							personId: parsed.sub,
						}),
					) === null
				)
					return { ok: false, refusal: { kind: 'not-member' } };
				const account = await readSignedInNavigationAccount({
					session: { kind: 'session', value: live.current },
					store: configuration.store,
					clock: configuration.platform.clock,
				});
				if (account === null) return { ok: false, refusal: { kind: 'session-revoked' } };
				if (account.activeOrganization === null)
					return { ok: false, refusal: { kind: 'not-member' } };
				return {
					ok: true,
					account,
					activeOrganizationId: account.activeOrganization.organizationId,
					authSessionExpiresAtMs: live.current.session.expiresAt.getTime(),
				};
			} catch {
				return unavailable();
			}
		},
		async readSignedInRouteContext(input) {
			try {
				const parsed = authBffSessionSchema
					.extend({
						route: z
							.string()
							.startsWith('/')
							.refine((route) => !route.startsWith('//') && !/[\\#\p{Cc}]/u.test(route)),
					})
					.parse(input);
				const path = '/api/fleet/signed-in-route-context?route=' + encodeURIComponent(parsed.route);
				let response: Response;
				if (configuration.platform.runReadBatch) {
					const destination = routeContextDestination(
						new URL(path, configuration.configuration.issuer),
					);
					if (!destination) return unavailable();
					const target = resolveSignedInNavigationTarget(destination.pathname);
					const page =
						target?.page ??
						(destination.pathname === '/organization-admin' ? '/organization-admin' : undefined);
					if (!page) return unavailable();
					const { machineLogin, centralWebSocketOrigin } = configuration.configuration;
					const result = requireStoredValue(
						await configuration.store.navigation.readNavigationBundleBySession({
							personId: parsed.sub,
							sessionId: parsed.sid,
							page,
							...(machineLogin ? { routerClientId: machineLogin.routerClientId } : {}),
						}),
					);
					if (result.kind !== 'live')
						return {
							ok: false,
							refusal: { kind: result.kind === 'expired' ? 'session-expired' : 'session-revoked' },
						};
					const denied = await admitBff(parsed, path);
					if (denied) return { ok: false, refusal: denied };
					const topology = deriveOriginTopology(configuration.configuration);
					response = await respondToSignedInNavigation({
						page,
						contextOnly: true,
						url: destination,
						headers: new Headers(),
						readBundle: async () => result.bundle,
						readAccount: async () => null,
						store: configuration.store,
						platform: configuration.platform,
						machineLoginEnabled: machineLogin !== undefined,
						centralWebSocketOrigin,
						...(target?.kind === 'focusedApproval'
							? { focusedApprovalId: target.focusedApprovalId }
							: {}),
						...(topology.kind === 'split-origin' ? { appOrigin: topology.appOrigin } : {}),
						...(machineLogin
							? {
									routerClientId: machineLogin.routerClientId,
									openDatabase: configuration.openDatabase,
								}
							: {}),
					});
				} else {
					const live = await liveSession({ sid: parsed.sid, sub: parsed.sub });
					if (!live.ok) return live;
					response = await authenticatedRequest(live.current, path);
				}
				const refusal = await responseRefusal(response);
				if (refusal !== null) return { ok: false, refusal };
				const context = signedInRouteAnswerSchema.parse(await response.json());
				return context.kind === 'signed-in-app'
					? { ok: true, context }
					: { ok: false, refusal: { kind: 'not-member' } };
			} catch {
				return unavailable();
			}
		},
		async mintPersonLinkWebToken(input) {
			try {
				const parsed = authBffSessionSchema
					.extend({ organizationId: organizationIdSchema })
					.parse(input);
				const { platform, configuration: settings } = configuration;
				const snapshotAt = platform.clock.now();
				const snapshot = requireStoredValue(
					await configuration.store.authorizations.readPersonFleetSnapshot(parsed.sub, parsed.sid, {
						browserOrganizationId: parsed.organizationId,
					}),
				);
				if (!snapshot) return { ok: false, refusal: { kind: 'session-revoked' } };
				if (snapshot.sessionExpiresAt <= snapshotAt)
					return { ok: false, refusal: { kind: 'session-expired' } };
				const denied = await admitBff(
					parsed,
					`/api/fleet/organizations/${parsed.organizationId}/ws/web-token`,
				);
				if (denied) return { ok: false, refusal: denied };
				const claims = decidePersonLinkClaims({
					client: 'web',
					subject: parsed.sub,
					sessionId: parsed.sid,
					issuer: settings.issuer,
					audience: settings.centralWebLinkAudience,
					issuedAtSeconds: Math.floor(platform.clock.now() / 1000),
					tokenId: platform.ids.nextId(),
					issuance: {
						snapshot,
						snapshotAt,
						permissionsForRole: fleetPermissionsForRole,
						loadedPolicyDigest: fleetPermissionPolicyDigest,
						tokenLifetimeMilliseconds: settings.accessTokenSeconds * 1000,
					},
				});
				if (claims.kind === 'refused') {
					const { status } = refusalForClaims(claims.reason);
					if (status === 403) return { ok: false, refusal: { kind: 'role-insufficient' } };
					if (status === 401) return { ok: false, refusal: { kind: 'session-revoked' } };
					return unavailable();
				}
				let resolvedSigningKey: ResolvedSigningKey | undefined;
				const result = await mintGuardedPersonLink({
					decision: {
						kind: 'authorized',
						organizationId: parsed.organizationId,
						request: {},
						claims: claims.claims,
					},
					runFleetCall: createOrganizationFleetCallRunner(configuration, {
						onResolvedSigningKey: (key) => {
							resolvedSigningKey = key ?? undefined;
						},
					}),
					async signToken(body) {
						const provider = createPersonLinkMintProvider({
							...configuration,
							readResolvedKey: () => resolvedSigningKey,
						});
						const signed = await provider.api.signPersonLinkToken({ body });
						return { kind: 'signed', token: signed.token };
					},
				});
				return result.kind === 'minted'
					? { ok: true, token: result.token, expiresAt: claims.claims.exp * 1000 }
					: unavailable();
			} catch {
				return unavailable();
			}
		},
		async executeOrganizationAction(input): Promise<OrganizationBffAnswer> {
			try {
				const parsed = authBffSessionSchema
					.extend({ action: organizationBffActionSchema })
					.parse(input);
				const live = await liveSession({ sid: parsed.sid, sub: parsed.sub });
				if (!live.ok) return live;
				const action = parsed.action;
				if (
					'organizationId' in action &&
					requireStoredValue(
						await configuration.store.organizations.readMemberRole({
							organizationId: action.organizationId,
							personId: parsed.sub,
						}),
					) === null
				)
					return { ok: false, refusal: { kind: 'not-member' } };
				if (action.kind === 'cancel-invitation') {
					const target = (
						await configuration
							.openDatabase()
							.select({ organizationId: invitation.organizationId })
							.from(invitation)
							.where(eq(invitation.id, action.invitationId))
							.limit(1)
					)[0];
					if (target?.organizationId !== action.organizationId)
						return { ok: false, refusal: { kind: 'not-member' } };
				}
				switch (action.kind) {
					case 'self-context':
						return await actionReply(
							action.kind,
							live.current,
							'/api/auth/organization/self-context',
							undefined,
							organizationBffPayloadSchemas[action.kind],
						);
					case 'people-list':
						return await actionReply(
							action.kind,
							live.current,
							`/api/auth/organization/people-list?organizationId=${action.organizationId}&offset=${String(action.offset)}`,
							undefined,
							organizationBffPayloadSchemas[action.kind],
						);
					case 'person-membership':
						return await actionReply(
							action.kind,
							live.current,
							'/api/auth/organization/person-membership',
							{ organizationId: action.organizationId, email: action.email },
							organizationBffPayloadSchemas[action.kind],
						);
					case 'set-active':
						return await actionReply(
							action.kind,
							live.current,
							'/api/auth/organization/set-active',
							{ organizationId: action.organizationId },
							organizationBffPayloadSchemas[action.kind],
						);
					case 'invite-member':
						return await actionReply(
							action.kind,
							live.current,
							'/api/auth/organization/invite-member',
							{ email: action.email, role: action.role, organizationId: action.organizationId },
							organizationBffPayloadSchemas[action.kind],
						);
					case 'cancel-invitation':
						return await actionReply(
							action.kind,
							live.current,
							'/api/auth/organization/cancel-invitation',
							{ invitationId: action.invitationId },
							organizationBffPayloadSchemas[action.kind],
						);
					case 'accept-invitation':
						return await actionReply(
							action.kind,
							live.current,
							'/api/auth/organization/accept-invitation',
							{ invitationId: action.invitationId },
							organizationBffPayloadSchemas[action.kind],
						);
					case 'remove-member':
						return await actionReply(
							action.kind,
							live.current,
							'/api/auth/organization/remove-member',
							{ memberIdOrEmail: action.memberIdOrEmail, organizationId: action.organizationId },
							organizationBffPayloadSchemas[action.kind],
						);
					case 'workspace-member-candidate':
						return await actionReply(
							action.kind,
							live.current,
							'/api/auth/organization/workspace-member-candidate',
							{ email: action.email, organizationId: action.organizationId },
							organizationBffPayloadSchemas[action.kind],
						);
					default:
						return action satisfies never;
				}
			} catch {
				return unavailable();
			}
		},
		async revokeSession(input) {
			try {
				const parsed = authBffSessionSchema
					.extend({ postLogoutRedirectUri: z.string() })
					.parse(input);
				if (
					!configuration.configuration.firstPartyWebClients?.some(
						(client) =>
							new URL(client.postLogoutRedirectPath, client.origin).href ===
							parsed.postLogoutRedirectUri,
					)
				)
					return { ok: false, refusal: { kind: 'role-insufficient' } };
				if (
					configuration.endSessionSigningKey === undefined ||
					configuration.endSessionSigningKey.length < 32
				)
					return unavailable();
				const live = await liveSession({ sid: parsed.sid, sub: parsed.sub });
				if (!live.ok) return live;
				const deleted = requireStoredValue(
					await configuration.store.persons.deleteSession(parsed.sid),
				);
				if (deleted.organizationIds.length > 0)
					options?.deferAfterResponse?.(
						runAuthorizationRevisionDrain({
							store: configuration.store,
							platform: configuration.platform,
							drainOrganization: createOrganizationRevisionDrainTarget(configuration),
							priorityOrganizationIds: deleted.organizationIds,
						}),
					);
				const endSessionProof = await mintEndSessionProof({
					issuer: configuration.configuration.issuer,
					key: configuration.endSessionSigningKey,
					sid: parsed.sid,
					sub: parsed.sub,
					jti: configuration.platform.ids.nextId(),
					now: configuration.platform.clock.now(),
				});
				const endSessionUrl = new URL(
					switchboardEndSessionPath,
					configuration.configuration.issuer,
				);
				endSessionUrl.searchParams.set('end_session_proof', endSessionProof);
				endSessionUrl.searchParams.set('post_logout_redirect_uri', parsed.postLogoutRedirectUri);
				return { ok: true, endSessionProof, endSessionUrl: endSessionUrl.href };
			} catch {
				return unavailable();
			}
		},
	};
}
export type AuthBffService = ReturnType<typeof createAuthBffService>;
