import { DEVICE_CODE_GRANT_TYPE } from '@better-auth/oauth-provider';
import type { ResolvedSigningKey } from 'better-auth/plugins/jwt';

import { respondToDeviceApprovalPage } from '#sign-in-core/better-auth/device-approval-page';
import { renderFactorFormResponse } from '#sign-in-core/better-auth/factor-enrollment-page';
import { readFirstPartyWebAuthorization } from '#sign-in-core/better-auth/first-party-web-authorization';
import { respondToMcpPortalMint } from '#sign-in-core/better-auth/mcp-portal-mint-edge';
import { respondToMcpSessionMint } from '#sign-in-core/better-auth/mcp-session-mint-edge';
import { ownerAuthorizationContinuation } from '#sign-in-core/better-auth/minimal-owner-pages';
import { respondToOrganizationAdminPage } from '#sign-in-core/better-auth/organization-admin-http-route';
import { organizationAdminPagePath } from '#sign-in-core/better-auth/organization-admin-page';
import {
	createOrganizationRevisionDrainTarget,
	createOrganizationFleetCallRunner,
	createPersonLinkMintProvider,
} from '#sign-in-core/better-auth/organization-fleet-call-guard';
import { organizationChoiceAllows } from '#sign-in-core/better-auth/organization-permission-check';
import { readNativeOrganizationSessionView } from '#sign-in-core/better-auth/organization-read-session';
import { bootstrapOwnerClient } from '#sign-in-core/better-auth/owner-client-bootstrap';
import { completePasskeySignIn } from '#sign-in-core/better-auth/passkey-sign-in-completion';
import {
	deviceRequestError,
	handlePersonCliDeviceCodeStart,
	parseDeviceForm,
	projectDevicePollError,
} from '#sign-in-core/better-auth/person-cli-device-start';
import {
	respondToPersonLinkMint,
	type PersonLinkMintProvider,
} from '#sign-in-core/better-auth/person-link-mint-edge';
import {
	createSignInProvider,
	type SignInProviderProps,
} from '#sign-in-core/better-auth/provider-configuration';
import {
	createProviderRequestState,
	recordCommittedFences,
	type ProviderRequestState,
} from '#sign-in-core/better-auth/provider-request-state';
import {
	releaseProviderRequest,
	socialLinkRefusal,
	basicClientId,
	recordSocialLoginOutcome,
} from '#sign-in-core/better-auth/provider-response-release';
import { readProviderRouterBody } from '#sign-in-core/better-auth/provider-router-body';
import { verifiedSessionCookie } from '#sign-in-core/better-auth/shell-session-plugin';
import {
	readApprovalContinuation,
	routeAnswer,
	matchContributedPage,
	collectContributedScripts,
	routeContextDestination,
	type ServerRouteAdmissionDescriptor,
	readSignedInNavigationAccount,
	resolveSignedInNavigationTarget,
	respondToSignedInNavigation,
	type ApprovalContinuation,
} from '#sign-in-core/better-auth/sign-in-navigation';
import {
	signedInLandingPath,
	respondToOwnerPage,
	invalidRequestResponse,
	seeOtherPath,
} from '#sign-in-core/better-auth/sign-in-page-dispatch';
import { respondToStagingVerificationEntry } from '#sign-in-core/better-auth/staging-verification-entry';
import {
	personSessionPorts,
	requireStoredValue,
} from '#sign-in-core/better-auth/store-result-adapters';
import {
	createPerUserComposeRateLimiter,
	respondToUiComposeRequest,
	uiComposePath,
	type ComposeRateLimitChecker,
	type ComposeRateLimitPolicy,
	type ComposerProxyTarget,
} from '#sign-in-core/composer-edge/sign-in-compose-route';
import { deriveOriginTopology } from '#sign-in-core/contracts/deployment-configuration';
import {
	deviceContinuationPageProps,
	readDeviceContinuation,
	type DeviceContinuation,
} from '#sign-in-core/contracts/device-continuation';
import {
	matchMcpPortalMintPath,
	matchMcpSessionMintPath,
} from '#sign-in-core/contracts/mcp-portal-mint';
import { mintPageNonce } from '#sign-in-core/contracts/page-nonce';
import { matchPersonLinkTokenPath } from '#sign-in-core/contracts/person-link-mint';
import { organizationPeoplePermission } from '#sign-in-core/contracts/sign-in-navigation';
import { signedInRouteContextPath } from '#sign-in-core/contracts/sign-in-route-bundles';
import { noopSignInTracer, type SignInTracer } from '#sign-in-core/contracts/sign-in-tracing';
import type { StagingVerificationSecret } from '#sign-in-core/contracts/staging-verification-secret';
import { guardMachineLoginDecisions } from '#sign-in-core/machine-login/fleet-guarded-machine-decisions';
import { machineDeviceRequestIsValid } from '#sign-in-core/machine-login/machine-device-requests';
import {
	fleetLoginDiscoveryResponseSchema,
	unavailableMachineLoginDecisions,
} from '#sign-in-core/machine-login/machine-login-contracts';
import * as connectorCallback from '#sign-in-core/mcp-portal-callback/connector-callback-contracts';
import { connectorOAuthCallbackPath } from '#sign-in-core/mcp-portal-callback/connector-callback-path';
import { respondToConnectorOAuthCallback } from '#sign-in-core/mcp-portal-callback/connector-oauth-callback-route';
import { mcpSessionMintRefusalResponse } from '#sign-in-core/mcp-portal-mint/mcp-session-mint-refusal';
import { runAuthorizationRevisionDrain } from '#sign-in-core/organizations/authorization-revision-drainer';
import { renderAuthErrorPage, renderConsentPage } from '#sign-in-core/pages/auth-error-page';
import { pageAssetResponse } from '#sign-in-core/pages/page-document';
import {
	admitSignInRequest,
	providerLimitedResponse,
} from '#sign-in-core/request-limits/sign-in-request-admission';
import { temporarilyUnavailableMachineTokenResponse } from '#sign-in-core/response-release/machine-device-response';
import { organizationReadResponse } from '#sign-in-core/response-release/organization-request-errors';
import {
	privateResponseHeaders,
	signInUnavailableResponse,
	tokenTemporarilyUnavailableResponse,
} from '#sign-in-core/response-release/private-response';
import { isPublicSignInRoute } from '#sign-in-core/response-release/sign-in-request-handler';
import {
	isStagingVerificationRequest,
	stagingVerificationOffering,
} from '#sign-in-core/staging-verification/staging-verification-request';
import { readMachineEnrollmentClient } from '#sign-in-core/storage/machine-client-store';
export type SignInHttpConfiguration = Omit<
	SignInProviderProps,
	'authority' | 'generatedClientId' | 'requestState' | 'tokenClientId'
> & {
	/** The host's separate `STAGING_VERIFICATION_SECRET`; the entry needs it `configured`. */
	readonly stagingVerificationSecret?: StagingVerificationSecret;
};

export {
	createPerUserComposeRateLimiter,
	uiComposePath,
	type ComposeRateLimitChecker,
	type ComposeRateLimitPolicy,
	type ComposerProxyTarget,
};

/** Real Better Auth HTTP always returns through the portable release fence. No raw person API is published. */
export type { ServerRouteAdmissionDescriptor };
export interface SignInHttpHandlerOptions {
	readonly extraSignedInRoutes?: readonly ServerRouteAdmissionDescriptor[];
	readonly vaultOAuthCallback?: connectorCallback.VaultOAuthCallbackClient | undefined;
	readonly tracer?: SignInTracer | undefined;
	/** The host keeps work alive past the response: `waitUntil` on Workers, tracked on Node. */
	readonly deferAfterResponse?: (work: Promise<unknown>) => void;
	/** Optional stateless composer proxy upstream for same-origin `POST /api/ui/compose`. */
	readonly composerProxy?: ComposerProxyTarget | undefined;
	/** Optional per-user sliding-window rate limit for `POST /api/ui/compose` (default 20 / 60s). */
	readonly composeRateLimit?: ComposeRateLimitPolicy | undefined;
	/** Optional externally scoped compose rate-limit checker (e.g. Cloudflare binding or isolate-scoped limiter). */
	readonly checkComposeRateLimit?: ComposeRateLimitChecker | undefined;
}

export function createSignInHttpHandler(
	configurationInput: SignInHttpConfiguration,
	options: SignInHttpHandlerOptions = {},
): (request: Request) => Promise<Response> {
	const extraRoutes = options.extraSignedInRoutes ?? [];
	const assets = collectContributedScripts(extraRoutes);
	const tracer = options.tracer ?? noopSignInTracer;
	const decisions = configurationInput.machineLoginDecisions;
	const runFleetCall = createOrganizationFleetCallRunner(configurationInput);
	const configuration: SignInHttpConfiguration = {
		...configurationInput,
		...(decisions === undefined
			? {}
			: {
					machineLoginDecisions: guardMachineLoginDecisions({ decisions, runFleetCall }),
				}),
	};
	const machineLogin = configuration.configuration.machineLogin;
	const checkComposeRateLimit =
		options.checkComposeRateLimit ??
		createPerUserComposeRateLimiter({
			clock: configuration.platform.clock,
			...(options.composeRateLimit === undefined ? {} : options.composeRateLimit),
		});
	const stagingVerification = stagingVerificationOffering({
		configuration: configuration.configuration,
		secret: configuration.stagingVerificationSecret,
		authSecret: configuration.secret,
		crypto: configuration.platform.crypto,
	});
	return async (incomingRequest: Request): Promise<Response> => {
		const asset = pageAssetResponse(incomingRequest, assets);
		if (asset !== null) return asset;
		const state = createProviderRequestState();
		try {
			return await respondToSignInRequest(incomingRequest, state);
		} finally {
			// r3 section 5: a committed fence change hints a bounded drain once the response is ready;
			// its global due scan also recovers prior deferred rows and missed hints.
			if (state.committedFenceOrganizations.size > 0)
				options.deferAfterResponse?.(
					runAuthorizationRevisionDrain({
						...configuration,
						drainOrganization: createOrganizationRevisionDrainTarget(configuration),
						priorityOrganizationIds: [...state.committedFenceOrganizations],
					}),
				);
		}
	};
	async function respondToSignInRequest(
		incomingRequest: Request,
		state: ProviderRequestState,
	): Promise<Response> {
		const persons = personSessionPorts(configuration.store.persons);
		let passkeyAuditPending = false;
		let machineToken = false;
		let personCliRefresh = false;
		try {
			// Tier-1 staging only. Not offered, or reached under another origin, this path meets the
			// same 404 as any unoffered route, counted as ordinary traffic.
			const stagingRequest = isStagingVerificationRequest(incomingRequest, stagingVerification);
			const contribution = matchContributedPage(extraRoutes, new URL(incomingRequest.url));
			const admission = await admitSignInRequest({
				request: incomingRequest,
				platform: configuration.platform,
				offering: {
					stagingVerificationEntry: stagingRequest,
					contributedPage: contribution !== undefined,
				},
			});
			if (admission.kind === 'refused')
				return connectorCallback.protectAdmissionRefusal(incomingRequest, admission.response);
			const request = admission.request;
			const url = new URL(request.url);
			const topology = deriveOriginTopology(configuration.configuration);

			const authorizationUrl = new URL(request.url);
			if (url.pathname === '/api/auth/oauth2/authorize') {
				if (request.method === 'POST')
					authorizationUrl.search = new URLSearchParams(await request.clone().text()).toString();
				else if (request.method !== 'GET') return invalidRequestResponse();
			}
			const webAuthorization =
				url.pathname === '/api/auth/oauth2/authorize'
					? readFirstPartyWebAuthorization(authorizationUrl.href, configuration.configuration)
					: ({ kind: 'absent' } as const);
			if (webAuthorization.kind === 'refused') return invalidRequestResponse();
			if (stagingRequest && stagingVerification.kind === 'offered')
				return await respondToStagingVerificationEntry({
					request,
					offering: stagingVerification,
					provider: { ...configuration, requestState: state },
				});
			const readCurrentAccount = (): ReturnType<typeof readSignedInNavigationAccount> =>
				createSignInProvider({
					...configuration,
					requestState: state,
					authority: { kind: 'public' },
				})
					.api.getSession({
						headers: request.headers,
						query: { disableCookieCache: true, disableRefresh: true },
					})
					.then((session) =>
						readSignedInNavigationAccount({
							session: readNativeOrganizationSessionView(session),
							store: configuration.store,
							clock: configuration.platform.clock,
						}),
					);
			if (url.pathname === connectorOAuthCallbackPath)
				return await respondToConnectorOAuthCallback({
					request,
					issuer: configuration.configuration.issuer,
					...(topology.kind === 'split-origin' ? { appOrigin: topology.appOrigin } : {}),
					readAccount: readCurrentAccount,
					landingPathOf: signedInLandingPath,
					vaultOAuthCallback: options.vaultOAuthCallback,
					tracer,
				});
			if (url.pathname === uiComposePath)
				return await respondToUiComposeRequest({
					expectedOrigin: new URL(configuration.configuration.issuer).origin,
					request,
					readAccount: readCurrentAccount,
					checkRateLimit: checkComposeRateLimit,
					...(options.composerProxy === undefined ? {} : { composerProxy: options.composerProxy }),
				});
			if (
				topology.kind === 'split-origin' &&
				url.pathname === '/machines' &&
				request.method === 'GET'
			)
				return seeOtherPath(topology.appOrigin + url.pathname);
			if (
				!isPublicSignInRoute(
					url.pathname,
					request.method,
					machineLogin !== undefined,
					contribution !== undefined,
				)
			)
				return Response.json(
					{ error: 'not-found' },
					// The session mint promises a private answer even where it is not offered.
					matchMcpSessionMintPath(url.pathname) === null
						? { status: 404 }
						: { status: 404, headers: privateResponseHeaders },
				);
			if (topology.kind === 'split-origin') {
				const target = resolveSignedInNavigationTarget(url.pathname);
				if (
					(target !== null && target.page !== '/me') ||
					url.pathname === organizationAdminPagePath ||
					contribution !== undefined
				)
					return seeOtherPath(topology.appOrigin + url.pathname);
			}
			if (request.method === 'GET' && url.pathname === '/') {
				const account = await readCurrentAccount();
				if (
					account !== null &&
					signedInLandingPath(account) === '/approvals' &&
					topology.kind === 'split-origin'
				)
					return seeOtherPath(topology.appOrigin + '/');
				return seeOtherPath(account === null ? '/sign-in' : signedInLandingPath(account));
			}
			if (request.method === 'GET' && url.pathname === '/api/auth/error')
				return renderAuthErrorPage({
					nonce: mintPageNonce(configuration.platform.crypto),
					error: url.searchParams.get('error'),
				});
			if (request.method === 'GET' && url.pathname === '/consent') {
				const account = await readCurrentAccount();
				if (account === null) return seeOtherPath('/sign-in');
				const active = account.activeOrganization;
				const enrolled = account.factorPage === 'confirmed' || account.factorPage === 'confirm';
				return renderConsentPage({
					nonce: mintPageNonce(configuration.platform.crypto),
					hasActiveOrganization: active !== null && enrolled,
					showOrganizationAdmin: active?.role === 'owner',
					showPeopleLink:
						active !== null && organizationChoiceAllows(active.role, organizationPeoplePermission),
					showMachinesLink:
						active !== null &&
						machineLogin !== undefined &&
						organizationChoiceAllows(active.role, 'machine:enroll'),
				});
			}
			if (machineLogin !== undefined && url.pathname === '/.well-known/fleet-login') {
				if (!(await machineDeviceRequestIsValid(request, false))) return invalidRequestResponse();
				return Response.json(
					fleetLoginDiscoveryResponseSchema.parse({
						client_id: machineLogin.routerClientId,
						link_url: machineLogin.linkUrlTemplate,
					}),
					{ headers: { 'cache-control': 'no-store' } },
				);
			}
			if (url.pathname === '/api/auth/device/code') {
				const started = await handlePersonCliDeviceCodeStart(request, configuration);
				if (started !== null) return started;
			}
			if (url.pathname.startsWith('/api/auth/cli-device/')) {
				if (
					request.headers.has('authorization') ||
					request.headers.get('origin') !== new URL(configuration.configuration.issuer).origin
				)
					return Response.json(
						{ error: 'access_denied' },
						{ status: 403, headers: { 'cache-control': 'no-store' } },
					);
				if (
					url.search !== '' ||
					request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !==
						'application/json'
				)
					return deviceRequestError('invalid_request');
			}
			if (url.pathname === '/device') {
				if (machineLogin !== undefined && !(await machineDeviceRequestIsValid(request, false)))
					return invalidRequestResponse();
				return await respondToDeviceApprovalPage({
					request,
					configuration,
					provider: createSignInProvider({
						...configuration,
						requestState: state,
						authority: { kind: 'public' },
					}),
					signIn: async (inner) => {
						const innerState = createProviderRequestState();
						try {
							return await respondToSignInRequest(inner, innerState);
						} finally {
							recordCommittedFences(state, {
								organizationIds: [...innerState.committedFenceOrganizations],
							});
						}
					},
				});
			}
			passkeyAuditPending = url.pathname === '/api/auth/passkey/verify-authentication';
			const mcpMint = matchMcpPortalMintPath(url.pathname);
			const personLinkMint = matchPersonLinkTokenPath(url.pathname);
			if (mcpMint?.kind === 'mint' || personLinkMint?.kind === 'mint') {
				let mintProvider: ReturnType<typeof createSignInProvider> | undefined;
				const provider = (): ReturnType<typeof createSignInProvider> =>
					(mintProvider ??= createSignInProvider({
						...configuration,
						requestState: state,
						authority: { kind: 'public' },
					}));
				const edge = {
					request,
					configuration: configuration.configuration,
					platform: configuration.platform,
					store: configuration.store,
					secret: configuration.secret,
					runFleetCall,
					tracer,
				};
				if (mcpMint?.kind === 'mint') {
					const { route } = mcpMint;
					if (route.kind !== 'machine-session')
						return await respondToMcpPortalMint({ ...edge, provider: provider(), route });
					// Route admission already refused this mint where machine login is not configured.
					if (machineLogin !== undefined)
						return await respondToMcpSessionMint({
							provider: provider(),
							...edge,
							route,
							platform: configuration.platform,
							openDatabase: configuration.openDatabase,
							machineAudience: machineLogin.machineAudience,
							decisions: configuration.machineLoginDecisions ?? unavailableMachineLoginDecisions,
						});
				}
				if (personLinkMint?.kind === 'mint') {
					let resolvedSigningKey: ResolvedSigningKey | undefined;
					let personLinkMintProvider: PersonLinkMintProvider | undefined;
					const personLinkRunFleetCall = createOrganizationFleetCallRunner(configuration, {
						onResolvedSigningKey: (key) => {
							resolvedSigningKey = key ?? undefined;
						},
					});
					return await respondToPersonLinkMint({
						get provider() {
							return (personLinkMintProvider ??= createPersonLinkMintProvider({
								...configuration,
								readResolvedKey: () => resolvedSigningKey,
							}));
						},
						...edge,
						runFleetCall: personLinkRunFleetCall,
						client: personLinkMint.client,
						organizationSegment: personLinkMint.organizationSegment,
					});
				}
			}
			if (url.pathname === organizationAdminPagePath)
				return await respondToOrganizationAdminPage({ request, state, configuration, tracer });
			// `/approvals/<requestId>` serves the `/approvals` page focused on that request (D118);
			// route admission already refused every other path under `/approvals/`.
			const contextOnly = url.pathname === signedInRouteContextPath;
			if (contextOnly && request.headers.has('authorization'))
				return routeAnswer({ kind: 'refused' }, 403);
			const destination = contextOnly ? routeContextDestination(url) : url;
			if (destination === null) return routeAnswer({ kind: 'refused' }, 404);
			const extra = contextOnly ? matchContributedPage(extraRoutes, destination) : contribution;
			const signedInTarget = resolveSignedInNavigationTarget(destination.pathname);
			const page =
				signedInTarget?.page ??
				(destination.pathname === organizationAdminPagePath
					? organizationAdminPagePath
					: extra?.bootstrapAndCsp.navigationPage);
			if (page !== undefined)
				return await respondToSignedInNavigation({
					tracer,
					page,
					contextOnly,
					...(extra === undefined ? {} : { contribution: extra }),
					...(signedInTarget?.kind === 'focusedApproval'
						? { focusedApprovalId: signedInTarget.focusedApprovalId }
						: {}),
					url: destination,
					headers: request.headers,
					...(configuration.platform.runReadBatch
						? {
								readBundle: async () => {
									const token = await verifiedSessionCookie(
										request.headers,
										configuration.configuration.issuer,
										configuration.secret,
									);
									if (!token) return null;
									const result = await configuration.store.navigation.readNavigationBundleByToken({
										token,
										page,
										...(machineLogin ? { routerClientId: machineLogin.routerClientId } : {}),
									});
									if (result.kind === 'store-unavailable')
										throw new Error('Navigation unavailable');
									return result.value.kind === 'live' ? result.value.bundle : null;
								},
							}
						: {}),
					readAccount:
						contextOnly || extra !== undefined
							? readCurrentAccount
							: async () =>
									readSignedInNavigationAccount({
										session: await createSignInProvider({
											...configuration,
											requestState: state,
											authority: { kind: 'public' },
										}).api.readShellSession({ headers: request.headers }),
										store: configuration.store,
										clock: configuration.platform.clock,
									}),
					store: configuration.store,
					platform: configuration.platform,
					machineLoginEnabled: machineLogin !== undefined,
					centralWebSocketOrigin: configuration.configuration.centralWebSocketOrigin,
					...(topology.kind === 'split-origin' ? { appOrigin: topology.appOrigin } : {}),
					...(page === '/approvals' && machineLogin !== undefined
						? {
								routerClientId: machineLogin.routerClientId,
								openDatabase: configuration.openDatabase,
							}
						: {}),
				});
			if (contextOnly) return routeAnswer({ kind: 'refused' }, 404);
			const factorRoute = url.pathname.startsWith('/api/auth/two-factor/');
			const ownerPage =
				request.method === 'GET' && ['/sign-in', '/owner-ready'].includes(url.pathname);
			// The way back to `/device`, refused before any session read or factor effect.
			const deviceContinuation: DeviceContinuation =
				factorRoute || ownerPage
					? readDeviceContinuation(url, { machineLoginEnabled: machineLogin !== undefined })
					: { kind: 'absent' };
			if (deviceContinuation.kind === 'refused') return invalidRequestResponse();
			// D118's `approval=` continuation follows `/device`'s: one canonical request ID, never
			// beside another continuation, refused before any session read or factor effect.
			const approvalContinuation: ApprovalContinuation =
				factorRoute || ownerPage ? readApprovalContinuation(url) : { kind: 'absent' };
			if (approvalContinuation.kind === 'refused') return invalidRequestResponse();
			const approvalRequestId =
				approvalContinuation.kind === 'approval' ? approvalContinuation.requestId : null;

			// Validate continuation before any native factor mutation, not after
			// confirmation has already rotated the browser's session cookie.
			const factorContinuation = factorRoute
				? ownerAuthorizationContinuation(url, configuration.configuration, 'factor')
				: null;
			if (factorContinuation?.kind === 'refused') return invalidRequestResponse();
			const factorResume =
				factorContinuation?.kind === 'resume' ? factorContinuation.authorization : null;
			const factorResumeProfile =
				factorContinuation?.kind === 'resume' ? factorContinuation.profile : undefined;
			if (url.pathname === '/api/auth/link-social') {
				// The provider refuses a body at parse time, before its session check; so must this
				// wrapper, before its own live-session check can answer first.
				const body = await readProviderRouterBody(request);
				if (body.kind === 'refused') return body.response;
				if (
					body.kind === 'json' &&
					body.payload !== null &&
					typeof body.payload === 'object' &&
					Object.hasOwn(body.payload, 'idToken')
				)
					return Response.json({ error: 'redirect-linking-required' }, { status: 400 });
			}
			if (ownerPage)
				return await respondToOwnerPage({
					configuration,
					state,
					request,
					readCurrentAccount,
					deviceContinuation,
					approvalRequestId,
				});
			const body =
				url.pathname === '/api/auth/oauth2/token'
					? new URLSearchParams(await request.clone().text())
					: undefined;
			const tokenClientId =
				body?.get('client_id') ?? basicClientId(request.headers.get('authorization'));
			const grant = body?.get('grant_type');
			personCliRefresh =
				grant?.trim() === 'refresh_token' &&
				tokenClientId === configuration.configuration.ownerFleetCliClientId;
			const personDevice =
				grant === DEVICE_CODE_GRANT_TYPE &&
				tokenClientId === configuration.configuration.ownerFleetCliClientId;
			// The provider trims the grant. Apply the same dispatch boundary but require the exact wire literal.
			if (body?.getAll('grant_type').some((value) => value.trim() === DEVICE_CODE_GRANT_TYPE)) {
				if (grant !== DEVICE_CODE_GRANT_TYPE) return deviceRequestError('invalid_request');
				if (body.getAll('grant_type').length !== 1 || body.getAll('client_id').length !== 1)
					return deviceRequestError('invalid_request');
				if (personDevice) {
					if (
						parseDeviceForm({
							request,
							body,
							configuration: configuration.configuration,
							phase: 'poll',
						}) === null
					)
						return deviceRequestError('invalid_request');
				} else if (machineLogin === undefined || tokenClientId !== machineLogin.routerClientId)
					return deviceRequestError('invalid_client');
			}
			if (machineLogin !== undefined && body !== undefined) {
				machineToken =
					grant === DEVICE_CODE_GRANT_TYPE && tokenClientId === machineLogin.routerClientId;
				if (grant === 'refresh_token' && tokenClientId !== undefined && tokenClientId !== null) {
					// A lookup failure for a machine candidate must still get the machine retry response.
					machineToken = tokenClientId !== configuration.configuration.ownerFleetCliClientId;
					machineToken =
						(await readMachineEnrollmentClient({
							openDatabase: configuration.openDatabase,
							clientId: tokenClientId,
						})) !== null;
				}
			}
			if (
				machineToken &&
				(!request.headers
					.get('content-type')
					?.toLowerCase()
					.startsWith('application/x-www-form-urlencoded') ||
					request.headers.has('authorization') ||
					(body?.has('resource') && body.get('resource') !== machineLogin?.machineAudience))
			)
				return invalidRequestResponse();
			const providerProps = {
				...configuration,
				requestState: state,
				...(webAuthorization.kind === 'web' ? { webAuthorization: webAuthorization.query } : {}),
				...(tokenClientId === null || tokenClientId === undefined ? {} : { tokenClientId }),
			};
			if (url.pathname === '/api/auth/owner/bootstrap')
				return bootstrapOwnerClient({ request, provider: providerProps });
			const provider = createSignInProvider({ ...providerProps, authority: { kind: 'public' } });
			if (url.pathname === '/api/auth/link-social') {
				const refused = await socialLinkRefusal({ provider, configuration, request });
				if (refused) return refused;
			}
			const response = await releaseProviderRequest({
				configuration,
				state,
				request,
				body,
				machineToken,
				webAuthorization,
				provider,
			});
			if (personDevice && response.status === 400) return await projectDevicePollError(response);
			if (url.pathname.startsWith('/api/auth/cli-device/'))
				response.headers.set('cache-control', 'no-store');
			if (response.status === 429)
				return await renderFactorFormResponse({
					request,
					crypto: configuration.platform.crypto,
					resume: factorResume,
					resumeProfile: factorResumeProfile,
					...deviceContinuationPageProps(deviceContinuation),
					approvalRequestId: factorRoute ? (approvalRequestId ?? undefined) : undefined,
					response: providerLimitedResponse({
						response,
						requestClass: admission.requestClass,
						log: configuration.platform.log,
					}),
				});
			await recordSocialLoginOutcome({ configuration, state, request, response });
			if (url.pathname === '/api/auth/passkey/verify-authentication') {
				// Completion owns this attempt, including an unavailable audit write.
				passkeyAuditPending = false;
				await completePasskeySignIn({
					response,
					issuedSessions: state.issuedSessions,
					recordSignIn: async (record) =>
						requireStoredValue(await configuration.store.bootstrap.recordSignIn(record)),
				});
			}
			return await renderFactorFormResponse({
				request,
				response,
				crypto: configuration.platform.crypto,
				resume: factorResume,
				resumeProfile: factorResumeProfile,
				...deviceContinuationPageProps(deviceContinuation),
				approvalRequestId: factorRoute ? (approvalRequestId ?? undefined) : undefined,
			});
		} catch {
			const deletedSessions = await Promise.allSettled(
				state.issuedSessions.map((session) => persons.deleteSession(session.sessionId)),
			);
			const deletedPeople = await Promise.allSettled(
				state.createdUserIds.map((personId) => persons.cleanupUnboundPerson(personId)),
			);
			for (const result of [...deletedSessions, ...deletedPeople]) {
				if (result.status === 'fulfilled') recordCommittedFences(state, result.value);
			}
			if (passkeyAuditPending)
				// A release rejection skips completion. Attempt its failed record after cleanup;
				// either an unavailable store result or a rejection still leaves the same 503.
				await Promise.allSettled([
					configuration.store.bootstrap.recordSignIn({
						actor: 'anonymous',
						outcome: 'failed',
						method: 'passkey',
					}),
				]);
			if (matchMcpSessionMintPath(new URL(incomingRequest.url).pathname) !== null)
				return mcpSessionMintRefusalResponse({ kind: 'refuse', reason: 'sign-in-unavailable' });
			if (personCliRefresh) return tokenTemporarilyUnavailableResponse();
			return machineToken
				? temporarilyUnavailableMachineTokenResponse()
				: organizationReadResponse(incomingRequest, signInUnavailableResponse());
		}
	}
}
