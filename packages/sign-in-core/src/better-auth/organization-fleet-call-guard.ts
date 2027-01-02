import { betterAuth, type Auth, type BetterAuthOptions } from 'better-auth';
import { jwt, type ResolvedSigningKey } from 'better-auth/plugins/jwt';

import { authorizationFencedAdapter } from '#sign-in-core/better-auth/authorization-fenced-adapter';
import { signInJwtOptions } from '#sign-in-core/better-auth/native-jwt-options';
import { createOrganizationStatementPlugin } from '#sign-in-core/better-auth/organization-statement-plugin';
import type { PersonLinkMintProvider } from '#sign-in-core/better-auth/person-link-mint-edge';
import { createPersonLinkSigningPlugin } from '#sign-in-core/better-auth/person-link-signing-plugin';
import type { SignInHttpConfiguration } from '#sign-in-core/better-auth/sign-in-http-handler';
import type { SignInDeadlines } from '#sign-in-core/contracts/sign-in-platform';
import type { OrganizationRevisionDelivery } from '#sign-in-core/organizations/authorization-revision-drainer';
import {
	runOrganizationFleetCall,
	type OrganizationFleetCallReadiness,
	type PrepareOrganizationFleetCall,
	type RunOrganizationFleetCall,
} from '#sign-in-core/organizations/organization-fleet-call';
import type { OrganizationKeyChangeRun } from '#sign-in-core/organizations/organization-key-change';

type FleetCallSigningProviderOptions = BetterAuthOptions & {
	plugins: [ReturnType<typeof jwt>, ReturnType<typeof createOrganizationStatementPlugin>];
};
type FleetCallSigningProvider = Auth<FleetCallSigningProviderOptions>;

/**
 * Composes a lightweight native Better Auth instance with ONLY `jwt` and `organization-statement`
 * (following `sign-in-jwks-response.ts`), avoiding `oauthProvider` and `machine-login-plugin` init
 * queries and writes while keeping identical secret, issuer, ID generator, and database adapter.
 */
function createFleetCallSigningProvider(props: {
	readonly configuration: SignInHttpConfiguration;
	readonly onResolvedSigningKey?: (key: ResolvedSigningKey | null) => void;
}): FleetCallSigningProvider {
	const { configuration, openDatabase, platform, secret, store } = props.configuration;
	const options: FleetCallSigningProviderOptions = {
		baseURL: configuration.issuer,
		basePath: '/api/auth',
		secret,
		database: authorizationFencedAdapter({ openDatabase, platform }),
		advanced: { database: { generateId: () => platform.ids.nextId() } },
		plugins: [
			jwt(signInJwtOptions(configuration)),
			createOrganizationStatementPlugin({
				configuration,
				platform,
				store,
				openDatabase,
				...(props.onResolvedSigningKey === undefined
					? {}
					: { onResolvedSigningKey: props.onResolvedSigningKey }),
			}),
		],
	};
	return betterAuth(options);
}

/**
 * Lightweight native signer for person-link mints (`jwt` + `person-link-signing` only). Shares the
 * exact issuer, secret, ID generator, and database adapter without initializing OAuth or machine
 * login plugins.
 */
export function createPersonLinkMintProvider(
	props: Pick<SignInHttpConfiguration, 'configuration' | 'openDatabase' | 'platform' | 'secret'> & {
		readonly readResolvedKey?: () => ResolvedSigningKey | undefined;
	},
): PersonLinkMintProvider {
	return betterAuth({
		baseURL: props.configuration.issuer,
		basePath: '/api/auth',
		secret: props.secret,
		database: authorizationFencedAdapter({
			openDatabase: props.openDatabase,
			platform: props.platform,
		}),
		advanced: { database: { generateId: () => props.platform.ids.nextId() } },
		plugins: [
			jwt(signInJwtOptions(props.configuration)),
			createPersonLinkSigningPlugin({
				configuration: props.configuration,
				...(props.readResolvedKey === undefined ? {} : { readResolvedKey: props.readResolvedKey }),
			}),
		],
	});
}

export interface OrganizationFleetCallRunnerOptions {
	readonly onResolvedSigningKey?: (key: ResolvedSigningKey | null) => void;
}

/** Each guard run enters native server-only dispatch with fresh request state, so signing
 * keeps the provider's own key selection. A failed dispatch never lets the call out. */
export function createOrganizationFleetCallGuard(
	configuration: SignInHttpConfiguration,
): PrepareOrganizationFleetCall {
	return async (organizationId) => {
		const provider = createFleetCallSigningProvider({ configuration });
		try {
			return await provider.api.prepareOrganizationFleetCall({ body: { organizationId } });
		} catch {
			return {
				kind: 'unavailable',
				renewal: { kind: 'signing-unavailable' },
				revisions: { kind: 'not-attempted' },
			};
		}
	};
}

const heldByFailedDispatch: OrganizationFleetCallReadiness = {
	kind: 'unavailable',
	renewal: { kind: 'signing-unavailable' },
	revisions: { kind: 'not-attempted' },
};

/** Every step of one run gets the run's own deadline, so they share one budget (D7). */
function oneRunDeadline(signal: AbortSignal): SignInDeadlines {
	return { start: () => ({ signal, cancel: () => undefined }) };
}

/**
 * WS7 (Lead, 13 Nov): one deadline per sign-in to Fleet call, started here and shared by the
 * guard, and after central's own 503, the probe, the recovery and the one retry. Each step still
 * enters native server-only dispatch, so signing keeps the provider's own key selection.
 */
export function createOrganizationFleetCallRunner(
	configuration: SignInHttpConfiguration,
	options?: OrganizationFleetCallRunnerOptions,
): RunOrganizationFleetCall {
	return async (call) => {
		const deadline = configuration.platform.deadlines.start(
			configuration.configuration.organizationStampRenewalDeadlineMilliseconds,
		);
		try {
			const provider = createFleetCallSigningProvider({
				configuration: {
					...configuration,
					platform: { ...configuration.platform, deadlines: oneRunDeadline(deadline.signal) },
				},
				...(options?.onResolvedSigningKey === undefined
					? {}
					: { onResolvedSigningKey: options.onResolvedSigningKey }),
			});
			const body = { organizationId: call.organizationId };
			return await runOrganizationFleetCall({
				deadline: deadline.signal,
				call,
				steps: {
					prepare: async () => {
						options?.onResolvedSigningKey?.(null);
						return provider.api.prepareOrganizationFleetCall({ body }).catch(() => {
							options?.onResolvedSigningKey?.(null);
							return heldByFailedDispatch;
						});
					},
					recover: async () => {
						options?.onResolvedSigningKey?.(null);
						return provider.api.recoverForgottenOrganization({ body }).catch(() => ({
							kind: 'not-recovered' as const,
							renewal: { kind: 'signing-unavailable' as const },
						}));
					},
				},
			});
		} finally {
			deadline.cancel();
		}
	};
}

/** B2 rule 6's server-only entry, for the operator's key change; no host schedules it. */
export function createOrganizationKeyChangeResign(
	configuration: SignInHttpConfiguration,
): () => Promise<OrganizationKeyChangeRun> {
	return async () =>
		createFleetCallSigningProvider({ configuration }).api.reSignOrganizationsForKeyChange({
			body: {},
		});
}

/** Background hints enter native signing dispatch without granting Fleet readiness. */
export function createOrganizationRevisionDrainTarget(
	configuration: SignInHttpConfiguration,
): (organizationId: string) => Promise<OrganizationRevisionDelivery> {
	return async (organizationId) => {
		try {
			const provider = createFleetCallSigningProvider({ configuration });
			return await provider.api.drainDueOrganizationRevisions({ body: { organizationId } });
		} catch {
			return { kind: 'not-attempted' };
		}
	};
}
