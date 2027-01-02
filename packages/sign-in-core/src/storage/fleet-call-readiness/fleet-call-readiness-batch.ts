import { z } from 'zod';

import type { SignInPlatform } from '#sign-in-core/contracts/sign-in-platform';
import { authorizationRevisionDrainBatchSize } from '#sign-in-core/organizations/authorization-revision-drainer';
import type { OrganizationStampRecord } from '#sign-in-core/organizations/organization-stamp-renewal';
import {
	parsePendingAuthorizationRevisionRows,
	selectPendingOrganizationRevisionsQuery,
	selectPendingPersonRevisionsQuery,
	type PendingAuthorizationRevisions,
} from '#sign-in-core/storage/authorization-revision-delivery-store';
import type {
	SignInDatabaseFactory,
	SignInStoreResult,
} from '#sign-in-core/storage/models/sign-in-database';
import type { OrganizationId } from '#sign-in-core/storage/models/sign-in-store';
import {
	parseOrganizationStampRows,
	selectOrganizationStampQuery,
} from '#sign-in-core/storage/organization-stamp-store';
import { jwks } from '#sign-in-core/storage/sign-in-schema';
import { availableStoreValue, storeFailure } from '#sign-in-core/storage/store-query-results';

const jwkAlgorithmSchema = z.enum(['EdDSA', 'ES256', 'ES512', 'PS256', 'RS256']);
const jwkCurveSchema = z.enum(['Ed25519', 'P-256', 'P-521']);
const jwkRowSchema = z.strictObject({
	id: z.string().min(1),
	publicKey: z.string().min(1),
	privateKey: z.string().min(1),
	createdAt: z.date(),
	expiresAt: z.date().nullable(),
	alg: jwkAlgorithmSchema.nullable(),
	crv: jwkCurveSchema.nullable(),
});
const jwkRowsSchema = z.array(jwkRowSchema);

export interface StoredJwksKey {
	readonly id: string;
	readonly publicKey: string;
	readonly privateKey: string;
	readonly createdAt: Date;
	readonly expiresAt?: Date;
	readonly alg?: z.infer<typeof jwkAlgorithmSchema>;
	readonly crv?: z.infer<typeof jwkCurveSchema>;
}

function toStoredJwksKey(row: z.infer<typeof jwkRowSchema>): StoredJwksKey {
	return {
		id: row.id,
		publicKey: row.publicKey,
		privateKey: row.privateKey,
		createdAt: row.createdAt,
		...(row.expiresAt === null ? {} : { expiresAt: row.expiresAt }),
		...(row.alg === null ? {} : { alg: row.alg }),
		...(row.crv === null ? {} : { crv: row.crv }),
	};
}

export interface FleetCallReadinessBatch {
	readonly jwks: readonly StoredJwksKey[];
	readonly stampRecord: OrganizationStampRecord | null;
	readonly pendingRevisions: PendingAuthorizationRevisions;
}

/**
 * Reads the four post-auth Fleet-call readiness inputs in one D1 batch / SQLite deferred read
 * transaction: JWKS rows, organization stamp record, pending organization revision fence, and
 * pending person revision fences. Fails closed on any batch error or unparseable row (including
 * any corrupt `jwks` row alongside a valid key: signing state never proceeds on incomplete data).
 */
export async function readFleetCallReadinessBatch(props: {
	readonly openDatabase: SignInDatabaseFactory;
	readonly platform: Pick<SignInPlatform, 'clock' | 'runReadBatch'>;
	readonly organizationId: OrganizationId;
}): Promise<SignInStoreResult<FleetCallReadinessBatch>> {
	try {
		const { runReadBatch } = props.platform;
		if (runReadBatch === undefined) return { kind: 'store-unavailable', reason: 'database-error' };
		const database = props.openDatabase();
		const now = props.platform.clock.now();
		const jwksQuery = database
			.select({
				id: jwks.id,
				publicKey: jwks.publicKey,
				privateKey: jwks.privateKey,
				createdAt: jwks.createdAt,
				expiresAt: jwks.expiresAt,
				alg: jwks.alg,
				crv: jwks.crv,
			})
			.from(jwks);
		const stampQuery = selectOrganizationStampQuery(database, props.organizationId);
		const pendingOrganizationsQuery = selectPendingOrganizationRevisionsQuery({
			database,
			limit: authorizationRevisionDrainBatchSize,
			now,
			organizationId: props.organizationId,
		});
		const pendingPersonsQuery = selectPendingPersonRevisionsQuery({
			database,
			kind: 'all-unacknowledged-for-organization',
			limit: authorizationRevisionDrainBatchSize,
			now,
			organizationId: props.organizationId,
		});
		const outcome = await runReadBatch([
			jwksQuery,
			stampQuery,
			pendingOrganizationsQuery,
			pendingPersonsQuery,
		]);
		if (outcome.kind === 'failed') return { kind: 'store-unavailable', reason: outcome.reason };
		if (outcome.rows.length !== 4) return { kind: 'store-unavailable', reason: 'row-unparseable' };
		const parsedJwks = jwkRowsSchema.safeParse(outcome.rows[0]);
		if (!parsedJwks.success) return { kind: 'store-unavailable', reason: 'row-unparseable' };
		const stampRecord = parseOrganizationStampRows(outcome.rows[1]);
		if (stampRecord.kind === 'store-unavailable') return stampRecord;
		const pendingRevisions = parsePendingAuthorizationRevisionRows({
			kind: 'all-unacknowledged-for-organization',
			now,
			organizationRows: outcome.rows[2],
			personRows: outcome.rows[3],
		});
		if (pendingRevisions.kind === 'store-unavailable') return pendingRevisions;
		const mappedJwks: readonly StoredJwksKey[] = parsedJwks.data.map(toStoredJwksKey);
		return availableStoreValue({
			jwks: mappedJwks,
			stampRecord: stampRecord.value,
			pendingRevisions: pendingRevisions.value,
		});
	} catch (error) {
		return storeFailure(error);
	}
}
