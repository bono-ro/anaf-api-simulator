import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  jest,
} from '@jest/globals';
import { OAuthTokenService } from './oauth-token.service';
import { RedisControlStateStoreService } from '../../infrastructure/persistence/redis-control-state-store.service';

const HOUR_MS = 3600 * 1000;
const DAY_MS = 24 * HOUR_MS;

type ControlStateStoreMock = {
  readJson: jest.Mock<(key: string) => Promise<unknown>>;
  writeJson: jest.Mock<(key: string, value: unknown) => Promise<void>>;
};

type PersistedState = {
  sessions: Array<{
    clientId: string;
    identityId: string;
    accessToken: string;
    refreshToken: string;
    scope: string;
    expiresAtUnixMs: number;
    refreshExpiresAtUnixMs?: number;
  }>;
};

function buildControlStateStore(): ControlStateStoreMock {
  return {
    readJson: jest.fn<(key: string) => Promise<unknown>>(),
    writeJson: jest.fn<(key: string, value: unknown) => Promise<void>>(),
  };
}

function buildService(store?: ControlStateStoreMock): OAuthTokenService {
  return new OAuthTokenService(
    store as unknown as RedisControlStateStoreService,
  );
}

describe('OAuthTokenService', () => {
  const baseTimeUnixMs = 1_750_000_000_000;
  const originalRefreshTtlEnv =
    process.env.ANAF_OAUTH_REFRESH_TOKEN_TTL_SECONDS;

  beforeEach(() => {
    delete process.env.ANAF_OAUTH_REFRESH_TOKEN_TTL_SECONDS;
    jest.spyOn(Date, 'now').mockReturnValue(baseTimeUnixMs);
  });

  afterEach(() => {
    jest.restoreAllMocks();

    if (originalRefreshTtlEnv === undefined) {
      delete process.env.ANAF_OAUTH_REFRESH_TOKEN_TTL_SECONDS;
    } else {
      process.env.ANAF_OAUTH_REFRESH_TOKEN_TTL_SECONDS = originalRefreshTtlEnv;
    }
  });

  function advanceTimeTo(unixMs: number): void {
    jest.spyOn(Date, 'now').mockReturnValue(unixMs);
  }

  it('refreshes successfully after access token expiry but before refresh expiry', async () => {
    const service = buildService();
    const issued = await service.issueToken('client-1', 'identity-1');

    // Two hours later the access token is long expired, the refresh token is not.
    advanceTimeTo(baseTimeUnixMs + 2 * HOUR_MS);

    const refreshed = await service.issueTokenFromRefreshToken(
      'client-1',
      issued.refresh_token,
    );

    expect(refreshed).toBeDefined();
    expect(refreshed?.access_token).not.toBe(issued.access_token);

    const validation = await service.validateAuthorizationHeader(
      `Bearer ${refreshed?.access_token}`,
    );
    expect(validation.isValid).toBe(true);
    expect(validation.clientId).toBe('client-1');
  });

  it('rejects refresh after the refresh token lifetime elapses', async () => {
    const service = buildService();
    const issued = await service.issueToken('client-1', 'identity-1');

    // Just past the default 365-day refresh lifetime.
    advanceTimeTo(baseTimeUnixMs + 366 * DAY_MS);

    const refreshed = await service.issueTokenFromRefreshToken(
      'client-1',
      issued.refresh_token,
    );

    expect(refreshed).toBeUndefined();
  });

  it('invalidates the old refresh token after rotation and honors the new pair', async () => {
    const service = buildService();
    const issued = await service.issueToken('client-1', 'identity-1');

    const rotated = await service.issueTokenFromRefreshToken(
      'client-1',
      issued.refresh_token,
    );
    expect(rotated).toBeDefined();
    expect(rotated?.refresh_token).not.toBe(issued.refresh_token);

    // The consumed refresh token must be rejected.
    const replayed = await service.issueTokenFromRefreshToken(
      'client-1',
      issued.refresh_token,
    );
    expect(replayed).toBeUndefined();

    // The new pair keeps working.
    const validation = await service.validateAuthorizationHeader(
      `Bearer ${rotated?.access_token}`,
    );
    expect(validation.isValid).toBe(true);

    const refreshedAgain = await service.issueTokenFromRefreshToken(
      'client-1',
      rotated!.refresh_token,
    );
    expect(refreshedAgain).toBeDefined();
  });

  it('still rejects access tokens after one hour', async () => {
    const service = buildService();
    const issued = await service.issueToken('client-1', 'identity-1');

    advanceTimeTo(baseTimeUnixMs + HOUR_MS + 1);

    const validation = await service.validateAuthorizationHeader(
      `Bearer ${issued.access_token}`,
    );

    expect(validation.isValid).toBe(false);
    expect(validation.error).toBe('invalid_token');
  });

  it('persists refresh-valid sessions after access expiry and rehydrates them into the refresh map only', async () => {
    const store = buildControlStateStore();
    store.readJson.mockResolvedValue(undefined);

    const service = buildService(store);
    const issued = await service.issueToken('client-1', 'identity-1');

    // Trigger a purge after access expiry; the persisted state must keep the session.
    advanceTimeTo(baseTimeUnixMs + 2 * HOUR_MS);
    await service.validateAuthorizationHeader(`Bearer ${issued.access_token}`);

    const lastWrite = store.writeJson.mock.calls.at(-1);
    expect(lastWrite).toBeDefined();

    const persistedState = lastWrite?.[1] as PersistedState;
    expect(
      persistedState.sessions.some(
        (session) => session.refreshToken === issued.refresh_token,
      ),
    ).toBe(true);

    // A fresh service hydrating that state restores refresh capability only.
    const rehydratedStore = buildControlStateStore();
    rehydratedStore.readJson.mockResolvedValue(persistedState);
    const rehydratedService = buildService(rehydratedStore);

    const validation = await rehydratedService.validateAuthorizationHeader(
      `Bearer ${issued.access_token}`,
    );
    expect(validation.isValid).toBe(false);

    const refreshed = await rehydratedService.issueTokenFromRefreshToken(
      'client-1',
      issued.refresh_token,
    );
    expect(refreshed).toBeDefined();
  });

  it('derives the refresh lifetime for old-shape persisted sessions without refreshExpiresAtUnixMs', async () => {
    const oldShapeState: PersistedState = {
      sessions: [
        {
          clientId: 'client-1',
          identityId: 'identity-1',
          accessToken: 'legacy-access-token',
          refreshToken: 'legacy-refresh-token',
          scope: 'efactura vat',
          expiresAtUnixMs: baseTimeUnixMs + HOUR_MS,
        },
      ],
    };

    // Well within the derived 365-day refresh window: refresh must succeed.
    advanceTimeTo(baseTimeUnixMs + 100 * DAY_MS);
    const store = buildControlStateStore();
    store.readJson.mockResolvedValue(oldShapeState);
    const service = buildService(store);

    const refreshed = await service.issueTokenFromRefreshToken(
      'client-1',
      'legacy-refresh-token',
    );
    expect(refreshed).toBeDefined();

    // Past the derived window: hydration drops the session entirely.
    advanceTimeTo(baseTimeUnixMs + 366 * DAY_MS);
    const expiredStore = buildControlStateStore();
    expiredStore.readJson.mockResolvedValue(oldShapeState);
    const expiredService = buildService(expiredStore);

    const rejected = await expiredService.issueTokenFromRefreshToken(
      'client-1',
      'legacy-refresh-token',
    );
    expect(rejected).toBeUndefined();
  });

  it('honors the ANAF_OAUTH_REFRESH_TOKEN_TTL_SECONDS override', async () => {
    process.env.ANAF_OAUTH_REFRESH_TOKEN_TTL_SECONDS = '7200';

    const service = buildService();
    const issued = await service.issueToken('client-1', 'identity-1');

    // Within the two-hour override the refresh still works after access expiry.
    advanceTimeTo(baseTimeUnixMs + HOUR_MS + 60_000);
    const refreshed = await service.issueTokenFromRefreshToken(
      'client-1',
      issued.refresh_token,
    );
    expect(refreshed).toBeDefined();

    // Beyond the override the new refresh token is expired too.
    advanceTimeTo(baseTimeUnixMs + 4 * HOUR_MS);
    const rejected = await service.issueTokenFromRefreshToken(
      'client-1',
      refreshed!.refresh_token,
    );
    expect(rejected).toBeUndefined();
  });

  it('falls back to the default refresh lifetime for invalid override values', async () => {
    process.env.ANAF_OAUTH_REFRESH_TOKEN_TTL_SECONDS = 'not-a-number';

    const service = buildService();
    const issued = await service.issueToken('client-1', 'identity-1');

    // 100 days out: only the 365-day default keeps this refresh token alive.
    advanceTimeTo(baseTimeUnixMs + 100 * DAY_MS);
    const refreshed = await service.issueTokenFromRefreshToken(
      'client-1',
      issued.refresh_token,
    );
    expect(refreshed).toBeDefined();
  });
});
