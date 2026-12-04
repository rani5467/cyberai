import { useState, useCallback, useEffect, useRef } from 'react';
import {
  login as apiLogin,
  checkHealth,
  getToken,
  clearToken,
  apiCall,
  websocketConnect,
  refreshToken,
  getCurrentConfig,
  getAuthContext,
  setActiveTenantSelectors,
  clearActiveTenantSelectors,
  ApiError,
} from '../services/api';
import type {
  ActiveTenantContext,
  OrganizationMembershipInfo,
  UserInfo,
  WorkspaceMembershipInfo,
} from '../types/tenant';
import {
  clearTenantPreference,
  clearTenantScopedStorage,
  getSavedTenantPreference,
  saveTenantPreference,
} from '../utils/tenantStorage';
import { formatApiError } from '../utils/apiError';

interface AppConfig {
  apiUrl: string;
  deepseekKey: string;
  virustotalKey: string;
  redisHost: string;
  redisPort: number;
  model: string;
  geminiModel: string;
  team: string;
  hexstrikeMode: string;
  hexstrikeApiKey: string;
  hexstrikeUnrestricted?: boolean;
  unrestrictedModeActive?: boolean;
  unrestrictedModeReason?: string;
  securityPosture?: Record<string, any>;
  ollamaCloudKey: string;
  ollamaModel: string;
  claudeKey: string;
  grokKey: string;
  grokModel: string;
  mcpEnabled: boolean;
  hexstrikePrimaryModel: string;
  geminiKey?: string;
  geminiKeyConfigured?: boolean;
  geminiKeyMasked?: string;
  deepseekKeyConfigured?: boolean;
  deepseekKeyMasked?: string;
  claudeKeyConfigured?: boolean;
  claudeKeyMasked?: string;
  grokKeyConfigured?: boolean;
  grokKeyMasked?: string;
  hexstrikeApiKeyConfigured?: boolean;
  hexstrikeApiKeyMasked?: string;
  virustotalKeyConfigured?: boolean;
  virustotalKeyMasked?: string;
}

export interface UseApiReturn {
  call: (endpoint: string, method?: string, body?: any) => Promise<any>;
  config: AppConfig;
  setConfig: (next: AppConfig) => void;
  token: string;
  backendOnline: boolean;
  tryConnect: () => Promise<boolean>;
  login: (username: string, password: string) => Promise<boolean>;
  logout: () => void;
  user: UserInfo | null;
  organizations: OrganizationMembershipInfo[];
  workspaces: WorkspaceMembershipInfo[];
  activeContext: ActiveTenantContext | null;
  effectivePermissions: string[];
  tenantSelectionRequired: boolean;
  tenantLoading: boolean;
  tenantError: string | null;
  tenantEpoch: number;
  authExpired: boolean;
  selectOrganization: (orgId: string) => Promise<boolean>;
  selectWorkspace: (wsId: string | null) => Promise<boolean>;
  wsConnected?: boolean;
  sendWsAction?: (action: string, payload?: Record<string, any>) => Promise<any>;
  wsEvents?: any;
}

const DEFAULT_CFG: AppConfig = {
  apiUrl: 'http://localhost:8005',
  deepseekKey: '',
  virustotalKey: '',
  redisHost: 'localhost',
  redisPort: 6379,
  model: 'local_gemma',
  geminiModel: 'gemini-3.8-flash',
  team: 'red',
  hexstrikeMode: 'cloud',
  hexstrikeApiKey: '',
  ollamaCloudKey: '',
  ollamaModel: 'glm-5.1:cloud',
  claudeKey: '',
  grokKey: '',
  grokModel: 'grok-4.20-reasoning',
  mcpEnabled: false,
  hexstrikePrimaryModel: '',
  geminiKey: '',
};

const SENSITIVE_CREDENTIAL_FIELDS = [
  'geminiKey',
  'deepseekKey',
  'claudeKey',
  'grokKey',
  'hexstrikeApiKey',
  'virustotalKey',
  'ollamaCloudKey',
];

const SERVER_ONLY_POSTURE_FIELDS = [
  'hexstrikeUnrestricted',
  'unrestrictedModeActive',
  'unrestrictedModeReason',
  'securityPosture',
];

export function sanitizeConfigForStorage(cfg: Record<string, any>): Record<string, any> {
  const clean = { ...cfg };
  for (const field of [...SENSITIVE_CREDENTIAL_FIELDS, ...SERVER_ONLY_POSTURE_FIELDS]) {
    delete clean[field];
  }
  return clean;
}

function loadConfig(): AppConfig {
  try {
    const saved = localStorage.getItem('cyberai_cfg');
    if (saved) {
      const parsed = JSON.parse(saved);
      let hasStrippedFields = false;
      for (const field of [...SENSITIVE_CREDENTIAL_FIELDS, ...SERVER_ONLY_POSTURE_FIELDS]) {
        if (field in parsed) {
          hasStrippedFields = true;
          delete parsed[field];
        }
      }
      if (hasStrippedFields) {
        localStorage.setItem('cyberai_cfg', JSON.stringify(parsed));
      }
      if (parsed.geminiModel === 'gemini-1.5-pro') {
        parsed.geminiModel = 'gemini-1.5-flash';
      }
      if (parsed.apiUrl === 'http://localhost:8000') {
        parsed.apiUrl = 'http://localhost:8005';
      }
      return { ...DEFAULT_CFG, ...parsed };
    }
  } catch { /* ignore */ }
  return { ...DEFAULT_CFG };
}

export function useApi(): UseApiReturn {
  const [backendOnline, setBackendOnline] = useState(false);
  const [user, setUser] = useState<UserInfo | null>(null);
  const [organizations, setOrganizations] = useState<OrganizationMembershipInfo[]>([]);
  const [workspaces, setWorkspaces] = useState<WorkspaceMembershipInfo[]>([]);
  const [activeContext, setActiveContext] = useState<ActiveTenantContext | null>(null);
  const [tenantSelectionRequired, setTenantSelectionRequired] = useState(false);
  const [tenantLoading, setTenantLoading] = useState(false);
  const [tenantError, setTenantError] = useState<string | null>(null);
  const [tenantEpoch, setTenantEpoch] = useState(0);
  const [authExpired, setAuthExpired] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);

  const wsRef = useRef<WebSocket | null>(null);
  const mountedRef = useRef(true);
  const wsReconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingWsActionsRef = useRef<Array<{
    action: string;
    resolve: (value: any) => void;
    reject: (err: any) => void;
    timer: ReturnType<typeof setTimeout>;
  }>>([]);
  const tenantEpochRef = useRef<number>(0);
  tenantEpochRef.current = tenantEpoch;
  const lastTenantRef = useRef<{ orgId: string | null; wsId: string | null }>({
    orgId: null,
    wsId: null,
  });
  const [config, setConfigState] = useState<AppConfig>(loadConfig);

  const setConfig = useCallback((next: AppConfig) => {
    setConfigState(next);
    localStorage.setItem('cyberai_cfg', JSON.stringify(sanitizeConfigForStorage(next)));
  }, []);

  const resetAuthAndTenantState = useCallback((expired = false) => {
    clearToken();
    clearActiveTenantSelectors();
    clearTenantPreference();
    clearTenantScopedStorage({ includeNamespaced: true });
    lastTenantRef.current = { orgId: null, wsId: null };
    setUser(null);
    setOrganizations([]);
    setWorkspaces([]);
    setActiveContext(null);
    setTenantSelectionRequired(false);
    setTenantLoading(false);
    setTenantError(null);
    setConfigState((prev) => ({
      ...prev,
      hexstrikeUnrestricted: undefined,
      unrestrictedModeActive: undefined,
      unrestrictedModeReason: undefined,
      securityPosture: undefined,
      geminiKeyConfigured: undefined,
      geminiKeyMasked: undefined,
      deepseekKeyConfigured: undefined,
      deepseekKeyMasked: undefined,
      claudeKeyConfigured: undefined,
      claudeKeyMasked: undefined,
      grokKeyConfigured: undefined,
      grokKeyMasked: undefined,
      hexstrikeApiKeyConfigured: undefined,
      hexstrikeApiKeyMasked: undefined,
      virustotalKeyConfigured: undefined,
      virustotalKeyMasked: undefined,
    }));
    setTenantEpoch((prev) => prev + 1);
    setAuthExpired(expired);
  }, []);

  const syncConfigFromBackend = useCallback(async () => {
    try {
      const currentCfg = await getCurrentConfig();
      if (currentCfg && currentCfg.status === 'success') {
        setConfigState((prev) => {
          const updated: AppConfig = {
            ...prev,
            hexstrikeMode: currentCfg.hexstrikeMode ?? prev.hexstrikeMode,
            hexstrikePrimaryModel: currentCfg.hexstrikePrimaryModel ?? prev.hexstrikePrimaryModel,
            geminiModel: currentCfg.geminiModel ?? prev.geminiModel,
            hexstrikeUnrestricted:
              currentCfg.unrestrictedModeActive ?? currentCfg.hexstrikeUnrestricted ?? prev.hexstrikeUnrestricted,
            unrestrictedModeActive:
              currentCfg.unrestrictedModeActive ?? currentCfg.hexstrikeUnrestricted ?? prev.unrestrictedModeActive,
            unrestrictedModeReason:
              currentCfg.unrestrictedModeReason ?? prev.unrestrictedModeReason,
            securityPosture: currentCfg.securityPosture ?? prev.securityPosture,
            mcpEnabled: currentCfg.mcpEnabled ?? prev.mcpEnabled,
            geminiKeyConfigured: currentCfg.geminiKeyConfigured,
            geminiKeyMasked: currentCfg.geminiKeyMasked,
            deepseekKeyConfigured: currentCfg.deepseekKeyConfigured,
            deepseekKeyMasked: currentCfg.deepseekKeyMasked,
            claudeKeyConfigured: currentCfg.claudeKeyConfigured,
            claudeKeyMasked: currentCfg.claudeKeyMasked,
            grokKeyConfigured: currentCfg.grokKeyConfigured,
            grokKeyMasked: currentCfg.grokKeyMasked,
            hexstrikeApiKeyConfigured: currentCfg.hexstrikeApiKeyConfigured,
            hexstrikeApiKeyMasked: currentCfg.hexstrikeApiKeyMasked,
            virustotalKeyConfigured: currentCfg.virustotalKeyConfigured,
            virustotalKeyMasked: currentCfg.virustotalKeyMasked,
            geminiKey: '',
            deepseekKey: '',
            claudeKey: '',
            grokKey: '',
            hexstrikeApiKey: '',
            virustotalKey: '',
          };
          localStorage.setItem('cyberai_cfg', JSON.stringify(sanitizeConfigForStorage(updated)));
          return updated;
        });
      }
    } catch {
      // Ignore config fetch failure on startup
    }
  }, []);

  const resolveTenantSession = useCallback(
    async (
      selectors?: { orgId?: string | null; wsId?: string | null },
      fallbackToDefaultsOn403 = false,
    ): Promise<boolean> => {
      setTenantLoading(true);
      setTenantError(null);
      try {
        let resp = await getAuthContext(selectors);
        const nextOrg = resp.active_context?.organization_id ?? null;
        const nextWs = resp.active_context?.workspace_id ?? null;
        const prev = lastTenantRef.current;
        const tenantChanged = prev.orgId !== nextOrg || prev.wsId !== nextWs;

        if (tenantChanged && (prev.orgId !== null || prev.wsId !== null)) {
          clearTenantScopedStorage();
        }
        lastTenantRef.current = { orgId: nextOrg, wsId: nextWs };

        setActiveTenantSelectors({ orgId: nextOrg, wsId: nextWs });
        saveTenantPreference(nextOrg, nextWs);

        setUser(resp.user);
        setOrganizations(Array.isArray(resp.organizations) ? resp.organizations : []);
        setWorkspaces(Array.isArray(resp.workspaces) ? resp.workspaces : []);
        setActiveContext(resp.active_context ?? null);
        setTenantSelectionRequired(Boolean(resp.tenant_selection_required || !resp.active_context));
        setAuthExpired(false);

        if (tenantChanged) {
          setTenantEpoch((e) => e + 1);
        }
        return true;
      } catch (err: any) {
        if (err instanceof ApiError && err.status === 403 && fallbackToDefaultsOn403) {
          clearTenantPreference();
          clearActiveTenantSelectors();
          try {
            const resp = await getAuthContext({});
            const nextOrg = resp.active_context?.organization_id ?? null;
            const nextWs = resp.active_context?.workspace_id ?? null;
            lastTenantRef.current = { orgId: nextOrg, wsId: nextWs };
            setActiveTenantSelectors({ orgId: nextOrg, wsId: nextWs });
            saveTenantPreference(nextOrg, nextWs);
            setUser(resp.user);
            setOrganizations(Array.isArray(resp.organizations) ? resp.organizations : []);
            setWorkspaces(Array.isArray(resp.workspaces) ? resp.workspaces : []);
            setActiveContext(resp.active_context ?? null);
            setTenantSelectionRequired(Boolean(resp.tenant_selection_required || !resp.active_context));
            setAuthExpired(false);
            setTenantEpoch((e) => e + 1);
            return true;
          } catch (retryErr: any) {
            if (retryErr instanceof ApiError && retryErr.status === 401) {
              resetAuthAndTenantState(true);
              return false;
            }
            setTenantError(retryErr?.message || 'Failed to resolve tenant context');
            return false;
          }
        }

        if ((err instanceof ApiError && err.status === 401) || err?.message === 'AUTH_FAILED') {
          resetAuthAndTenantState(true);
          return false;
        }

        setTenantError(err?.detail || err?.message || 'Tenant selection rejected');
        return false;
      } finally {
        setTenantLoading(false);
      }
    },
    [resetAuthAndTenantState],
  );

  const login = useCallback(
    async (username: string, password: string): Promise<boolean> => {
      try {
        clearTenantScopedStorage({ includeNamespaced: true });
        clearTenantPreference();
        clearActiveTenantSelectors();
        lastTenantRef.current = { orgId: null, wsId: null };

        const data = await apiLogin(username, password);
        if (!data || !data.access_token) {
          return false;
        }

        const ok = await resolveTenantSession({}, false);
        if (!ok) {
          clearToken();
          setUser(null);
          return false;
        }
        await syncConfigFromBackend();
        return true;
      } catch {
        return false;
      }
    },
    [resolveTenantSession, syncConfigFromBackend],
  );

  const logout = useCallback(() => {
    resetAuthAndTenantState(false);
  }, [resetAuthAndTenantState]);

  const selectOrganization = useCallback(
    async (orgId: string): Promise<boolean> => {
      const cleanOrgId = orgId.trim();
      if (!cleanOrgId) return false;

      // Determine default authorized workspace within the target organization (never auto-invent)
      const orgWorkspaces = workspaces.filter((w) => w.organization_id === cleanOrgId);
      const defaultWs =
        user?.default_ws_id && orgWorkspaces.some((w) => w.id === user.default_ws_id)
          ? user.default_ws_id
          : orgWorkspaces.length > 0
          ? orgWorkspaces[0].id
          : null;

      const ok = await resolveTenantSession({ orgId: cleanOrgId, wsId: defaultWs }, false);
      if (ok) {
        await syncConfigFromBackend();
      }
      return ok;
    },
    [workspaces, user?.default_ws_id, resolveTenantSession, syncConfigFromBackend],
  );

  const selectWorkspace = useCallback(
    async (wsId: string | null): Promise<boolean> => {
      const currentOrgId = lastTenantRef.current.orgId || activeContext?.organization_id;
      if (!currentOrgId) return false;
      const cleanWsId = wsId && wsId.trim() ? wsId.trim() : null;
      const ok = await resolveTenantSession({ orgId: currentOrgId, wsId: cleanWsId }, false);
      return ok;
    },
    [activeContext?.organization_id, resolveTenantSession],
  );

  const tryConnect = useCallback(async (): Promise<boolean> => {
    try {
      await checkHealth();
      if (!mountedRef.current || typeof window === 'undefined') return false;
      if (getToken()) {
        const savedPrefs = getSavedTenantPreference();
        const initialSelectors =
          savedPrefs.orgId || savedPrefs.wsId
            ? { orgId: savedPrefs.orgId, wsId: savedPrefs.wsId }
            : {};
        const ok = await resolveTenantSession(initialSelectors, true);
        if (!mountedRef.current || typeof window === 'undefined') return false;
        if (ok) {
          await syncConfigFromBackend();
        }
      }
      if (!mountedRef.current || typeof window === 'undefined') return false;
      setBackendOnline(true);
      return true;
    } catch {
      if (mountedRef.current && typeof window !== 'undefined') {
        setBackendOnline(false);
      }
      return false;
    }
  }, [resolveTenantSession, syncConfigFromBackend]);

  // React to centralized auth expiration / tenant selection events from authFetch
  useEffect(() => {
    const handleAuthExpired = () => {
      resetAuthAndTenantState(true);
    };
    const handleTenantRequired = () => {
      setTenantSelectionRequired(true);
    };
    window.addEventListener('cyberai:auth_expired', handleAuthExpired);
    window.addEventListener('cyberai:tenant_selection_required', handleTenantRequired);
    return () => {
      window.removeEventListener('cyberai:auth_expired', handleAuthExpired);
      window.removeEventListener('cyberai:tenant_selection_required', handleTenantRequired);
    };
  }, [resetAuthAndTenantState]);

  // Tenant-bound WebSocket lifecycle: closes old socket and reconnects on org/ws change
  useEffect(() => {
    const token = getToken();
    const orgId = activeContext?.organization_id ?? null;
    const wsId = activeContext?.workspace_id ?? null;

    const rejectPendingActions = (reason: string) => {
      const pending = pendingWsActionsRef.current.splice(0, pendingWsActionsRef.current.length);
      for (const item of pending) {
        clearTimeout(item.timer);
        item.reject(new ApiError(reason, 0, '/ws', 'WS_DISCONNECTED'));
      }
    };

    if (!backendOnline || !user || user.isDemo || !token || tenantSelectionRequired || !orgId) {
      if (wsReconnectTimerRef.current) {
        clearTimeout(wsReconnectTimerRef.current);
        wsReconnectTimerRef.current = null;
      }
      if (wsRef.current) {
        const old = wsRef.current;
        wsRef.current = null;
        old.close();
      }
      setWsConnected(false);
      rejectPendingActions('WebSocket disconnected for active tenant');
      return;
    }

    let disposed = false;
    let reconnectAttempt = 0;
    const boundEpoch = tenantEpochRef.current;

    const connect = () => {
      if (disposed || wsRef.current) return;
      const currentToken = getToken();
      if (!currentToken) return;

      const ws = websocketConnect({
        orgId,
        wsId,
        onOpen: () => {
          if (disposed || wsRef.current !== ws) return;
          setWsConnected(true);
        },
        onMessage: (event) => {
          if (disposed || wsRef.current !== ws) return;
          reconnectAttempt = 0;
          if (event?.type === 'ack' && event?.action) {
            const idx = pendingWsActionsRef.current.findIndex((p) => p.action === event.action);
            if (idx !== -1) {
              const [waiter] = pendingWsActionsRef.current.splice(idx, 1);
              clearTimeout(waiter.timer);
              waiter.resolve(event);
            }
          } else if (event?.type === 'error' && pendingWsActionsRef.current.length > 0) {
            const [waiter] = pendingWsActionsRef.current.splice(0, 1);
            if (waiter) {
              clearTimeout(waiter.timer);
              waiter.reject(
                new ApiError(
                  event.detail || event.error || 'WebSocket action failed',
                  Number(event.code) || 400,
                  '/ws',
                  event.error,
                ),
              );
            }
          }
          const taggedEvent =
            event && typeof event === 'object'
              ? { ...event, _tenantEpoch: boundEpoch, _orgId: orgId, _wsId: wsId }
              : event;
          window.dispatchEvent(new CustomEvent('cyberai:ws', { detail: taggedEvent }));
        },
        onClose: (event) => {
          if (disposed || wsRef.current !== ws) return;
          wsRef.current = null;
          setWsConnected(false);
          rejectPendingActions('WebSocket connection closed');

          if (event.code === 4001 || !getToken()) {
            resetAuthAndTenantState(true);
            return;
          }
          if (event.code === 4403) {
            setTenantError('WebSocket authorization rejected for selected tenant');
            return;
          }
          const delayMs = Math.min(30000, 1000 * Math.pow(2, reconnectAttempt));
          reconnectAttempt += 1;
          wsReconnectTimerRef.current = setTimeout(connect, delayMs);
        },
      });
      wsRef.current = ws;
    };

    connect();

    return () => {
      disposed = true;
      setWsConnected(false);
      rejectPendingActions('Tenant context changed');
      if (wsReconnectTimerRef.current) {
        clearTimeout(wsReconnectTimerRef.current);
        wsReconnectTimerRef.current = null;
      }
      if (wsRef.current) {
        const old = wsRef.current;
        wsRef.current = null;
        old.close();
      }
    };
  }, [
    backendOnline,
    user?.username,
    user?.isDemo,
    activeContext?.organization_id,
    activeContext?.workspace_id,
    tenantSelectionRequired,
    resetAuthAndTenantState,
  ]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    tryConnect();
  }, [tryConnect]);

  // Proactive periodic token refresh (every 6 hours; backend JWT TTL is 480 min)
  useEffect(() => {
    if (!backendOnline || !user || user.isDemo) return;
    const interval = setInterval(async () => {
      const next = await refreshToken();
      if (!mountedRef.current || typeof window === 'undefined') return;
      if (!next) {
        resetAuthAndTenantState(true);
      }
    }, 6 * 60 * 60 * 1000);
    return () => clearInterval(interval);
  }, [backendOnline, user, resetAuthAndTenantState]);

  /**
   * Standard API call contract for components:
   * - Resolves with parsed JSON/text/Blob response on 2xx success.
   * - On failure (HTTP 4xx/5xx, timeout, or network error), dispatches `cyberai:error`
   *   with normalized error metadata, clears expired auth on 401, and RETHROWS
   *   a typed `ApiError` so callers never mistake a failure for `null`.
   */
  const call = useCallback(
    async (endpoint: string, method = 'GET', body: any = null): Promise<any> => {
      try {
        return await apiCall(endpoint, method, body);
      } catch (e: any) {
        const formatted = formatApiError(e);
        const normalizedError =
          e instanceof ApiError
            ? e
            : new ApiError(
                formatted.message,
                formatted.status ?? 0,
                endpoint,
                formatted.code,
              );
        console.warn(`[API] ${endpoint} failed:`, normalizedError.message);
        if (normalizedError.status === 401 || normalizedError.code === 'AUTH_FAILED') {
          resetAuthAndTenantState(true);
        }
        window.dispatchEvent(
          new CustomEvent('cyberai:error', {
            detail: {
              endpoint,
              status: normalizedError.status,
              code: normalizedError.code,
              category: formatted.category,
              message: formatted.message,
            },
          }),
        );
        throw normalizedError;
      }
    },
    [resetAuthAndTenantState],
  );

  const sendWsAction = useCallback(
    (action: string, payload: Record<string, any> = {}): Promise<any> => {
      const ws = wsRef.current;
      if (!ws || ws.readyState !== 1) {
        return Promise.reject(new ApiError('Tenant WebSocket is not connected', 0, '/ws', 'WS_NOT_CONNECTED'));
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const idx = pendingWsActionsRef.current.findIndex((p) => p.timer === timer);
          if (idx !== -1) pendingWsActionsRef.current.splice(idx, 1);
          reject(new ApiError(`WebSocket action '${action}' timed out`, 504, '/ws', 'WS_TIMEOUT'));
        }, 8000);
        pendingWsActionsRef.current.push({ action, resolve, reject, timer });
        try {
          ws.send(JSON.stringify({ action, ...payload }));
        } catch (err: any) {
          clearTimeout(timer);
          const idx = pendingWsActionsRef.current.findIndex((p) => p.timer === timer);
          if (idx !== -1) pendingWsActionsRef.current.splice(idx, 1);
          reject(new ApiError(err?.message || 'Failed to send WebSocket frame', 0, '/ws', 'WS_SEND_ERROR'));
        }
      });
    },
    [],
  );

  return {
    call,
    config,
    setConfig,
    token: getToken(),
    backendOnline,
    tryConnect,
    login,
    logout,
    user,
    organizations,
    workspaces,
    activeContext,
    effectivePermissions: activeContext?.effective_permissions ?? [],
    tenantSelectionRequired,
    tenantLoading,
    tenantError,
    tenantEpoch,
    authExpired,
    selectOrganization,
    selectWorkspace,
    wsConnected,
    sendWsAction,
  };
}
