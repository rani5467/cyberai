import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act, renderHook } from '@testing-library/react';
import LoginScreen from '../components/LoginScreen';
import TopHudBar from '../components/TopHudBar';
import LeftSidebar from '../components/LeftSidebar';
import DefaultSocContent from '../components/DefaultSocContent';
import Can from '../components/Can';
import { TenantProvider } from '../context/TenantContext';
import { Permission, hasPermission } from '../utils/permissions';

describe('Phase 2.1 — Tenant Context, WebSocket Reconnect, Identity & RBAC UI', () => {
  const originalFetch = globalThis.fetch;
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    globalThis.WebSocket = originalWebSocket;
  });

  it('2. LoginScreen has no hardcoded admin credentials, no Auto-fill button, and shows expired session banner', () => {
    render(<LoginScreen onLogin={vi.fn()} onSkip={vi.fn()} authExpired={true} />);

    const usernameInput = screen.getByPlaceholderText('Username');
    const passwordInput = screen.getByPlaceholderText('Password');
    expect(usernameInput.value).toBe('');
    expect(passwordInput.value).toBe('');
    expect(screen.queryByText(/Auto-fill admin/i)).toBeNull();
    expect(screen.queryByText(/Default:/i)).toBeNull();
    expect(screen.getByText(/Session expired/i)).toBeTruthy();
    expect(screen.getByText(/Isolated Demo Mode/i)).toBeTruthy();
  });

  it('8 & 9. Isolated Demo Mode has no admin role, cannot access authenticated APIs, and fails closed', async () => {
    const fetchSpy = vi.fn().mockRejectedValue(new Error('offline'));
    globalThis.fetch = fetchSpy;

    const App = (await import('../App')).default;
    await act(async () => {
      render(<App />);
    });

    const demoBtn = await screen.findByRole('button', { name: /Enter Isolated Demo Mode/i });
    await act(async () => {
      fireEvent.click(demoBtn);
    });

    expect(screen.getAllByText(/Demo Viewer/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/Isolated Demo Mode \(Offline\)/i)).toBeTruthy();
    expect(screen.queryByText(/Root Administrator/i)).toBeNull();
    expect(screen.queryByText(/Emergency Kill Switch/i)).toBeNull();
    expect(localStorage.getItem('cyberai_token')).toBeNull();
  });

  it('10-16 & 24. useApi switches org/ws, rejects invalid selection, clears tenant-scoped storage, and reconnects WS safely', async () => {
    localStorage.setItem('cyberai_token', 'valid-jwt');
    localStorage.setItem('cyberai_scan_history', JSON.stringify([{ target: '10.0.0.5' }]));
    localStorage.setItem('cyberai_cfg', JSON.stringify({ apiUrl: 'http://localhost:8005', team: 'red' }));

    const sockets = [];
    globalThis.WebSocket = vi.fn(function MockWS(url, protocols) {
      this.url = url;
      this.protocols = protocols;
      this.close = vi.fn();
      sockets.push(this);
    });

    const ctxAlpha = {
      user: { id: 1, username: 'alice', role: 'analyst', plan: 'enterprise', default_org_id: 'org-a', default_ws_id: 'ws-a1' },
      organizations: [
        { id: 'org-a', slug: 'org-a', name: 'Org Alpha', plan: 'enterprise', status: 'active', role: 'admin' },
        { id: 'org-b', slug: 'org-b', name: 'Org Beta', plan: 'pro', status: 'active', role: 'analyst' },
      ],
      workspaces: [
        { id: 'ws-a1', organization_id: 'org-a', slug: 'ws-a1', name: 'Alpha WS 1', environment: 'prod', role: 'lead' },
        { id: 'ws-b1', organization_id: 'org-b', slug: 'ws-b1', name: 'Beta WS 1', environment: 'prod', role: 'viewer' },
      ],
      active_context: {
        organization_id: 'org-a',
        workspace_id: 'ws-a1',
        organization_role: 'admin',
        workspace_role: 'lead',
        scope: 'workspace',
        org_permissions: [Permission.ORG_READ, Permission.ORG_UPDATE],
        ws_permissions: [Permission.WS_READ, Permission.INCIDENT_CONTAINMENT, Permission.EXECGATE_TERMINAL],
        effective_permissions: [Permission.ORG_READ, Permission.ORG_UPDATE, Permission.WS_READ, Permission.INCIDENT_CONTAINMENT, Permission.EXECGATE_TERMINAL],
      },
      tenant_selection_required: false,
    };

    const ctxBeta = {
      ...ctxAlpha,
      active_context: {
        organization_id: 'org-b',
        workspace_id: 'ws-b1',
        organization_role: 'analyst',
        workspace_role: 'viewer',
        scope: 'workspace',
        org_permissions: [Permission.ORG_READ],
        ws_permissions: [Permission.WS_READ],
        effective_permissions: [Permission.ORG_READ, Permission.WS_READ],
      },
    };

    globalThis.fetch = vi.fn(async (url, opts) => {
      if (url.endsWith('/api/v1/health')) {
        return new Response(JSON.stringify({ status: 'operational' }), { status: 200 });
      }
      if (url.endsWith('/api/v1/config/current')) {
        return new Response(JSON.stringify({ status: 'success' }), { status: 200 });
      }
      if (url.endsWith('/api/v1/auth/context')) {
        const reqOrg = opts?.headers?.['X-Organization-ID'];
        const reqWs = opts?.headers?.['X-Workspace-ID'];
        if (reqOrg === 'org-forbidden') {
          return new Response(JSON.stringify({ detail: 'Unauthorized organization selection' }), { status: 403 });
        }
        if (reqOrg === 'org-b' && reqWs === 'ws-a1') {
          return new Response(JSON.stringify({ detail: 'Workspace does not belong to selected organization' }), { status: 403 });
        }
        if (reqOrg === 'org-b') {
          return new Response(JSON.stringify(ctxBeta), { status: 200 });
        }
        return new Response(JSON.stringify(ctxAlpha), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const { useApi } = await import('../hooks/useApi.js');
    const { result } = renderHook(() => useApi());

    await waitFor(() => {
      expect(result.current.activeContext?.organization_id).toBe('org-a');
    });

    expect(sockets).toHaveLength(1);
    expect(sockets[0].url).toContain('org_id=org-a');
    expect(sockets[0].url).toContain('ws_id=ws-a1');
    const initialEpoch = result.current.tenantEpoch;

    // Invalid org selection rejected by backend and preserves current context
    let badOrgOk = true;
    await act(async () => {
      badOrgOk = await result.current.selectOrganization('org-forbidden');
    });
    expect(badOrgOk).toBe(false);
    expect(result.current.activeContext?.organization_id).toBe('org-a');
    expect(result.current.tenantError).toContain('Unauthorized organization selection');

    // Switch to org-b first
    await act(async () => {
      await result.current.selectOrganization('org-b');
    });

    // Invalid workspace selection rejected by backend
    let badWsOk = true;
    await act(async () => {
      badWsOk = await result.current.selectWorkspace('ws-a1');
    });
    expect(badWsOk).toBe(false);
    expect(result.current.activeContext?.organization_id).toBe('org-b');
    expect(result.current.activeContext?.workspace_id).toBe('ws-b1');

    // Tenant change clears tenant-scoped storage (keeps global cyberai_cfg), bumps epoch, closes old WS & opens new WS
    expect(localStorage.getItem('cyberai_scan_history')).toBeNull();
    expect(localStorage.getItem('cyberai_cfg')).not.toBeNull();
    expect(result.current.tenantEpoch).toBeGreaterThan(initialEpoch);
    expect(sockets[0].close).toHaveBeenCalled();
    expect(sockets[sockets.length - 1].url).toContain('org_id=org-b');
    expect(sockets[sockets.length - 1].url).toContain('ws_id=ws-b1');
  });

  it('17, 25-29. TopHudBar, LeftSidebar, DefaultSocContent, and Can display separate roles, fail closed, and hide privileged actions for unauthorized or platform-admin-only users', () => {
    // 1. Platform admin with ZERO tenant memberships -> fails closed, never shows Root Administrator or admin tabs
    const platformAdminOnlyCtx = {
      user: { id: 9, username: 'plat_admin', role: 'admin', plan: 'enterprise' },
      organizations: [],
      workspaces: [],
      activeContext: null,
      effectivePermissions: [],
      tenantSelectionRequired: true,
      tenantLoading: false,
      tenantError: null,
      tenantEpoch: 1,
      isDemoMode: false,
      selectOrganization: vi.fn(),
      selectWorkspace: vi.fn(),
    };

    const { rerender } = render(
      <TenantProvider value={platformAdminOnlyCtx}>
        <TopHudBar
          config={{}}
          backendOnline={true}
          clock="12:00:00"
          user={platformAdminOnlyCtx.user}
          approvalRequest={null}
          sudoRequest={null}
          onOpenModal={vi.fn()}
          onSwitchModel={vi.fn()}
          onToggleUnrestricted={vi.fn()}
        />
        <LeftSidebar
          config={{}}
          activeTab="soc"
          stats={{}}
          onNavigate={vi.fn()}
          onReport={vi.fn()}
          riskChartData={[]}
        />
        <DefaultSocContent
          stats={{}}
          backendOnline={true}
          discoveredAssets={[]}
          onSetTab={vi.fn()}
          onEmergencyLockdown={vi.fn()}
          onDiscoverNetwork={vi.fn()}
        />
      </TenantProvider>,
    );

    expect(screen.queryByText(/Root Administrator/i)).toBeNull();
    expect(screen.getByText(/Platform: admin/i)).toBeTruthy();
    expect(screen.getByText(/Org: none/i)).toBeTruthy();
    expect(screen.getByText(/WS: none/i)).toBeTruthy();
    expect(screen.getByText(/Tenant Selection Required/i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Emergency Kill Switch/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Kali Console/i })).toBeNull();

    // 2. Viewer with org=analyst, ws=viewer -> separate roles displayed, privileged ops hidden
    const viewerCtx = {
      ...platformAdminOnlyCtx,
      user: { id: 10, username: 'viewer_bob', role: 'analyst', plan: 'pro' },
      organizations: [{ id: 'org-1', slug: 'o1', name: 'Acme', plan: 'pro', status: 'active', role: 'analyst' }],
      workspaces: [{ id: 'ws-1', organization_id: 'org-1', slug: 'w1', name: 'Prod', environment: 'prod', role: 'viewer' }],
      activeContext: {
        organization_id: 'org-1',
        workspace_id: 'ws-1',
        organization_role: 'analyst',
        workspace_role: 'viewer',
        scope: 'workspace',
        org_permissions: [Permission.ORG_READ],
        ws_permissions: [Permission.WS_READ, Permission.INCIDENT_READ],
        effective_permissions: [Permission.ORG_READ, Permission.WS_READ, Permission.INCIDENT_READ],
      },
      effectivePermissions: [Permission.ORG_READ, Permission.WS_READ, Permission.INCIDENT_READ],
      tenantSelectionRequired: false,
    };

    rerender(
      <TenantProvider value={viewerCtx}>
        <TopHudBar
          config={{}}
          backendOnline={true}
          clock="12:00:00"
          user={viewerCtx.user}
          approvalRequest={null}
          sudoRequest={null}
          onOpenModal={vi.fn()}
          onSwitchModel={vi.fn()}
          onToggleUnrestricted={vi.fn()}
        />
        <LeftSidebar
          config={{}}
          activeTab="soc"
          stats={{}}
          onNavigate={vi.fn()}
          onReport={vi.fn()}
          riskChartData={[]}
        />
        <DefaultSocContent
          stats={{}}
          backendOnline={true}
          discoveredAssets={[]}
          onSetTab={vi.fn()}
          onEmergencyLockdown={vi.fn()}
          onDiscoverNetwork={vi.fn()}
        />
        <Can permission={Permission.INCIDENT_CONTAINMENT}>
          <button>Secret Containment</button>
        </Can>
      </TenantProvider>,
    );

    expect(screen.getByText(/viewer_bob/i)).toBeTruthy();
    expect(screen.getByText(/Org: analyst/i)).toBeTruthy();
    expect(screen.getByText(/WS: viewer/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: /Alert Queue/i })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Kali Console/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Emergency Kill Switch/i })).toBeNull();
    expect(screen.queryByText(/Secret Containment/i)).toBeNull();

    // 3. Direct unit check: hasPermission fails closed
    expect(hasPermission(undefined, Permission.ORG_READ)).toBe(false);
    expect(hasPermission([], Permission.ORG_READ)).toBe(false);
    expect(hasPermission([Permission.ORG_READ], Permission.WS_DELETE)).toBe(false);
    expect(hasPermission([Permission.ORG_READ], Permission.ORG_READ)).toBe(true);
  });

  it('11 & 16. App clears previous-tenant alerts/stats when switching organization via TopHudBar and restricts workspace options', async () => {
    localStorage.setItem('cyberai_token', 'jwt-switch');
    globalThis.WebSocket = vi.fn(function MockWS(url) {
      this.url = url;
      this.close = vi.fn();
    });

    const orgs = [
      { id: 'org-a', slug: 'a', name: 'AlphaOrg', plan: 'pro', status: 'active', role: 'owner' },
      { id: 'org-b', slug: 'b', name: 'BetaOrg', plan: 'pro', status: 'active', role: 'owner' },
    ];
    // Notice owner has workspace membership ONLY in org-a, NOT in org-b (owner does not auto-become ws member)
    const workspaces = [
      { id: 'ws-a1', organization_id: 'org-a', slug: 'w1', name: 'AlphaWS', environment: 'prod', role: 'lead' },
    ];

    globalThis.fetch = vi.fn(async (url, opts) => {
      if (url.endsWith('/api/v1/health')) return new Response(JSON.stringify({ status: 'operational' }), { status: 200 });
      if (url.endsWith('/api/v1/config/current')) return new Response(JSON.stringify({ status: 'success' }), { status: 200 });
      if (url.endsWith('/api/v1/auth/context')) {
        const reqOrg = opts?.headers?.['X-Organization-ID'];
        if (reqOrg === 'org-b') {
          return new Response(JSON.stringify({
            user: { id: 1, username: 'multi_owner', role: 'analyst', plan: 'pro' },
            organizations: orgs,
            workspaces,
            active_context: {
              organization_id: 'org-b',
              workspace_id: null,
              organization_role: 'owner',
              workspace_role: null,
              scope: 'organization',
              org_permissions: [Permission.ORG_READ, Permission.ORG_UPDATE],
              ws_permissions: [],
              effective_permissions: [Permission.ORG_READ, Permission.ORG_UPDATE],
            },
            tenant_selection_required: false,
          }), { status: 200 });
        }
        return new Response(JSON.stringify({
          user: { id: 1, username: 'multi_owner', role: 'analyst', plan: 'pro', default_org_id: 'org-a', default_ws_id: 'ws-a1' },
          organizations: orgs,
          workspaces,
          active_context: {
            organization_id: 'org-a',
            workspace_id: 'ws-a1',
            organization_role: 'owner',
            workspace_role: 'lead',
            scope: 'workspace',
            org_permissions: [Permission.ORG_READ, Permission.ORG_UPDATE],
            ws_permissions: [Permission.WS_READ, Permission.INCIDENT_READ],
            effective_permissions: [Permission.ORG_READ, Permission.ORG_UPDATE, Permission.WS_READ, Permission.INCIDENT_READ],
          },
          tenant_selection_required: false,
        }), { status: 200 });
      }
      if (url.endsWith('/api/v1/dashboard/stats')) {
        const reqOrg = opts?.headers?.['X-Organization-ID'];
        return new Response(JSON.stringify({
          threats_active: reqOrg === 'org-a' ? 7 : 0,
          hosts_monitored: reqOrg === 'org-a' ? 4 : 0,
          attacks_blocked: 0,
          scan_count: 0,
          alerts_count: reqOrg === 'org-a' ? 9 : 0,
          ai_models: {},
          kali_tools: {},
        }), { status: 200 });
      }
      if (url.endsWith('/api/v1/soc/alerts')) {
        return new Response(JSON.stringify({ alerts: [] }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const App = (await import('../App')).default;
    await act(async () => {
      render(<App />);
    });

    await waitFor(() => {
      expect(screen.getByText('9')).toBeTruthy(); // Org A alert badge in sidebar
    }, { timeout: 5000 });

    const orgSelect = screen.getByLabelText('Organization');
    await act(async () => {
      fireEvent.change(orgSelect, { target: { value: 'org-b' } });
    });

    await waitFor(() => {
      expect(screen.getByText(/WS: org-only/i)).toBeTruthy();
    }, { timeout: 5000 });
    // Org A's alert count (9) and workspace AlphaWS are gone; Workspace dropdown shows No Workspace Access
    expect(screen.queryByText('9')).toBeNull();
    const wsSelect = screen.getByLabelText('Workspace');
    expect(wsSelect.disabled).toBe(true);
    expect(wsSelect.textContent).toContain('No Workspace Access');
  });
});
